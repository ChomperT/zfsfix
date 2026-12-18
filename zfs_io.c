/*
 * zfs_io.c - Strictly read-only ZFS disk, block, dnode, ZAP, and SA reader
 */
#include "zfs_io.h"
#include "zfs_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#ifdef __FreeBSD__
#include <sys/param.h>
#include <sys/disk.h>
#endif

int zfs_disk_open_ro(const char *path, zfs_disk_t *disk) {
    memset(disk, 0, sizeof(*disk));
    /* STRICT SAFETY INVARIANT: ALWAYS O_RDONLY! */
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -errno;

    struct stat st;
    if (fstat(fd, &st) < 0) {
        int e = errno;
        close(fd);
        return -e;
    }

    disk->fd = fd;
    disk->sectorsize = 512;
    snprintf(disk->path, sizeof(disk->path), "%s", path);

    if (S_ISREG(st.st_mode)) {
        disk->size = (uint64_t)st.st_size;
    } else {
#ifdef __FreeBSD__
        off_t mediasize = 0;
        u_int sectorsize = 0;
        if (ioctl(fd, DIOCGMEDIASIZE, &mediasize) == 0 && mediasize > 0)
            disk->size = (uint64_t)mediasize;
        if (ioctl(fd, DIOCGSECTORSIZE, &sectorsize) == 0 && sectorsize >= 512)
            disk->sectorsize = sectorsize;
#endif
        if (disk->size == 0) {
            off_t end = lseek(fd, 0, SEEK_END);
            if (end > 0) disk->size = (uint64_t)end;
        }
    }

    if (disk->size == 0) {
        close(fd);
        disk->fd = -1;
        return -EINVAL;
    }
    return 0;
}

void zfs_disk_close(zfs_disk_t *disk) {
    if (disk && disk->fd >= 0) {
        close(disk->fd);
        disk->fd = -1;
    }
}

/* Alignment-safe pread for FreeBSD GEOM character devices */
ssize_t zfs_disk_pread(const zfs_disk_t *disk, void *buf, size_t len, uint64_t offset) {
    if (!disk || disk->fd < 0 || len == 0)
        return -EINVAL;
    if (offset >= disk->size || len > disk->size - offset)
        return -ERANGE;

    uint32_t ss = disk->sectorsize ? disk->sectorsize : 512;
    bool aligned = ((offset % ss) == 0) && ((len % ss) == 0);

    if (aligned) {
        uint8_t *dst = (uint8_t *)buf;
        size_t done = 0;
        while (done < len) {
            ssize_t r = pread(disk->fd, dst + done, len - done, (off_t)(offset + done));
            if (r < 0) {
                if (errno == EINTR) continue;
                return -errno;
            }
            if (r == 0) return -EIO;
            done += (size_t)r;
        }
        return (ssize_t)done;
    }

    /* Unaligned request: bounce through sector-aligned buffer */
    uint64_t a_off = (offset / ss) * ss;
    uint64_t a_end = ((offset + len + ss - 1) / ss) * ss;
    if (a_end > disk->size) a_end = disk->size;
    size_t a_len = (size_t)(a_end - a_off);

    uint8_t stack_buf[16384];
    uint8_t *tmp = (a_len <= sizeof(stack_buf)) ? stack_buf : malloc(a_len);
    if (!tmp) return -ENOMEM;

    size_t done = 0;
    while (done < a_len) {
        ssize_t r = pread(disk->fd, tmp + done, a_len - done, (off_t)(a_off + done));
        if (r < 0) {
            if (errno == EINTR) continue;
            if (tmp != stack_buf) free(tmp);
            return -errno;
        }
        if (r == 0) {
            if (tmp != stack_buf) free(tmp);
            return -EIO;
        }
        done += (size_t)r;
    }

    memcpy(buf, tmp + (offset - a_off), len);
    if (tmp != stack_buf) free(tmp);
    return (ssize_t)len;
}

void zfs_pool_init(zfs_pool_t *pool, zfs_disk_t *disk, uint64_t part_start,
                   uint64_t psize, uint64_t ashift) {
    memset(pool, 0, sizeof(*pool));
    pool->disk = disk;
    pool->part_start = part_start;
    pool->psize = psize;
    pool->ashift = ashift ? ashift : 12;
}

void zfs_pool_cache_clear(zfs_pool_t *pool) {
    for (int i = 0; i < ZFS_CACHE_BUCKETS; i++) {
        free(pool->cache[i].data);
        pool->cache[i].data = NULL;
        pool->cache[i].key_w0 = 0;
        pool->cache[i].key_w1 = 0;
        pool->cache[i].lsize = 0;
    }
}

void zfs_pool_destroy(zfs_pool_t *pool) {
    if (!pool) return;
    zfs_pool_cache_clear(pool);
}

static inline uint32_t cache_hash(uint64_t w0, uint64_t w1) {
    uint64_t h = w0 ^ (w1 * 0x9e3779b97f4a7c15ULL);
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return (uint32_t)(h & (ZFS_CACHE_BUCKETS - 1));
}

/* Read raw physical data for a single DVA (supports both normal and gang DVAs) */
static zfs_io_status_t read_dva_raw(zfs_pool_t *pool, const blkptr_t *bp, int dva_idx,
                                    uint8_t *raw_out, size_t psize, int depth) {
    if (depth > 8) return ZFS_IO_ERR_INVAL;
    const dva_t *dva = &bp->blk_dva[dva_idx];
    if (!DVA_IS_VALID(dva))
        return ZFS_IO_ERR_INVAL;

    /* Single-disk stripe pool: vdev 0 only */
    if (DVA_GET_VDEV(dva) != 0)
        return ZFS_IO_ERR_RANGE;

    uint64_t dva_off = DVA_GET_OFFSET(dva);
    uint64_t phys_off = pool->part_start + VDEV_LABEL_START_SIZE + dva_off;

    if (!DVA_GET_GANG(dva)) {
        if (phys_off + psize > pool->disk->size)
            return ZFS_IO_ERR_RANGE;
        ssize_t r = zfs_disk_pread(pool->disk, raw_out, psize, phys_off);
        if (r != (ssize_t)psize)
            return ZFS_IO_ERR_READ;
        return ZFS_IO_OK;
    }

    /* Gang block: read header (512B..4096B depending on ashift/version) */
    uint8_t gbh[4096];
    size_t max_gbh = sizeof(gbh);
    if (phys_off + 512 > pool->disk->size)
        return ZFS_IO_ERR_RANGE;
    if (phys_off + max_gbh > pool->disk->size)
        max_gbh = (size_t)(pool->disk->size - phys_off);

    ssize_t r = zfs_disk_pread(pool->disk, gbh, max_gbh, phys_off);
    if (r < 512)
        return ZFS_IO_ERR_READ;

    zio_cksum_t verifier;
    verifier.zc_word[0] = DVA_GET_VDEV(dva);
    verifier.zc_word[1] = dva_off;
    verifier.zc_word[2] = BP_GET_PHYSICAL_BIRTH(bp);
    verifier.zc_word[3] = 0;

    size_t gbh_size = 0;
    static const size_t cand_sizes[] = { 512, 1024, 2048, 4096 };
    for (int i = 0; i < 4; i++) {
        if (cand_sizes[i] <= (size_t)r &&
            zfs_verify_embedded_checksum(gbh, cand_sizes[i], &verifier)) {
            gbh_size = cand_sizes[i];
            break;
        }
    }
    if (gbh_size == 0)
        return ZFS_IO_ERR_CKSUM;

    size_t n_bps = (gbh_size - sizeof(zio_eck_t)) / sizeof(blkptr_t);
    const blkptr_t *child_bps = (const blkptr_t *)gbh;
    size_t copied = 0;

    for (size_t i = 0; i < n_bps && copied < psize; i++) {
        if (BP_IS_HOLE(&child_bps[i]))
            continue;
        size_t child_psize = (size_t)BP_GET_PSIZE(&child_bps[i]);
        if (child_psize == 0 || copied + child_psize > psize)
            return ZFS_IO_ERR_INVAL;

        bool child_ok = false;
        for (int c = 0; c < SPA_DVAS_PER_BP; c++) {
            if (!DVA_IS_VALID(&child_bps[i].blk_dva[c]))
                continue;
            if (read_dva_raw(pool, &child_bps[i], c, raw_out + copied, child_psize, depth + 1) == ZFS_IO_OK) {
                int ck = zfs_verify_bp_checksum(&child_bps[i], raw_out + copied, child_psize);
                if (ck == 1 || (ck == -1 && pool->skip_cksum)) {
                    child_ok = true;
                    break;
                }
            }
        }
        if (!child_ok)
            return ZFS_IO_ERR_CKSUM;
        copied += child_psize;
    }

    return (copied == psize) ? ZFS_IO_OK : ZFS_IO_ERR_INVAL;
}

zfs_io_status_t zfs_read_bp(zfs_pool_t *pool, const blkptr_t *bp,
                            void *dst, size_t dst_cap, size_t *out_lsize,
                            bool use_cache) {
    if (!pool || !bp || !dst)
        return ZFS_IO_ERR_INVAL;

    if (BP_IS_HOLE(bp)) {
        size_t lsize = (size_t)BP_GET_LSIZE(bp);
        if (out_lsize) *out_lsize = lsize;
        if (lsize <= dst_cap)
            memset(dst, 0, lsize);
        return ZFS_IO_HOLE;
    }

    if (BP_IS_REDACTED(bp)) {
        size_t lsize = (size_t)BP_GET_LSIZE(bp);
        if (out_lsize) *out_lsize = lsize;
        if (lsize <= dst_cap)
            memset(dst, 0, lsize);
        return ZFS_IO_REDACTED;
    }

    if (BP_IS_EMBEDDED(bp)) {
        size_t lsize = (size_t)BP_GET_LSIZE(bp);
        if (out_lsize) *out_lsize = lsize;
        if (lsize == 0 || lsize > dst_cap)
            return ZFS_IO_ERR_INVAL;
        return (zfs_decode_embedded_bp(bp, dst, lsize) == 0) ? ZFS_IO_OK : ZFS_IO_ERR_DECOMP;
    }

    if (BP_USES_CRYPT(bp) && BP_GET_LEVEL(bp) == 0)
        return ZFS_IO_ERR_ENCRYPTED;

    size_t lsize = (size_t)BP_GET_LSIZE(bp);
    size_t psize = (size_t)BP_GET_PSIZE(bp);
    if (out_lsize) *out_lsize = lsize;

    if (lsize == 0 || lsize > SPA_MAXBLOCKSIZE || lsize > dst_cap ||
        psize == 0 || psize > SPA_MAXBLOCKSIZE) {
        return ZFS_IO_ERR_INVAL;
    }

    /* Check metadata block cache */
    uint32_t bucket = 0;
    if (use_cache && lsize <= 131072) {
        bucket = cache_hash(bp->blk_dva[0].dva_word[0], bp->blk_dva[0].dva_word[1]);
        zfs_cache_ent_t *ce = &pool->cache[bucket];
        if (ce->data &&
            ce->key_w0 == bp->blk_dva[0].dva_word[0] &&
            ce->key_w1 == bp->blk_dva[0].dva_word[1] &&
            ce->lsize == lsize) {
            memcpy(dst, ce->data, lsize);
            ce->stamp = ++pool->cache_clock;
            return ZFS_IO_OK;
        }
    }

    uint8_t stack_raw[16384];
    uint8_t *raw = (psize <= sizeof(stack_raw)) ? stack_raw : malloc(psize);
    if (!raw) return ZFS_IO_ERR_READ;

    zfs_io_status_t last_err = ZFS_IO_ERR_INVAL;
    bool ok = false;
    uint8_t comp = (uint8_t)BP_GET_COMPRESS(bp);

    for (int d = 0; d < SPA_DVAS_PER_BP; d++) {
        if (!DVA_IS_VALID(&bp->blk_dva[d]))
            continue;

        zfs_io_status_t st = read_dva_raw(pool, bp, d, raw, psize, 0);
        if (st != ZFS_IO_OK) {
            last_err = st;
            continue;
        }
        pool->stat_blocks_read++;

        int ck = zfs_verify_bp_checksum(bp, raw, psize);
        if (ck == 0) {
            pool->stat_cksum_errs++;
            last_err = ZFS_IO_ERR_CKSUM;
            continue;
        }
        if (ck < 0 && !pool->skip_cksum) {
            last_err = ZFS_IO_ERR_CKSUM;
            continue;
        }

        if (zfs_decompress_block(comp, raw, psize, dst, lsize) != 0) {
            last_err = ZFS_IO_ERR_DECOMP;
            continue;
        }

        if (d > 0)
            pool->stat_dva_failovers++;
        ok = true;
        break;
    }

    if (raw != stack_raw)
        free(raw);

    if (!ok)
        return last_err;

    if (use_cache && lsize <= 131072) {
        zfs_cache_ent_t *ce = &pool->cache[bucket];
        uint8_t *nb = realloc(ce->data, lsize);
        if (nb) {
            ce->data = nb;
            memcpy(ce->data, dst, lsize);
            ce->key_w0 = bp->blk_dva[0].dva_word[0];
            ce->key_w1 = bp->blk_dva[0].dva_word[1];
            ce->lsize = (uint32_t)lsize;
            ce->stamp = ++pool->cache_clock;
        }
    }

    return ZFS_IO_OK;
}

zfs_io_status_t zfs_pool_load_mos(zfs_pool_t *pool, const blkptr_t *rootbp) {
    memset(&pool->mos, 0, sizeof(pool->mos));
    pool->has_mos = false;

    size_t lsize = 0;
    zfs_io_status_t st = zfs_read_bp(pool, rootbp, &pool->mos, sizeof(pool->mos), &lsize, false);
    if (st != ZFS_IO_OK)
        return st;
    if (lsize < OBJSET_PHYS_SIZE_V1 || pool->mos.os_type != DMU_OST_META)
        return ZFS_IO_ERR_INVAL;

    pool->has_mos = true;
    return ZFS_IO_OK;
}

zfs_io_status_t zfs_read_dnode_block(zfs_pool_t *pool, const dnode_phys_t *dnp,
                                     uint64_t blkid, void *dst, size_t dst_cap,
                                     size_t *out_len, bool use_cache) {
    if (!pool || !dnp || dnp->dn_type == DMU_OT_NONE || dnp->dn_nlevels == 0 ||
        dnp->dn_nblkptr == 0 || dnp->dn_nblkptr > 3) {
        return ZFS_IO_ERR_INVAL;
    }

    size_t datablksz = (size_t)dnp->dn_datablkszsec << SPA_MINBLOCKSHIFT;
    if (datablksz == 0 || datablksz > SPA_MAXBLOCKSIZE || datablksz > dst_cap)
        return ZFS_IO_ERR_INVAL;

    if (out_len) *out_len = datablksz;

    int nlevels = dnp->dn_nlevels;
    if (nlevels > 10)
        return ZFS_IO_ERR_INVAL;

    /* Single-level: direct block pointer in dnode */
    if (nlevels == 1) {
        if (blkid >= dnp->dn_nblkptr) {
            memset(dst, 0, datablksz);
            return ZFS_IO_HOLE;
        }
        return zfs_read_bp(pool, &dnp->dn_blkptr[blkid], dst, dst_cap, out_len, use_cache);
    }

    if (dnp->dn_indblkshift < 10 || dnp->dn_indblkshift > 20)
        return ZFS_IO_ERR_INVAL;

    int epbs = dnp->dn_indblkshift - SPA_BLKPTRSHIFT;
    size_t indblksz = 1ULL << dnp->dn_indblkshift;
    uint64_t epb_mask = (1ULL << epbs) - 1ULL;

    /* Check top-level slot index */
    int top_shift = (nlevels - 1) * epbs;
    if (top_shift >= 64)
        return ZFS_IO_ERR_INVAL;
    uint64_t top_idx = blkid >> top_shift;
    if (top_idx >= dnp->dn_nblkptr) {
        memset(dst, 0, datablksz);
        return ZFS_IO_HOLE;
    }

    blkptr_t cur_bp = dnp->dn_blkptr[top_idx];
    uint8_t *ind_buf = malloc(indblksz);
    if (!ind_buf)
        return ZFS_IO_ERR_READ;

    for (int lvl = nlevels - 1; lvl >= 1; lvl--) {
        if (BP_IS_HOLE(&cur_bp)) {
            free(ind_buf);
            memset(dst, 0, datablksz);
            return ZFS_IO_HOLE;
        }

        size_t got = 0;
        zfs_io_status_t st = zfs_read_bp(pool, &cur_bp, ind_buf, indblksz, &got, true);
        if (st != ZFS_IO_OK) {
            free(ind_buf);
            return st;
        }
        if (got < sizeof(blkptr_t)) {
            free(ind_buf);
            return ZFS_IO_ERR_INVAL;
        }

        uint64_t idx = (blkid >> ((lvl - 1) * epbs)) & epb_mask;
        if ((idx + 1) * sizeof(blkptr_t) > got) {
            free(ind_buf);
            return ZFS_IO_ERR_INVAL;
        }
        memcpy(&cur_bp, ind_buf + idx * sizeof(blkptr_t), sizeof(blkptr_t));
    }

    free(ind_buf);

    if (BP_IS_HOLE(&cur_bp)) {
        memset(dst, 0, datablksz);
        return ZFS_IO_HOLE;
    }

    return zfs_read_bp(pool, &cur_bp, dst, dst_cap, out_len, use_cache);
}

zfs_io_status_t zfs_read_dnode(zfs_pool_t *pool, const dnode_phys_t *meta_dnode,
                               uint64_t obj_id, zfs_dnode_buf_t *out) {
    memset(out, 0, sizeof(*out));
    size_t dn_blksz = (size_t)meta_dnode->dn_datablkszsec << SPA_MINBLOCKSHIFT;
    if (dn_blksz < DNODE_MIN_SIZE || dn_blksz > 16384)
        return ZFS_IO_ERR_INVAL;

    uint64_t dnodes_per_blk = dn_blksz >> DNODE_SHIFT;
    uint64_t blkid = obj_id / dnodes_per_blk;
    uint64_t slot = obj_id % dnodes_per_blk;

    uint8_t blk[16384];
    size_t got = 0;
    zfs_io_status_t st = zfs_read_dnode_block(pool, meta_dnode, blkid, blk, sizeof(blk), &got, true);
    if (st != ZFS_IO_OK)
        return st;

    size_t off = (size_t)(slot << DNODE_SHIFT);
    if (off + DNODE_MIN_SIZE > got)
        return ZFS_IO_ERR_INVAL;

    const dnode_phys_t *dnp = (const dnode_phys_t *)(blk + off);
    size_t total = ((size_t)dnp->dn_extra_slots + 1) << DNODE_SHIFT;
    if (off + total > got)
        total = got - off;
    if (total > sizeof(out->raw))
        total = sizeof(out->raw);

    memcpy(out->raw, blk + off, total);
    out->size = total;
    return ZFS_IO_OK;
}

/* ==================== ZAP Reader (MicroZAP + FatZAP) ==================== */

static bool zap_read_array_chunks(const zap_leaf_chunk_t *chunks, uint32_t num_chunks,
                                  uint16_t start_chunk, uint8_t int_size,
                                  uint32_t num_ints, uint8_t *out_buf, size_t out_cap) {
    if (int_size != 1 && int_size != 2 && int_size != 4 && int_size != 8)
        return false;
    size_t total_bytes = (size_t)int_size * (size_t)num_ints;
    if (total_bytes > out_cap)
        return false;
    if (total_bytes == 0)
        return true;

    /* First pull raw big-endian byte stream from chunk chain */
    uint8_t raw_stack[2048];
    uint8_t *raw = (total_bytes <= sizeof(raw_stack)) ? raw_stack : malloc(total_bytes);
    if (!raw) return false;

    size_t pos = 0;
    uint16_t cur = start_chunk;
    uint32_t hops = 0;
    while (pos < total_bytes) {
        if (cur == ZAP_CHAIN_END || cur >= num_chunks || ++hops > num_chunks) {
            if (raw != raw_stack) free(raw);
            return false;
        }
        const struct zap_leaf_array *la = &chunks[cur].l_array;
        if (la->la_type != ZAP_CHUNK_ARRAY) {
            if (raw != raw_stack) free(raw);
            return false;
        }
        size_t take = total_bytes - pos;
        if (take > ZAP_LEAF_ARRAY_BYTES)
            take = ZAP_LEAF_ARRAY_BYTES;
        memcpy(raw + pos, la->la_array, take);
        pos += take;
        cur = la->la_next;
    }

    /* Convert big-endian integers to host little-endian (see zap_leaf.c!) */
    if (int_size == 1) {
        memcpy(out_buf, raw, total_bytes);
    } else if (int_size == 2) {
        uint16_t *d = (uint16_t *)out_buf;
        for (uint32_t i = 0; i < num_ints; i++) {
            d[i] = (uint16_t)(((uint16_t)raw[i * 2] << 8) | raw[i * 2 + 1]);
        }
    } else if (int_size == 4) {
        uint32_t *d = (uint32_t *)out_buf;
        for (uint32_t i = 0; i < num_ints; i++) {
            d[i] = be32_read(raw + i * 4);
        }
    } else if (int_size == 8) {
        uint64_t *d = (uint64_t *)out_buf;
        for (uint32_t i = 0; i < num_ints; i++) {
            d[i] = be64_read(raw + i * 8);
        }
    }

    if (raw != raw_stack) free(raw);
    return true;
}

static int u64_cmp(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va < vb) ? -1 : (va > vb ? 1 : 0);
}

int zfs_zap_iter(zfs_pool_t *pool, const dnode_phys_t *dnp,
                 zfs_zap_cb_t cb, void *ctx, uint64_t *damaged_leaves_out) {
    if (damaged_leaves_out) *damaged_leaves_out = 0;
    if (!pool || !dnp || !cb) return -1;

    size_t blksz = (size_t)dnp->dn_datablkszsec << SPA_MINBLOCKSHIFT;
    if (blksz < 512 || blksz > 131072)
        return -1;

    uint8_t *blk0 = malloc(blksz);
    if (!blk0) return -1;

    size_t got = 0;
    zfs_io_status_t st = zfs_read_dnode_block(pool, dnp, 0, blk0, blksz, &got, true);
    if (st != ZFS_IO_OK || got < 64) {
        free(blk0);
        return -1;
    }

    uint64_t block_type = le64_read(blk0);

    /* Case 1: MicroZAP */
    if (block_type == ZBT_MICRO) {
        const mzap_phys_t *mz = (const mzap_phys_t *)blk0;
        size_t n_ents = (got - offsetof(mzap_phys_t, mz_chunk)) / sizeof(mzap_ent_phys_t);
        int stop = 0;
        for (size_t i = 0; i < n_ents; i++) {
            if (mz->mz_chunk[i].mze_name[0] == '\0')
                continue;
            char name[MZAP_NAME_LEN + 1];
            memcpy(name, mz->mz_chunk[i].mze_name, MZAP_NAME_LEN);
            name[MZAP_NAME_LEN] = '\0';
            uint64_t val = mz->mz_chunk[i].mze_value;
            stop = cb(name, 8, 1, &val, ctx);
            if (stop != 0) break;
        }
        free(blk0);
        return 0;
    }

    /* Case 2: FatZAP */
    if (block_type != ZBT_HEADER) {
        free(blk0);
        return -1;
    }

    const zap_phys_t *zp = (const zap_phys_t *)blk0;
    if (zp->zap_magic != ZAP_MAGIC) {
        free(blk0);
        return -1;
    }

    /* Determine block shift (blksz is a power of 2) */
    uint32_t bs = 0;
    while ((1ULL << bs) < blksz && bs < 20) bs++;
    if ((1ULL << bs) != blksz) {
        free(blk0);
        return -1;
    }

    /* Collect leaf block IDs from embedded or external pointer table */
    uint64_t *leaf_ids = NULL;
    size_t leaf_cnt = 0;

    if (zp->zap_ptrtbl.zt_blk == 0) {
        /* Embedded pointer table in second half of blk0 */
        size_t n_ptrs = blksz / 16;
        const uint64_t *ptbl = (const uint64_t *)(blk0 + blksz / 2);
        leaf_ids = malloc(n_ptrs * sizeof(uint64_t));
        if (!leaf_ids) { free(blk0); return -1; }
        for (size_t i = 0; i < n_ptrs; i++) {
            if (ptbl[i] != 0)
                leaf_ids[leaf_cnt++] = ptbl[i];
        }
    } else {
        uint64_t zt_blk = zp->zap_ptrtbl.zt_blk;
        uint64_t zt_nblks = zp->zap_ptrtbl.zt_numblks;
        if (zt_nblks == 0 || zt_nblks > 16384) {
            free(blk0);
            return -1;
        }
        size_t ptrs_per_blk = blksz / sizeof(uint64_t);
        leaf_ids = malloc((size_t)zt_nblks * ptrs_per_blk * sizeof(uint64_t));
        uint8_t *pbuf = malloc(blksz);
        if (!leaf_ids || !pbuf) {
            free(leaf_ids);
            free(pbuf);
            free(blk0);
            return -1;
        }
        for (uint64_t b = 0; b < zt_nblks; b++) {
            size_t pgot = 0;
            if (zfs_read_dnode_block(pool, dnp, zt_blk + b, pbuf, blksz, &pgot, true) != ZFS_IO_OK) {
                if (damaged_leaves_out) (*damaged_leaves_out)++;
                continue;
            }
            const uint64_t *ptbl = (const uint64_t *)pbuf;
            size_t cnt = pgot / sizeof(uint64_t);
            for (size_t i = 0; i < cnt; i++) {
                if (ptbl[i] != 0)
                    leaf_ids[leaf_cnt++] = ptbl[i];
            }
        }
        free(pbuf);
    }

    free(blk0);

    if (leaf_cnt == 0) {
        free(leaf_ids);
        return 0;
    }

    /* Sort & deduplicate leaf block numbers */
    qsort(leaf_ids, leaf_cnt, sizeof(uint64_t), u64_cmp);
    size_t uniq = 0;
    for (size_t i = 0; i < leaf_cnt; i++) {
        if (i == 0 || leaf_ids[i] != leaf_ids[i - 1])
            leaf_ids[uniq++] = leaf_ids[i];
    }

    uint8_t *leaf_buf = malloc(blksz);
    if (!leaf_buf) {
        free(leaf_ids);
        return -1;
    }

    uint32_t hash_entries = 1U << (bs - 5);
    uint32_t num_chunks = ((uint32_t)blksz - 2U * hash_entries) / ZAP_LEAF_CHUNKSIZE - 2U;
    size_t chunks_off = sizeof(zap_leaf_header_t) + hash_entries * sizeof(uint16_t);

    int stop = 0;
    for (size_t li = 0; li < uniq && !stop; li++) {
        size_t lgot = 0;
        if (zfs_read_dnode_block(pool, dnp, leaf_ids[li], leaf_buf, blksz, &lgot, true) != ZFS_IO_OK ||
            lgot < chunks_off) {
            if (damaged_leaves_out) (*damaged_leaves_out)++;
            continue;
        }
        const zap_leaf_header_t *lh = (const zap_leaf_header_t *)leaf_buf;
        if (lh->lh_block_type != ZBT_LEAF || lh->lh_magic != ZAP_LEAF_MAGIC) {
            if (damaged_leaves_out) (*damaged_leaves_out)++;
            continue;
        }

        const zap_leaf_chunk_t *chunks = (const zap_leaf_chunk_t *)(leaf_buf + chunks_off);
        for (uint32_t ci = 0; ci < num_chunks && !stop; ci++) {
            if (chunks[ci].l_entry.le_type != ZAP_CHUNK_ENTRY)
                continue;
            const struct zap_leaf_entry *le = &chunks[ci].l_entry;
            if (le->le_name_numints == 0 || le->le_name_numints > 1024)
                continue;

            char name[1025];
            if (!zap_read_array_chunks(chunks, num_chunks, le->le_name_chunk,
                                       1, le->le_name_numints, (uint8_t *)name, 1024))
                continue;
            name[le->le_name_numints] = '\0';

            uint8_t val_stack[8192];
            size_t vbytes = (size_t)le->le_value_intlen * (size_t)le->le_value_numints;
            if (vbytes > sizeof(val_stack))
                continue;
            if (!zap_read_array_chunks(chunks, num_chunks, le->le_value_chunk,
                                       le->le_value_intlen, le->le_value_numints,
                                       val_stack, sizeof(val_stack)))
                continue;

            stop = cb(name, le->le_value_intlen, le->le_value_numints, val_stack, ctx);
        }
    }

    free(leaf_buf);
    free(leaf_ids);
    return 0;
}

typedef struct zap_lookup_ctx {
    const char *key;
    uint64_t    val;
    bool        found;
} zap_lookup_ctx_t;

static int zap_lookup_cb(const char *name, uint8_t int_size, uint32_t num_ints,
                         const void *values, void *arg) {
    zap_lookup_ctx_t *lc = (zap_lookup_ctx_t *)arg;
    if (strcmp(name, lc->key) == 0 && num_ints >= 1) {
        if (int_size == 8) lc->val = *(const uint64_t *)values;
        else if (int_size == 4) lc->val = *(const uint32_t *)values;
        else if (int_size == 2) lc->val = *(const uint16_t *)values;
        else if (int_size == 1) lc->val = *(const uint8_t *)values;
        lc->found = true;
        return 1;
    }
    return 0;
}

bool zfs_zap_lookup_u64(zfs_pool_t *pool, const dnode_phys_t *dnp,
                        const char *key, uint64_t *val_out) {
    zap_lookup_ctx_t lc = { .key = key, .val = 0, .found = false };
    if (zfs_zap_iter(pool, dnp, zap_lookup_cb, &lc, NULL) != 0)
        return false;
    if (lc.found && val_out)
        *val_out = lc.val;
    return lc.found;
}

/* ==================== SA (System Attributes) Loader ==================== */

static int sa_reg_cb(const char *name, uint8_t int_size, uint32_t num_ints,
                     const void *values, void *arg) {
    zfs_sa_ctx_t *sa = (zfs_sa_ctx_t *)arg;
    if (int_size != 8 || num_ints < 1) return 0;

    uint64_t v = *(const uint64_t *)values;
    uint16_t attr_num = SA_ATTR_NUM(v);
    uint16_t attr_len = SA_ATTR_LENGTH(v);

    if (attr_num < SA_MAX_ATTRS) {
        sa->attr_present[attr_num] = true;
        sa->attr_len[attr_num] = attr_len;

        if (strcmp(name, "ZPL_MODE") == 0) sa->id_mode = attr_num;
        else if (strcmp(name, "ZPL_SIZE") == 0) sa->id_size = attr_num;
        else if (strcmp(name, "ZPL_MTIME") == 0) sa->id_mtime = attr_num;
        else if (strcmp(name, "ZPL_UID") == 0) sa->id_uid = attr_num;
        else if (strcmp(name, "ZPL_GID") == 0) sa->id_gid = attr_num;
        else if (strcmp(name, "ZPL_PARENT") == 0) sa->id_parent = attr_num;
        else if (strcmp(name, "ZPL_LINKS") == 0) sa->id_links = attr_num;
        else if (strcmp(name, "ZPL_SYMLINK") == 0) sa->id_symlink = attr_num;
    }
    return 0;
}

static int sa_layout_cb(const char *name, uint8_t int_size, uint32_t num_ints,
                        const void *values, void *arg) {
    zfs_sa_ctx_t *sa = (zfs_sa_ctx_t *)arg;
    if (int_size != 2 || num_ints == 0) return 0;

    char *endp = NULL;
    unsigned long lnum = strtoul(name, &endp, 10);
    if (!endp || *endp != '\0' || lnum >= SA_MAX_LAYOUTS)
        return 0;

    sa_layout_def_t *ld = &sa->layouts[lnum];
    free(ld->attrs);
    ld->attrs = malloc(num_ints * sizeof(uint16_t));
    if (!ld->attrs) return 0;

    memcpy(ld->attrs, values, num_ints * sizeof(uint16_t));
    ld->count = num_ints;
    ld->var_count = 0;
    for (uint32_t i = 0; i < num_ints; i++) {
        uint16_t a = ld->attrs[i];
        if (a < SA_MAX_ATTRS && sa->attr_present[a] && sa->attr_len[a] == 0)
            ld->var_count++;
    }
    ld->present = true;
    return 0;
}

void zfs_sa_init(zfs_pool_t *pool, const objset_phys_t *os, zfs_sa_ctx_t *sa) {
    memset(sa, 0, sizeof(*sa));
    sa->id_mode = sa->id_size = sa->id_mtime = -1;
    sa->id_uid = sa->id_gid = sa->id_parent = sa->id_links = sa->id_symlink = -1;

    zfs_dnode_buf_t master_dn, sa_master_dn, reg_dn, lay_dn;
    if (zfs_read_dnode(pool, &os->os_meta_dnode, MASTER_NODE_OBJ, &master_dn) != ZFS_IO_OK)
        return;

    uint64_t sa_master_obj = 0;
    if (!zfs_zap_lookup_u64(pool, &master_dn.dn, ZFS_SA_ATTRS, &sa_master_obj) || sa_master_obj == 0)
        return;

    if (zfs_read_dnode(pool, &os->os_meta_dnode, sa_master_obj, &sa_master_dn) != ZFS_IO_OK)
        return;

    uint64_t reg_obj = 0, lay_obj = 0;
    if (!zfs_zap_lookup_u64(pool, &sa_master_dn.dn, SA_REGISTRY, &reg_obj) ||
        !zfs_zap_lookup_u64(pool, &sa_master_dn.dn, SA_LAYOUTS, &lay_obj))
        return;

    if (zfs_read_dnode(pool, &os->os_meta_dnode, reg_obj, &reg_dn) != ZFS_IO_OK)
        return;
    zfs_zap_iter(pool, &reg_dn.dn, sa_reg_cb, sa, NULL);

    if (zfs_read_dnode(pool, &os->os_meta_dnode, lay_obj, &lay_dn) != ZFS_IO_OK)
        return;
    zfs_zap_iter(pool, &lay_dn.dn, sa_layout_cb, sa, NULL);

    sa->loaded = true;
}

void zfs_sa_free(zfs_sa_ctx_t *sa) {
    if (!sa) return;
    for (int i = 0; i < SA_MAX_LAYOUTS; i++) {
        free(sa->layouts[i].attrs);
        sa->layouts[i].attrs = NULL;
    }
    sa->loaded = false;
}

static bool sa_parse_buffer(const zfs_sa_ctx_t *sa, const uint8_t *buf, size_t len,
                            zfs_znode_stat_t *st) {
    if (!sa->loaded || len < sizeof(sa_hdr_phys_t))
        return false;

    const sa_hdr_phys_t *hdr = (const sa_hdr_phys_t *)buf;
    if (hdr->sa_magic != SA_MAGIC)
        return false;

    uint16_t lnum = SA_HDR_LAYOUT_NUM(hdr);
    size_t hdr_sz = SA_HDR_SIZE(hdr);
    if (lnum >= SA_MAX_LAYOUTS || !sa->layouts[lnum].present || hdr_sz < 8 || hdr_sz > len)
        return false;

    const sa_layout_def_t *ld = &sa->layouts[lnum];
    size_t off = P2ROUNDUP_U64(offsetof(sa_hdr_phys_t, sa_lengths) +
                               sizeof(uint16_t) * ld->var_count, 8);
    if (off < hdr_sz) off = hdr_sz;

    uint32_t var_idx = 0;
    for (uint32_t i = 0; i < ld->count; i++) {
        uint16_t attr = ld->attrs[i];
        if (attr >= SA_MAX_ATTRS || !sa->attr_present[attr])
            return false;

        uint16_t alen = sa->attr_len[attr];
        if (alen == 0) {
            if (offsetof(sa_hdr_phys_t, sa_lengths) + (var_idx + 1) * sizeof(uint16_t) > len)
                return false;
            alen = hdr->sa_lengths[var_idx++];
        }

        if (off + alen > len)
            break;

        const uint8_t *p = buf + off;
        if ((int)attr == sa->id_mode && alen >= 8) st->mode = le64_read(p);
        else if ((int)attr == sa->id_size && alen >= 8) st->size = le64_read(p);
        else if ((int)attr == sa->id_mtime && alen >= 16) {
            st->mtime_sec = le64_read(p);
            st->mtime_nsec = le64_read(p + 8);
        } else if ((int)attr == sa->id_uid && alen >= 8) st->uid = le64_read(p);
        else if ((int)attr == sa->id_gid && alen >= 8) st->gid = le64_read(p);
        else if ((int)attr == sa->id_parent && alen >= 8) st->parent = le64_read(p);
        else if ((int)attr == sa->id_links && alen >= 8) st->links = le64_read(p);
        else if ((int)attr == sa->id_symlink && alen > 0) {
            size_t cp = alen < sizeof(st->symlink) - 1 ? alen : sizeof(st->symlink) - 1;
            memcpy(st->symlink, p, cp);
            st->symlink[cp] = '\0';
            st->has_symlink = true;
        }

        off = P2ROUNDUP_U64(off + alen, 8);
    }

    st->valid = true;
    return true;
}

bool zfs_sa_parse_znode(zfs_pool_t *pool, const zfs_sa_ctx_t *sa,
                        const zfs_dnode_buf_t *dnb, zfs_znode_stat_t *st) {
    memset(st, 0, sizeof(*st));
    const dnode_phys_t *dnp = &dnb->dn;
    size_t max_b = dn_max_bonus_len(dnp);
    size_t blen = dnp->dn_bonuslen;
    if (blen > max_b) blen = max_b;

    const uint8_t *bonus = dn_bonus_ptr(dnp);
    if ((size_t)(bonus - dnb->raw) + blen > dnb->size)
        return false;

    if (dnp->dn_bonustype == DMU_OT_ZNODE && blen >= sizeof(znode_phys_legacy_t)) {
        const znode_phys_legacy_t *zp = (const znode_phys_legacy_t *)bonus;
        st->mode = zp->zp_mode;
        st->size = zp->zp_size;
        st->mtime_sec = zp->zp_mtime[0];
        st->mtime_nsec = zp->zp_mtime[1];
        st->uid = zp->zp_uid;
        st->gid = zp->zp_gid;
        st->parent = zp->zp_parent;
        st->links = zp->zp_links;
        st->valid = true;
        return true;
    }

    if (dnp->dn_bonustype == DMU_OT_SA) {
        bool ok = sa_parse_buffer(sa, bonus, blen, st);
        /* Also parse spill block if present (e.g. symlink or extended attrs spilled) */
        if ((dnp->dn_flags & DNODE_FLAG_SPILL_BLKPTR) &&
            dnb->size >= ((size_t)dnp->dn_extra_slots + 1) * DNODE_MIN_SIZE) {
            const blkptr_t *sbp = dn_spill_bp(dnp);
            if (!BP_IS_HOLE(sbp)) {
                size_t slen = (size_t)BP_GET_LSIZE(sbp);
                if (slen >= sizeof(sa_hdr_phys_t) && slen <= 131072) {
                    uint8_t *sbuf = malloc(slen);
                    if (sbuf) {
                        size_t sgot = 0;
                        if (zfs_read_bp(pool, sbp, sbuf, slen, &sgot, true) == ZFS_IO_OK) {
                            sa_parse_buffer(sa, sbuf, sgot, st);
                        }
                        free(sbuf);
                    }
                }
            }
        }
        return ok;
    }

    return false;
}
