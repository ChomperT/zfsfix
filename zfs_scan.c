/*
 * zfs_scan.c - Phase 0 (probe) and Phase 1 (scan) discovery & health audit
 */
#include "zfs_scan.h"
#include "zfs_crypto.h"

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

void zfs_fmt_bytes(uint64_t bytes, char *buf, size_t cap) {
    static const char *units[] = { "B", "KiB", "MiB", "GiB", "TiB", "PiB" };
    double v = (double)bytes;
    int u = 0;
    while (v >= 1024.0 && u < 5) {
        v /= 1024.0;
        u++;
    }
    if (u == 0)
        snprintf(buf, cap, "%llu B", (unsigned long long)bytes);
    else
        snprintf(buf, cap, "%.2f %s", v, units[u]);
}

void zfs_fmt_time(uint64_t ts, char *buf, size_t cap) {
    if (ts == 0) {
        snprintf(buf, cap, "n/a");
        return;
    }
    time_t t = (time_t)ts;
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(buf, cap, "%Y-%m-%d %H:%M:%S", &tm);
}

/* ==================== GPT Helpers ==================== */

static void fmt_guid(const uint8_t g[16], char out[40]) {
    snprintf(out, 40,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6],
             g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
}

static bool guid_is_zero(const uint8_t g[16]) {
    for (int i = 0; i < 16; i++)
        if (g[i] != 0) return false;
    return true;
}

typedef struct cur_part_info {
    uint64_t start_byte;
    uint64_t size_byte;
    char     type_guid[40];
} cur_part_info_t;

static int read_gpt_partitions(const zfs_disk_t *disk, cur_part_info_t *parts, int max_parts) {
    uint8_t sec[512];
    if (zfs_disk_pread(disk, sec, sizeof(sec), 512) != sizeof(sec))
        return 0;

    gpt_hdr_t hdr;
    memcpy(&hdr, sec, sizeof(hdr));
    if (memcmp(hdr.signature, "EFI PART", 8) != 0)
        return 0;

    uint32_t nent = hdr.num_part_entries;
    uint32_t esz = hdr.part_entry_size;
    if (nent == 0 || nent > 1024 || esz < sizeof(gpt_ent_t) || esz > 512)
        return 0;

    size_t tbl_sz = (size_t)nent * esz;
    uint8_t *tbl = malloc(tbl_sz);
    if (!tbl) return 0;

    if (zfs_disk_pread(disk, tbl, tbl_sz, hdr.part_entry_lba * 512ULL) != (ssize_t)tbl_sz) {
        free(tbl);
        return 0;
    }

    int count = 0;
    for (uint32_t i = 0; i < nent && count < max_parts; i++) {
        gpt_ent_t ent;
        memcpy(&ent, tbl + (size_t)i * esz, sizeof(ent));
        if (guid_is_zero(ent.type_guid)) continue;
        parts[count].start_byte = ent.start_lba * 512ULL;
        parts[count].size_byte = (ent.end_lba - ent.start_lba + 1ULL) * 512ULL;
        fmt_guid(ent.type_guid, parts[count].type_guid);
        count++;
    }
    free(tbl);
    return count;
}

/* ==================== Dataset Enumeration from MOS ==================== */

typedef struct ds_enum_ctx {
    zfs_pool_t          *pool;
    zfs_dataset_entry_t *arr;
    int                  count;
    int                  max_out;
    const char          *parent_prefix;
} ds_enum_ctx_t;

static void inspect_dataset_obj(zfs_pool_t *pool, const char *full_name,
                                uint64_t dsl_dir_obj, uint64_t ds_obj,
                                uint64_t used_bytes, bool is_snap,
                                zfs_dataset_entry_t *out, int *count, int max_out) {
    if (*count >= max_out || ds_obj == 0) return;

    zfs_dnode_buf_t ds_dn;
    if (zfs_read_dnode(pool, &pool->mos.os_meta_dnode, ds_obj, &ds_dn) != ZFS_IO_OK)
        return;
    if (ds_dn.dn.dn_bonustype != DMU_OT_DSL_DATASET ||
        ds_dn.dn.dn_bonuslen < sizeof(dsl_dataset_phys_t))
        return;

    const dsl_dataset_phys_t *dsp = (const dsl_dataset_phys_t *)dn_bonus_ptr(&ds_dn.dn);
    zfs_dataset_entry_t *e = &out[(*count)++];
    memset(e, 0, sizeof(*e));
    snprintf(e->name, sizeof(e->name), "%s", full_name);
    e->dsl_dir_obj = dsl_dir_obj;
    e->dataset_obj = ds_obj;
    e->creation_time = dsp->ds_creation_time;
    e->referenced_bytes = dsp->ds_referenced_bytes;
    e->used_bytes = used_bytes;
    e->is_snapshot = is_snap;
    e->ds_bp = dsp->ds_bp;

    if (!BP_IS_HOLE(&dsp->ds_bp)) {
        objset_phys_t os;
        size_t got = 0;
        if (zfs_read_bp(pool, &dsp->ds_bp, &os, sizeof(os), &got, true) == ZFS_IO_OK &&
            got >= OBJSET_PHYS_SIZE_V1) {
            e->objset_ok = true;
            e->os_type = os.os_type;
            if (os.os_type == DMU_OST_ZFS) {
                zfs_dnode_buf_t master_dn, root_dn;
                uint64_t root_obj = 0;
                if (zfs_read_dnode(pool, &os.os_meta_dnode, MASTER_NODE_OBJ, &master_dn) == ZFS_IO_OK &&
                    zfs_zap_lookup_u64(pool, &master_dn.dn, ZFS_ROOT_OBJ, &root_obj) &&
                    root_obj != 0) {
                    e->root_obj = root_obj;
                    if (zfs_read_dnode(pool, &os.os_meta_dnode, root_obj, &root_dn) == ZFS_IO_OK) {
                        size_t rbs = (size_t)root_dn.dn.dn_datablkszsec << 9;
                        if (rbs >= 512 && rbs <= 131072) {
                            uint8_t *rb = malloc(rbs);
                            if (rb) {
                                size_t rgot = 0;
                                if (zfs_read_dnode_block(pool, &root_dn.dn, 0, rb, rbs, &rgot, true) == ZFS_IO_OK)
                                    e->root_dir_ok = true;
                                free(rb);
                            }
                        }
                    }
                }
            }
        }
    }
}

typedef struct snap_cb_ctx {
    zfs_pool_t          *pool;
    const char          *base_name;
    uint64_t             dsl_dir_obj;
    zfs_dataset_entry_t *arr;
    int                 *count;
    int                  max_out;
} snap_cb_ctx_t;

static int snap_zap_cb(const char *name, uint8_t int_size, uint32_t num_ints,
                       const void *values, void *arg) {
    snap_cb_ctx_t *sc = (snap_cb_ctx_t *)arg;
    if (int_size != 8 || num_ints < 1) return 0;
    uint64_t snap_obj = *(const uint64_t *)values;
    char full[512];
    snprintf(full, sizeof(full), "%s@%s", sc->base_name, name);
    inspect_dataset_obj(sc->pool, full, sc->dsl_dir_obj, snap_obj, 0, true,
                        sc->arr, sc->count, sc->max_out);
    return 0;
}

static void walk_dsl_dir(zfs_pool_t *pool, uint64_t dir_obj, const char *name,
                         zfs_dataset_entry_t *arr, int *count, int max_out, int depth);

static int child_dir_cb(const char *name, uint8_t int_size, uint32_t num_ints,
                        const void *values, void *arg) {
    ds_enum_ctx_t *dc = (ds_enum_ctx_t *)arg;
    if (int_size != 8 || num_ints < 1) return 0;
    /* Skip internal hidden DSL dirs like $MOS, $FREE, $ORIGIN */
    if (name[0] == '$') return 0;

    uint64_t child_obj = *(const uint64_t *)values;
    char full[512];
    if (dc->parent_prefix && dc->parent_prefix[0])
        snprintf(full, sizeof(full), "%s/%s", dc->parent_prefix, name);
    else
        snprintf(full, sizeof(full), "%s", name);

    walk_dsl_dir(dc->pool, child_obj, full, dc->arr, &dc->count, dc->max_out, 1);
    return 0;
}

static void walk_dsl_dir(zfs_pool_t *pool, uint64_t dir_obj, const char *name,
                         zfs_dataset_entry_t *arr, int *count, int max_out, int depth) {
    if (depth > 32 || *count >= max_out || dir_obj == 0) return;

    zfs_dnode_buf_t dir_dn;
    if (zfs_read_dnode(pool, &pool->mos.os_meta_dnode, dir_obj, &dir_dn) != ZFS_IO_OK)
        return;
    if (dir_dn.dn.dn_bonustype != DMU_OT_DSL_DIR ||
        dir_dn.dn.dn_bonuslen < sizeof(dsl_dir_phys_t))
        return;

    const dsl_dir_phys_t *ddp = (const dsl_dir_phys_t *)dn_bonus_ptr(&dir_dn.dn);
    if (ddp->dd_head_dataset_obj != 0) {
        int before = *count;
        inspect_dataset_obj(pool, name, dir_obj, ddp->dd_head_dataset_obj,
                            ddp->dd_used_bytes, false, arr, count, max_out);
        /* Enumerate snapshots of this head dataset */
        if (*count > before) {
            zfs_dnode_buf_t ds_dn;
            if (zfs_read_dnode(pool, &pool->mos.os_meta_dnode, ddp->dd_head_dataset_obj, &ds_dn) == ZFS_IO_OK &&
                ds_dn.dn.dn_bonuslen >= sizeof(dsl_dataset_phys_t)) {
                const dsl_dataset_phys_t *dsp = (const dsl_dataset_phys_t *)dn_bonus_ptr(&ds_dn.dn);
                if (dsp->ds_snapnames_zapobj != 0) {
                    zfs_dnode_buf_t sz_dn;
                    if (zfs_read_dnode(pool, &pool->mos.os_meta_dnode, dsp->ds_snapnames_zapobj, &sz_dn) == ZFS_IO_OK) {
                        snap_cb_ctx_t sc = {
                            .pool = pool, .base_name = name, .dsl_dir_obj = dir_obj,
                            .arr = arr, .count = count, .max_out = max_out
                        };
                        zfs_zap_iter(pool, &sz_dn.dn, snap_zap_cb, &sc, NULL);
                    }
                }
            }
        }
    }

    if (ddp->dd_child_dir_zapobj != 0) {
        zfs_dnode_buf_t child_zap_dn;
        if (zfs_read_dnode(pool, &pool->mos.os_meta_dnode, ddp->dd_child_dir_zapobj, &child_zap_dn) == ZFS_IO_OK) {
            ds_enum_ctx_t dc = {
                .pool = pool, .arr = arr, .count = *count,
                .max_out = max_out, .parent_prefix = name
            };
            zfs_zap_iter(pool, &child_zap_dn.dn, child_dir_cb, &dc, NULL);
            *count = dc.count;
        }
    }
}

int zfs_enumerate_datasets(zfs_pool_t *pool, zfs_dataset_entry_t *out, int max_out) {
    if (!pool || !pool->has_mos) return 0;

    zfs_dnode_buf_t dir_obj_dn;
    if (zfs_read_dnode(pool, &pool->mos.os_meta_dnode, DMU_POOL_DIRECTORY_OBJECT, &dir_obj_dn) != ZFS_IO_OK)
        return 0;

    uint64_t root_ds_dir = 0;
    if (!zfs_zap_lookup_u64(pool, &dir_obj_dn.dn, DMU_POOL_ROOT_DATASET, &root_ds_dir) || root_ds_dir == 0)
        return 0;

    /* Try to get pool name from MOS config object */
    char root_name[256] = "pool";
    uint64_t cfg_obj = 0;
    if (zfs_zap_lookup_u64(pool, &dir_obj_dn.dn, DMU_POOL_CONFIG, &cfg_obj) && cfg_obj != 0) {
        zfs_dnode_buf_t cfg_dn;
        if (zfs_read_dnode(pool, &pool->mos.os_meta_dnode, cfg_obj, &cfg_dn) == ZFS_IO_OK) {
            size_t bsz = (size_t)cfg_dn.dn.dn_datablkszsec << 9;
            if (bsz >= 512 && bsz <= 262144) {
                uint8_t *cbuf = malloc(bsz);
                if (cbuf) {
                    size_t cgot = 0;
                    if (zfs_read_dnode_block(pool, &cfg_dn.dn, 0, cbuf, bsz, &cgot, true) == ZFS_IO_OK) {
                        zfs_label_info_t li;
                        if (zfs_nvlist_parse_label(cbuf, cgot, &li) && li.name[0])
                            snprintf(root_name, sizeof(root_name), "%s", li.name);
                    }
                    free(cbuf);
                }
            }
        }
    }

    int count = 0;
    walk_dsl_dir(pool, root_ds_dir, root_name, out, &count, max_out, 0);
    return count;
}

/* ==================== Label & Uberblock Inspection Helpers ==================== */

static bool ub_looks_valid(const uberblock_t *ub) {
    if (ub->ub_magic != UBERBLOCK_MAGIC) return false;
    if (ub->ub_version == 0 || ub->ub_version > 50000) return false;
    if (ub->ub_txg == 0 || ub->ub_txg > (1ULL << 48)) return false;
    /* Timestamp between 2005 and 2040 (or 0) */
    if (ub->ub_timestamp != 0 && (ub->ub_timestamp < 1100000000ULL || ub->ub_timestamp > 2250000000ULL))
        return false;
    if (BP_IS_HOLE(&ub->ub_rootbp) || BP_IS_EMBEDDED(&ub->ub_rootbp))
        return false;
    if (BP_GET_TYPE(&ub->ub_rootbp) != DMU_OT_OBJSET)
        return false;
    if (BP_GET_LEVEL(&ub->ub_rootbp) != 0)
        return false;
    uint64_t lsize = BP_GET_LSIZE(&ub->ub_rootbp);
    if (lsize != 1024 && lsize != 2048 && lsize != 4096)
        return false;
    return true;
}

/* Verify which label index (0..3) a vdev_phys block belongs to and compute exact part_start/psize */
static int verify_label_geometry(const uint8_t *vdev_phys_buf, uint64_t phys_disk_off,
                                 const zfs_label_info_t *li, uint64_t disk_size,
                                 uint64_t *out_part_start, uint64_t *out_psize) {
    if (li->asize == 0) return -1;
    uint64_t psize = li->asize + VDEV_LABEL_START_SIZE + VDEV_LABEL_END_SIZE;
    if (psize < SPA_MINDEVSIZE || psize > disk_size + VDEV_LABEL_SIZE)
        return -1;

    uint64_t lbl_disk_off = (phys_disk_off >= VDEV_SKIP_SIZE) ? (phys_disk_off - VDEV_SKIP_SIZE) : 0;

    for (int l = 0; l < 4; l++) {
        uint64_t expected_rel = vdev_label_offset(psize, l, VDEV_SKIP_SIZE);
        zio_cksum_t ver = {{ expected_rel, 0, 0, 0 }};
        if (zfs_verify_embedded_checksum(vdev_phys_buf, VDEV_PHYS_SIZE, &ver)) {
            uint64_t lbl_rel = vdev_label_offset(psize, l, 0);
            if (lbl_disk_off >= lbl_rel) {
                *out_part_start = lbl_disk_off - lbl_rel;
                *out_psize = psize;
                return l;
            }
        }
    }

    /* Fallback without label checksum match (e.g. minor corruption in tail of vdev_phys) */
    if (lbl_disk_off < disk_size / 2) {
        *out_part_start = lbl_disk_off;
        *out_psize = psize;
        return 0;
    } else if (lbl_disk_off >= li->asize + VDEV_LABEL_START_SIZE) {
        uint64_t cand_l2 = lbl_disk_off - (li->asize + VDEV_LABEL_START_SIZE);
        uint64_t cand_l3 = (cand_l2 >= VDEV_LABEL_SIZE) ? (cand_l2 - VDEV_LABEL_SIZE) : cand_l2;
        /* Prefer 1 MiB aligned candidate */
        if ((cand_l2 % (1ULL << 20)) == 0) {
            *out_part_start = cand_l2;
            *out_psize = psize;
            return 2;
        }
        *out_part_start = cand_l3;
        *out_psize = psize;
        return 3;
    }
    return -1;
}

/* Inspect current FreeBSD ZFS partition to identify the NEW pool's GUID and written data size */
static void inspect_current_zfs_part(const zfs_disk_t *disk, uint64_t part_start, uint64_t part_size,
                                     uint64_t *new_guid_out, char *new_name_out, size_t name_cap) {
    if (new_guid_out) *new_guid_out = 0;
    if (new_name_out && name_cap) new_name_out[0] = '\0';

    uint8_t *lbuf = malloc(VDEV_LABEL_SIZE);
    if (!lbuf) return;

    uint64_t psize = P2ALIGN_U64(part_size, VDEV_LABEL_SIZE);
    zfs_label_info_t li;
    memset(&li, 0, sizeof(li));
    uberblock_t best_ub;
    memset(&best_ub, 0, sizeof(best_ub));

    for (int l = 0; l < 4; l++) {
        uint64_t loff = part_start + vdev_label_offset(psize, l, 0);
        if (zfs_disk_pread(disk, lbuf, VDEV_LABEL_SIZE, loff) != VDEV_LABEL_SIZE)
            continue;
        if (!li.valid) {
            zfs_nvlist_parse_label(lbuf + VDEV_SKIP_SIZE, VDEV_PHYS_SIZE - sizeof(zio_eck_t), &li);
        }
        for (size_t off = 0; off < VDEV_UBERBLOCK_RING; off += 1024) {
            uberblock_t ub;
            memcpy(&ub, lbuf + VDEV_SKIP_SIZE + VDEV_PHYS_SIZE + off, sizeof(ub));
            if (ub_looks_valid(&ub) && ub.ub_txg > best_ub.ub_txg)
                best_ub = ub;
        }
    }
    free(lbuf);

    if (li.valid) {
        if (new_guid_out) *new_guid_out = li.pool_guid;
        if (new_name_out && name_cap) snprintf(new_name_out, name_cap, "%s", li.name);

        char tbuf[64], szbuf[64], abuf[64];
        zfs_fmt_time(best_ub.ub_timestamp, tbuf, sizeof(tbuf));
        zfs_fmt_bytes(psize, szbuf, sizeof(szbuf));
        printf("  Current ZFS partition @ offset %llu (%s):\n",
               (unsigned long long)part_start, szbuf);
        printf("    Pool name : %s\n", li.name);
        printf("    Pool GUID : 0x%016llx (%llu)\n",
               (unsigned long long)li.pool_guid, (unsigned long long)li.pool_guid);
        printf("    ashift    : %llu  |  latest TXG: %llu  |  time: %s\n",
               (unsigned long long)li.ashift,
               (unsigned long long)best_ub.ub_txg, tbuf);

        /* Check how much data FreeBSD actually wrote into this new pool! */
        if (best_ub.ub_txg > 0) {
            zfs_pool_t npool;
            zfs_pool_init(&npool, (zfs_disk_t *)disk, part_start, psize, li.ashift ? li.ashift : 12);
            if (zfs_pool_load_mos(&npool, &best_ub.ub_rootbp) == ZFS_IO_OK) {
                zfs_dataset_entry_t dsets[32];
                int nds = zfs_enumerate_datasets(&npool, dsets, 32);
                uint64_t total_used = 0;
                printf("    Datasets in new '%s' (%d):\n", li.name, nds);
                for (int i = 0; i < nds; i++) {
                    if (dsets[i].is_snapshot) continue;
                    zfs_fmt_bytes(dsets[i].used_bytes, abuf, sizeof(abuf));
                    char rbuf[64];
                    zfs_fmt_bytes(dsets[i].referenced_bytes, rbuf, sizeof(rbuf));
                    printf("      - %-32s  used=%-10s  ref=%s\n", dsets[i].name, abuf, rbuf);
                    if (i == 0) total_used = dsets[i].used_bytes;
                }
                zfs_fmt_bytes(total_used, abuf, sizeof(abuf));
                printf("    ==> Estimated data written by FreeBSD into '%s': %s\n", li.name, abuf);
            }
            zfs_pool_destroy(&npool);
        }
    }
}

/* ==================== Phase 0: Probe ==================== */

static bool block_is_all_zero(const uint8_t *buf, size_t len) {
    const uint64_t *p = (const uint64_t *)buf;
    size_t n = len / 8;
    for (size_t i = 0; i < n; i++)
        if (p[i] != 0) return false;
    return true;
}

/* Scan a byte range [start_off, end_off) in 4K chunks for XDR vdev_phys nvlists */
typedef struct label_hit {
    uint64_t         nv_disk_off;
    uint64_t         lbl_disk_off;
    uint64_t         part_start;
    uint64_t         psize;
    int              label_idx;
    bool             cksum_valid;
    zfs_label_info_t info;
} label_hit_t;

static int scan_region_for_labels(const zfs_disk_t *disk, uint64_t start_off, uint64_t end_off,
                                  uint64_t ignore_guid, const char *target_pool,
                                  label_hit_t *hits, int max_hits) {
    if (end_off > disk->size) end_off = disk->size;
    if (start_off >= end_off) return 0;

    const size_t chunk_sz = 4ULL << 20; /* 4 MiB chunks */
    uint8_t *buf = malloc(chunk_sz + VDEV_PHYS_SIZE);
    if (!buf) return 0;

    int found = 0;
    for (uint64_t pos = start_off; pos < end_off && found < max_hits; pos += chunk_sz) {
        size_t to_read = (size_t)((end_off - pos < chunk_sz + VDEV_PHYS_SIZE)
                                  ? (end_off - pos) : (chunk_sz + VDEV_PHYS_SIZE));
        to_read = (size_t)P2ALIGN_U64(to_read, disk->sectorsize);
        if (to_read < VDEV_PHYS_SIZE) break;

        ssize_t r = zfs_disk_pread(disk, buf, to_read, pos);
        if (r < (ssize_t)VDEV_PHYS_SIZE) continue;

        size_t limit = (size_t)r - VDEV_PHYS_SIZE;
        if (limit > chunk_sz) limit = chunk_sz;

        /* vdev_phys always starts at 16 KiB into a 256 KiB label, on at least 4K (often 512B) alignment */
        for (size_t off = 0; off <= limit && found < max_hits; off += 4096) {
            const uint8_t *p = buf + off;
            /* Fast 12-byte magic filter for OpenZFS XDR nvlist:
             * nvs_header: 01 01 00 00 (XDR, LE)
             * nvl_ver=0 : 00 00 00 00
             * nvl_flag=1: 00 00 00 01 */
            if (p[0] != 0x01 || p[1] != 0x01 || p[2] != 0x00 || p[3] != 0x00 ||
                p[4] != 0x00 || p[5] != 0x00 || p[6] != 0x00 || p[7] != 0x00 ||
                p[8] != 0x00 || p[9] != 0x00 || p[10] != 0x00 || p[11] != 0x01) {
                continue;
            }

            zfs_label_info_t li;
            if (!zfs_nvlist_parse_label(p, VDEV_PHYS_SIZE - sizeof(zio_eck_t), &li))
                continue;

            if (ignore_guid && li.pool_guid == ignore_guid)
                continue;
            if (target_pool && target_pool[0] && strcmp(li.name, target_pool) != 0)
                continue;

            uint64_t nv_off = pos + off;
            uint64_t pstart = 0, psize = 0;
            int lidx = verify_label_geometry(p, nv_off, &li, disk->size, &pstart, &psize);

            /* Check embedded label checksum validity */
            bool ck_ok = false;
            if (lidx >= 0 && psize > 0) {
                uint64_t exp_rel = vdev_label_offset(psize, lidx, VDEV_SKIP_SIZE);
                zio_cksum_t ver = {{ exp_rel, 0, 0, 0 }};
                ck_ok = zfs_verify_embedded_checksum(p, VDEV_PHYS_SIZE, &ver);
            }

            label_hit_t *h = &hits[found++];
            memset(h, 0, sizeof(*h));
            h->nv_disk_off = nv_off;
            h->lbl_disk_off = (nv_off >= VDEV_SKIP_SIZE) ? (nv_off - VDEV_SKIP_SIZE) : 0;
            h->part_start = pstart;
            h->psize = psize;
            h->label_idx = lidx;
            h->cksum_valid = ck_ok;
            h->info = li;
        }
    }

    free(buf);
    return found;
}

int zfs_cmd_probe(const char *disk_path, const char *target_pool) {
    zfs_disk_t disk;
    int rc = zfs_disk_open_ro(disk_path, &disk);
    if (rc != 0) {
        fprintf(stderr, "ERROR: cannot open %s read-only: %s\n", disk_path, strerror(-rc));
        fprintf(stderr, "Hint: raw disk access on FreeBSD requires root (run with sudo).\n");
        return 1;
    }

    char szbuf[64];
    zfs_fmt_bytes(disk.size, szbuf, sizeof(szbuf));
    printf("=================================================================\n");
    printf(" zfsfix Phase 0: Read-Only Probe (ZERO WRITES)\n");
    printf("=================================================================\n");
    printf("Device      : %s\n", disk.path);
    printf("Size        : %llu bytes (%s)  |  Sector size: %u B\n",
           (unsigned long long)disk.size, szbuf, disk.sectorsize);
    printf("Target pool : %s\n\n", (target_pool && target_pool[0]) ? target_pool : "<any non-current>");

    /* 1. GPT Partition Table */
    printf("[1] Current GPT Partition Table:\n");
    cur_part_info_t parts[16];
    int nparts = read_gpt_partitions(&disk, parts, 16);
    uint64_t new_pool_guid = 0;
    char new_pool_name[256] = "";

    for (int i = 0; i < nparts; i++) {
        char psz[64];
        zfs_fmt_bytes(parts[i].size_byte, psz, sizeof(psz));
        printf("  p%d: start=%12llu (LBA %10llu)  size=%-10s  type=%s\n",
               i + 1,
               (unsigned long long)parts[i].start_byte,
               (unsigned long long)(parts[i].start_byte / 512ULL),
               psz, parts[i].type_guid);
    }

    /* 2. Inspect current FreeBSD ZFS partition */
    printf("\n[2] Current (Overwrite) ZFS Pool Inspection:\n");
    for (int i = 0; i < nparts; i++) {
        /* FreeBSD ZFS GPT type: 516e7cba-6ecf-11d6-8ff8-00022d09712b */
        if (strcasecmp(parts[i].type_guid, "516e7cba-6ecf-11d6-8ff8-00022d09712b") == 0 ||
            parts[i].size_byte > (1ULL << 30)) {
            uint64_t g = 0;
            char nm[256] = "";
            inspect_current_zfs_part(&disk, parts[i].start_byte, parts[i].size_byte,
                                     &g, nm, sizeof(nm));
            if (g != 0 && new_pool_guid == 0) {
                new_pool_guid = g;
                snprintf(new_pool_name, sizeof(new_pool_name), "%s", nm);
            }
        }
    }

    /* 3. TRIM / NVMe Deallocate Sampling Check */
    printf("\n[3] NVMe TRIM / Data Presence Sampling Check:\n");
    const int n_samples = 512;
    int nonzero_cnt = 0;
    uint64_t sample_start = (disk.size > (512ULL << 20)) ? (300ULL << 20) : 0;
    uint64_t sample_span = (disk.size > sample_start + (64ULL << 20))
                           ? (disk.size - sample_start - (64ULL << 20)) : disk.size;
    uint8_t sblk[4096];
    for (int i = 0; i < n_samples; i++) {
        uint64_t off = sample_start + (sample_span / (uint64_t)n_samples) * (uint64_t)i;
        off = P2ALIGN_U64(off, 4096);
        if (zfs_disk_pread(&disk, sblk, sizeof(sblk), off) == sizeof(sblk)) {
            if (!block_is_all_zero(sblk, sizeof(sblk)))
                nonzero_cnt++;
        }
    }
    double nz_pct = (100.0 * nonzero_cnt) / n_samples;
    printf("  Sampled %d x 4 KiB blocks across disk body: %d non-zero (%.1f%%)\n",
           n_samples, nonzero_cnt, nz_pct);
    if (nonzero_cnt == 0) {
        printf("  [!!!] WARNING: All sampled blocks are ZERO. Full-disk TRIM/wipe may have occurred!\n");
    } else if (nz_pct < 2.0) {
        printf("  [!] Sparse non-zero data detected (pool may have been lightly used or partially trimmed).\n");
    } else {
        printf("  [OK] Strong non-zero data presence! NO full-disk TRIM occurred!\n");
    }

    /* 4. Quick Old VDEV Label Hunt (first 64 MiB + last 64 MiB) */
    printf("\n[4] Quick Scan for Surviving Old ZFS VDEV Labels (head 64 MiB + tail 64 MiB):\n");
    label_hit_t hits[32];
    int nh = 0;
    nh += scan_region_for_labels(&disk, 0, 64ULL << 20, new_pool_guid, target_pool,
                                 hits + nh, 32 - nh);
    if (disk.size > (64ULL << 20)) {
        uint64_t tail_start = P2ALIGN_U64(disk.size - (64ULL << 20), 4096);
        nh += scan_region_for_labels(&disk, tail_start, disk.size, new_pool_guid, target_pool,
                                     hits + nh, 32 - nh);
    }

    if (nh == 0) {
        printf("  No old VDEV labels found in head/tail 64 MiB.\n");
        printf("  Next step: run `zfsfix scan %s --deep` to scan for old MOS/objset blocks.\n",
               disk_path);
    } else {
        printf("  [GREAT NEWS!] Found %d surviving old VDEV label(s)!\n", nh);
        for (int i = 0; i < nh; i++) {
            label_hit_t *h = &hits[i];
            char psz[64];
            zfs_fmt_bytes(h->psize, psz, sizeof(psz));
            printf("  Hit #%d: pool='%s'  guid=0x%016llx  L%d (%s)\n",
                   i + 1, h->info.name, (unsigned long long)h->info.pool_guid,
                   h->label_idx, h->cksum_valid ? "SHA256-VERIFIED" : "unverified");
            printf("          label_off=%llu  =>  part_start=%llu (LBA %llu)  psize=%s  ashift=%llu\n",
                   (unsigned long long)h->lbl_disk_off,
                   (unsigned long long)h->part_start,
                   (unsigned long long)(h->part_start / 512ULL),
                   psz, (unsigned long long)h->info.ashift);
            if (h->info.vdev_path[0]) {
                printf("          orig_path='%s'  whole_disk=%llu  label_txg=%llu\n",
                       h->info.vdev_path, (unsigned long long)h->info.whole_disk,
                       (unsigned long long)h->info.txg);
            }
        }
        printf("\n  Next step: run `zfsfix scan %s --pool %s --state %s.state` to audit all TXGs & datasets!\n",
               disk_path, hits[0].info.name, hits[0].info.name);
    }

    zfs_disk_close(&disk);
    return 0;
}

/* ==================== Phase 1: Scan & Health Audit ==================== */

static int txg_cand_cmp_desc(const void *a, const void *b) {
    const zfs_txg_candidate_t *ca = (const zfs_txg_candidate_t *)a;
    const zfs_txg_candidate_t *cb = (const zfs_txg_candidate_t *)b;
    if (ca->txg != cb->txg) return (ca->txg > cb->txg) ? -1 : 1;
    if (ca->part_start != cb->part_start) return (ca->part_start < cb->part_start) ? -1 : 1;
    return 0;
}

static void add_txg_cand(zfs_txg_candidate_t *arr, int *cnt, int max_cnt,
                         const zfs_txg_candidate_t *cand) {
    /* Deduplicate by (part_start, txg, rootbp dva0) */
    for (int i = 0; i < *cnt; i++) {
        if (arr[i].part_start == cand->part_start &&
            arr[i].txg == cand->txg &&
            arr[i].ub.ub_rootbp.blk_dva[0].dva_word[1] == cand->ub.ub_rootbp.blk_dva[0].dva_word[1]) {
            return;
        }
    }
    if (*cnt < max_cnt) {
        arr[(*cnt)++] = *cand;
    } else {
        /* Replace lowest TXG if this one is newer */
        int min_i = 0;
        for (int i = 1; i < *cnt; i++)
            if (arr[i].txg < arr[min_i].txg) min_i = i;
        if (cand->txg > arr[min_i].txg)
            arr[min_i] = *cand;
    }
}

/* Audit a candidate uberblock: load MOS + enumerate all datasets & check root dirs */
static void audit_txg_candidate(const zfs_disk_t *disk, zfs_txg_candidate_t *cand,
                                zfs_dataset_entry_t *ds_out, int max_ds) {
    zfs_pool_t pool;
    zfs_pool_init(&pool, (zfs_disk_t *)disk, cand->part_start, cand->psize, cand->ashift);

    if (zfs_pool_load_mos(&pool, &cand->ub.ub_rootbp) != ZFS_IO_OK) {
        zfs_pool_destroy(&pool);
        return;
    }
    cand->mos_ok = true;

    zfs_dnode_buf_t dir_dn;
    if (zfs_read_dnode(&pool, &pool.mos.os_meta_dnode, DMU_POOL_DIRECTORY_OBJECT, &dir_dn) == ZFS_IO_OK) {
        cand->mos_dir_ok = true;
    }

    zfs_dataset_entry_t *dsets = ds_out ? ds_out : malloc(MAX_DISCOVERED_DATASETS * sizeof(*dsets));
    if (dsets) {
        int nds = zfs_enumerate_datasets(&pool, dsets, ds_out ? max_ds : MAX_DISCOVERED_DATASETS);
        cand->datasets_total = nds;
        for (int i = 0; i < nds; i++) {
            if (dsets[i].objset_ok && (dsets[i].os_type != DMU_OST_ZFS || dsets[i].root_dir_ok))
                cand->datasets_ok++;
            if (!dsets[i].is_snapshot)
                cand->total_ref_bytes += dsets[i].referenced_bytes;
        }
        if (!ds_out) free(dsets);
    }

    cand->dva_failovers = pool.stat_dva_failovers;
    zfs_pool_destroy(&pool);
}

/* -------------------- Layer B: Multi-threaded Deep Metadata Scan -------------------- */

typedef struct deep_hit {
    uint64_t disk_off;
    uint64_t os_type;
    uint64_t birth_txg;
    bool     compressed_lz4;
    blkptr_t meta_bp0;
} deep_hit_t;

typedef struct deep_shared {
    const zfs_disk_t *disk;
    uint64_t          next_off;
    uint64_t          end_off;
    uint64_t          scanned_bytes;
    uint64_t          ignore_part_start;
    uint64_t          ignore_max_txg;
    pthread_mutex_t   lock;
    deep_hit_t       *hits;
    int               hit_cnt;
    int               hit_cap;
} deep_shared_t;

static bool check_objset_phys_candidate(const uint8_t *buf, size_t len, uint64_t *os_type_out,
                                        uint64_t *birth_out, blkptr_t *bp0_out) {
    if (len < 720) return false;
    const objset_phys_t *os = (const objset_phys_t *)buf;
    if (os->os_type != DMU_OST_META && os->os_type != DMU_OST_ZFS)
        return false;
    const dnode_phys_t *dn = &os->os_meta_dnode;
    if (dn->dn_type != DMU_OT_DNODE) return false;
    if (dn->dn_nlevels < 1 || dn->dn_nlevels > 7) return false;
    if (dn->dn_nblkptr < 1 || dn->dn_nblkptr > 3) return false;
    if (dn->dn_datablkszsec != 32) return false; /* 16 KiB dnode block */
    if (dn->dn_indblkshift < 12 || dn->dn_indblkshift > 17) return false;
    if (dn->dn_bonustype != 0 || dn->dn_bonuslen != 0) return false;

    const blkptr_t *bp0 = &dn->dn_blkptr[0];
    if (BP_IS_HOLE(bp0) || BP_IS_EMBEDDED(bp0)) return false;
    if (BP_GET_TYPE(bp0) != DMU_OT_DNODE) return false;
    if ((uint8_t)BP_GET_LEVEL(bp0) != (uint8_t)(dn->dn_nlevels - 1)) return false;
    if (DVA_GET_VDEV(&bp0->blk_dva[0]) != 0) return false;
    if (!DVA_IS_VALID(&bp0->blk_dva[0])) return false;

    uint64_t birth = BP_GET_LOGICAL_BIRTH(bp0);
    if (birth == 0 || birth > (1ULL << 48)) return false;

    *os_type_out = os->os_type;
    *birth_out = birth;
    *bp0_out = *bp0;
    return true;
}

static void *deep_scan_worker(void *arg) {
    deep_shared_t *sh = (deep_shared_t *)arg;
    const size_t chunk_sz = 16ULL << 20; /* 16 MiB per read */
    uint8_t *buf = malloc(chunk_sz);
    uint8_t dec[1024];
    if (!buf) return NULL;

    while (true) {
        pthread_mutex_lock(&sh->lock);
        uint64_t pos = sh->next_off;
        if (pos >= sh->end_off) {
            pthread_mutex_unlock(&sh->lock);
            break;
        }
        uint64_t len = (sh->end_off - pos < chunk_sz) ? (sh->end_off - pos) : chunk_sz;
        sh->next_off += len;
        pthread_mutex_unlock(&sh->lock);

        ssize_t r = zfs_disk_pread(sh->disk, buf, (size_t)len, pos);
        if (r < 4096) continue;

        for (size_t off = 0; off + 4096 <= (size_t)r; off += 4096) {
            const uint8_t *blk = buf + off;
            uint64_t os_type = 0, birth = 0;
            blkptr_t bp0;
            bool matched = false;
            bool is_lz4 = false;

            /* Fast check 1: uncompressed objset_phys_t (first byte dn_type == 10) */
            if (blk[0] == DMU_OT_DNODE && blk[1] >= 12 && blk[1] <= 17 &&
                blk[2] >= 1 && blk[2] <= 7 && blk[3] >= 1 && blk[3] <= 3) {
                if (check_objset_phys_candidate(blk, 4096, &os_type, &birth, &bp0)) {
                    matched = true;
                    is_lz4 = false;
                }
            }

            /* Fast check 2: LZ4-compressed objset_phys_t (BE32 c_len in 64..4092, tail zeroed) */
            if (!matched) {
                uint32_t clen = be32_read(blk);
                if (clen >= 64 && clen <= 4088) {
                    /* Quick check: last 8 bytes of 4K block are zero (OpenZFS zero-pads tail) */
                    if (le64_read(blk + 4088) == 0) {
                        int d = zfs_lz4_probe_partial(blk, 4096, dec, 720, sizeof(dec));
                        if (d >= 720 && check_objset_phys_candidate(dec, (size_t)d, &os_type, &birth, &bp0)) {
                            matched = true;
                            is_lz4 = true;
                        }
                    }
                }
            }

            if (matched) {
                pthread_mutex_lock(&sh->lock);
                if (sh->hit_cnt < sh->hit_cap) {
                    deep_hit_t *h = &sh->hits[sh->hit_cnt++];
                    h->disk_off = pos + off;
                    h->os_type = os_type;
                    h->birth_txg = birth;
                    h->compressed_lz4 = is_lz4;
                    h->meta_bp0 = bp0;
                }
                pthread_mutex_unlock(&sh->lock);
            }
        }

        pthread_mutex_lock(&sh->lock);
        sh->scanned_bytes += (uint64_t)r;
        uint64_t sc = sh->scanned_bytes;
        uint64_t tot = sh->end_off;
        int hc = sh->hit_cnt;
        pthread_mutex_unlock(&sh->lock);

        if ((sc % (1ULL << 30)) < chunk_sz) {
            fprintf(stderr, "\r  [deep-scan] %.1f GiB / %.1f GiB (%.1f%%)  objset hits: %d   ",
                    sc / (1024.0 * 1024.0 * 1024.0),
                    tot / (1024.0 * 1024.0 * 1024.0),
                    (100.0 * sc) / (double)tot, hc);
            fflush(stderr);
        }
    }

    free(buf);
    return NULL;
}

static int deep_hit_cmp_birth_desc(const void *a, const void *b) {
    const deep_hit_t *ha = (const deep_hit_t *)a;
    const deep_hit_t *hb = (const deep_hit_t *)b;
    if (ha->birth_txg != hb->birth_txg) return (ha->birth_txg > hb->birth_txg) ? -1 : 1;
    return (ha->disk_off < hb->disk_off) ? -1 : 1;
}

int zfs_cmd_scan(const char *disk_path, const char *target_pool,
                 const char *state_out_path, bool deep_scan, int threads) {
    zfs_disk_t disk;
    int rc = zfs_disk_open_ro(disk_path, &disk);
    if (rc != 0) {
        fprintf(stderr, "ERROR: cannot open %s read-only: %s\n", disk_path, strerror(-rc));
        return 1;
    }

    printf("=================================================================\n");
    printf(" zfsfix Phase 1: Deep ZFS Discovery & Metadata Audit (READ-ONLY)\n");
    printf("=================================================================\n");

    /* Identify current FreeBSD ZFS pool GUID so we skip it */
    cur_part_info_t parts[16];
    int nparts = read_gpt_partitions(&disk, parts, 16);
    uint64_t new_pool_guid = 0;
    uint64_t new_part_start = 0;
    for (int i = 0; i < nparts; i++) {
        if (strcasecmp(parts[i].type_guid, "516e7cba-6ecf-11d6-8ff8-00022d09712b") == 0) {
            uint64_t g = 0;
            char nm[256] = "";
            inspect_current_zfs_part(&disk, parts[i].start_byte, parts[i].size_byte,
                                     &g, nm, sizeof(nm));
            if (g != 0 && (!target_pool || strcmp(nm, target_pool) != 0)) {
                new_pool_guid = g;
                new_part_start = parts[i].start_byte;
            }
        }
    }

    /* Layer A: Scan head 512 MiB and tail 64 MiB for surviving old labels */
    printf("\n[Layer A] Scanning head 512 MiB & tail 64 MiB for old VDEV labels & uberblocks...\n");
    label_hit_t lhits[64];
    int nl = 0;
    uint64_t head_lim = (disk.size < (512ULL << 20)) ? disk.size : (512ULL << 20);
    nl += scan_region_for_labels(&disk, 0, head_lim, new_pool_guid, target_pool,
                                 lhits + nl, 64 - nl);
    if (disk.size > head_lim) {
        uint64_t tail_start = (disk.size > (64ULL << 20))
                              ? P2ALIGN_U64(disk.size - (64ULL << 20), 4096) : head_lim;
        if (tail_start < head_lim) tail_start = head_lim;
        nl += scan_region_for_labels(&disk, tail_start, disk.size, new_pool_guid, target_pool,
                                     lhits + nl, 64 - nl);
    }

    zfs_txg_candidate_t cands[MAX_DISCOVERED_TXGS];
    int ncands = 0;

    zfs_scan_state_t state;
    memset(&state, 0, sizeof(state));
    snprintf(state.disk_path, sizeof(state.disk_path), "%s", disk_path);
    state.disk_size = disk.size;

    uint8_t *lbuf = malloc(VDEV_LABEL_SIZE);
    if (!lbuf) {
        zfs_disk_close(&disk);
        return 1;
    }

    printf("  Found %d old VDEV label(s).\n", nl);
    for (int i = 0; i < nl; i++) {
        label_hit_t *h = &lhits[i];
        char psz[64];
        zfs_fmt_bytes(h->psize, psz, sizeof(psz));
        printf("  Label #%d: pool='%s' guid=0x%016llx L%d (%s) part_start=%llu (LBA %llu) psize=%s ashift=%llu\n",
               i + 1, h->info.name, (unsigned long long)h->info.pool_guid,
               h->label_idx, h->cksum_valid ? "VERIFIED" : "unverified",
               (unsigned long long)h->part_start,
               (unsigned long long)(h->part_start / 512ULL),
               psz, (unsigned long long)h->info.ashift);

        if (zfs_disk_pread(&disk, lbuf, VDEV_LABEL_SIZE, h->lbl_disk_off) != VDEV_LABEL_SIZE)
            continue;

        /* Save best verified nvlist for Phase 2 label synthesis */
        if (!state.has_nvlist || (h->cksum_valid && h->info.txg >= state.label_info.txg)) {
            memcpy(state.nvlist_raw, lbuf + VDEV_SKIP_SIZE, sizeof(state.nvlist_raw));
            state.nvlist_len = h->info.packed_len;
            state.has_nvlist = true;
            state.label_info = h->info;
            snprintf(state.pool_name, sizeof(state.pool_name), "%s", h->info.name);
            state.pool_guid = h->info.pool_guid;
            state.part_start = h->part_start;
            state.psize = h->psize;
            state.ashift = h->info.ashift ? h->info.ashift : 12;
        }

        /* Extract ALL uberblocks from this label's 128 KiB ring */
        for (size_t uoff = 0; uoff < VDEV_UBERBLOCK_RING; uoff += 1024) {
            uberblock_t ub;
            memcpy(&ub, lbuf + VDEV_SKIP_SIZE + VDEV_PHYS_SIZE + uoff, sizeof(ub));
            if (!ub_looks_valid(&ub)) continue;

            zfs_txg_candidate_t c;
            memset(&c, 0, sizeof(c));
            c.part_start = h->part_start;
            c.psize = h->psize;
            c.ashift = h->info.ashift ? h->info.ashift : 12;
            c.txg = ub.ub_txg;
            c.timestamp = ub.ub_timestamp;
            c.guid_sum = ub.ub_guid_sum;
            c.source_offset = h->lbl_disk_off + VDEV_SKIP_SIZE + VDEV_PHYS_SIZE + uoff;
            c.source_label = h->label_idx;
            c.ub = ub;
            add_txg_cand(cands, &ncands, MAX_DISCOVERED_TXGS, &c);
        }
    }
    free(lbuf);

    /* Sort discovered TXGs newest-first and audit each! */
    if (ncands > 0) {
        qsort(cands, (size_t)ncands, sizeof(cands[0]), txg_cand_cmp_desc);
        printf("\n[MOS & Dataset Audit] Auditing %d unique uberblock TXG(s) (newest -> oldest):\n", ncands);
        printf("  %-10s  %-19s  %-5s  %-8s  %-10s  %-12s  %s\n",
               "TXG", "TIMESTAMP", "LBL", "MOS", "DATASETS", "REF_DATA", "NOTES");
        printf("  --------------------------------------------------------------------------------------\n");

        int best_idx = -1;
        for (int i = 0; i < ncands; i++) {
            audit_txg_candidate(&disk, &cands[i], NULL, 0);
            char tbuf[32], rbuf[32];
            zfs_fmt_time(cands[i].timestamp, tbuf, sizeof(tbuf));
            zfs_fmt_bytes(cands[i].total_ref_bytes, rbuf, sizeof(rbuf));

            char ds_str[32];
            snprintf(ds_str, sizeof(ds_str), "%d/%d", cands[i].datasets_ok, cands[i].datasets_total);
            printf("  %-10llu  %-19s  L%-4d  %-8s  %-10s  %-12s  %s%s\n",
                   (unsigned long long)cands[i].txg,
                   tbuf,
                   cands[i].source_label,
                   cands[i].mos_ok ? (cands[i].mos_dir_ok ? "OK" : "PARTIAL") : "DAMAGED",
                   ds_str, rbuf,
                   cands[i].dva_failovers ? "DVA-failover-used " : "",
                   (best_idx < 0 && cands[i].mos_ok && cands[i].mos_dir_ok &&
                    cands[i].datasets_ok == cands[i].datasets_total && cands[i].datasets_total > 0)
                    ? "<-- BEST" : "");

            if (best_idx < 0 && cands[i].mos_ok && cands[i].mos_dir_ok && cands[i].datasets_ok > 0) {
                best_idx = i;
            }
        }

        if (best_idx >= 0) {
            zfs_txg_candidate_t *best = &cands[best_idx];
            state.part_start = best->part_start;
            state.psize = best->psize;
            state.ashift = best->ashift;
            state.best_txg = best->txg;
            state.best_timestamp = best->timestamp;
            state.best_ub = best->ub;

            printf("\n[Detailed Dataset Listing at Best TXG %llu]\n", (unsigned long long)best->txg);
            zfs_pool_t bpool;
            zfs_pool_init(&bpool, &disk, best->part_start, best->psize, best->ashift);
            if (zfs_pool_load_mos(&bpool, &best->ub.ub_rootbp) == ZFS_IO_OK) {
                zfs_dataset_entry_t *dsets = malloc(MAX_DISCOVERED_DATASETS * sizeof(*dsets));
                if (dsets) {
                    int nds = zfs_enumerate_datasets(&bpool, dsets, MAX_DISCOVERED_DATASETS);
                    for (int i = 0; i < nds; i++) {
                        char rbuf[32], tbuf[32];
                        zfs_fmt_bytes(dsets[i].referenced_bytes, rbuf, sizeof(rbuf));
                        zfs_fmt_time(dsets[i].creation_time, tbuf, sizeof(tbuf));
                        printf("  [%s] %-40s  type=%-4s  ref=%-10s  root=%s  created=%s\n",
                               (dsets[i].objset_ok && (dsets[i].os_type != DMU_OST_ZFS || dsets[i].root_dir_ok))
                               ? "OK " : "ERR",
                               dsets[i].name,
                               dsets[i].os_type == DMU_OST_ZFS ? "FS" :
                               (dsets[i].os_type == DMU_OST_ZVOL ? "ZVOL" : "?"),
                               rbuf,
                               dsets[i].root_dir_ok ? "READABLE" : (dsets[i].os_type == DMU_OST_ZFS ? "DAMAGED" : "n/a"),
                               tbuf);
                    }
                    free(dsets);
                }
            }
            zfs_pool_destroy(&bpool);
        }
    }

    /* Layer B: Deep Full-Disk Objset Scan (if no valid TXG found OR --deep explicitly requested) */
    if (deep_scan || state.best_txg == 0) {
        if (state.best_txg == 0 && !deep_scan) {
            printf("\n[Layer A] No valid surviving uberblock/MOS found via VDEV labels.\n");
            printf("          Re-run with `--deep` to run full-disk Layer B objset/MOS scan.\n");
        } else if (deep_scan) {
            int nthr = (threads > 0 && threads <= 32) ? threads : 4;
            printf("\n[Layer B] Starting %d-thread full-disk objset_phys_t scan (uncompressed + LZ4)...\n", nthr);
            deep_shared_t sh;
            memset(&sh, 0, sizeof(sh));
            sh.disk = &disk;
            sh.next_off = 0;
            sh.end_off = P2ALIGN_U64(disk.size, 4096);
            sh.ignore_part_start = new_part_start;
            sh.hit_cap = 16384;
            sh.hits = malloc((size_t)sh.hit_cap * sizeof(deep_hit_t));
            pthread_mutex_init(&sh.lock, NULL);

            pthread_t *tids = malloc((size_t)nthr * sizeof(pthread_t));
            for (int t = 0; t < nthr; t++)
                pthread_create(&tids[t], NULL, deep_scan_worker, &sh);
            for (int t = 0; t < nthr; t++)
                pthread_join(tids[t], NULL);
            free(tids);
            fprintf(stderr, "\n");

            printf("  Deep scan complete: found %d candidate objset_phys_t blocks.\n", sh.hit_cnt);
            if (sh.hit_cnt > 0) {
                qsort(sh.hits, (size_t)sh.hit_cnt, sizeof(deep_hit_t), deep_hit_cmp_birth_desc);

                /* Common Linux/FreeBSD partition starts to test against bp0 checksum! */
                uint64_t test_starts[16];
                int n_starts = 0;
                if (state.part_start > 0) test_starts[n_starts++] = state.part_start;
                test_starts[n_starts++] = 1ULL << 20;      /* 1 MiB (sector 2048 - standard Linux!) */
                test_starts[n_starts++] = 0ULL;            /* raw whole disk */
                test_starts[n_starts++] = 2ULL << 20;
                test_starts[n_starts++] = 4ULL << 20;
                test_starts[n_starts++] = 8ULL << 20;
                test_starts[n_starts++] = 260ULL << 20;
                test_starts[n_starts++] = 512ULL << 20;

                int verified_mos = 0, verified_fs = 0;
                uint8_t *tmp_blk = malloc(131072);
                for (int i = 0; i < sh.hit_cnt && (verified_mos < 16 || verified_fs < 32); i++) {
                    deep_hit_t *dh = &sh.hits[i];
                    for (int s = 0; s < n_starts; s++) {
                        uint64_t ps = test_starts[s];
                        if (ps == new_part_start && new_part_start != 0) continue;

                        zfs_pool_t tp;
                        zfs_pool_init(&tp, &disk, ps, P2ALIGN_U64(disk.size - ps, VDEV_LABEL_SIZE), 12);
                        size_t got = 0;
                        if (zfs_read_bp(&tp, &dh->meta_bp0, tmp_blk, 131072, &got, false) == ZFS_IO_OK) {
                            /* Checksum-verified hit! */
                            if (dh->os_type == DMU_OST_META && verified_mos < 16) {
                                printf("  [VERIFIED MOS] disk_off=%llu (%s) part_start=%llu meta_birth=%llu\n",
                                       (unsigned long long)dh->disk_off,
                                       dh->compressed_lz4 ? "LZ4" : "RAW",
                                       (unsigned long long)ps,
                                       (unsigned long long)dh->birth_txg);
                                verified_mos++;
                                if (state.best_txg == 0 && dh->disk_off >= ps + VDEV_LABEL_START_SIZE) {
                                    uint8_t raw_mos[4096];
                                    if (zfs_disk_pread(&disk, raw_mos, 4096, dh->disk_off) == 4096) {
                                        uint64_t dva_off = dh->disk_off - ps - VDEV_LABEL_START_SIZE;
                                        blkptr_t sbp;
                                        memset(&sbp, 0, sizeof(sbp));
                                        /* asize=4096 (8 sectors), vdev=0 */
                                        sbp.blk_dva[0].dva_word[0] = (4096ULL >> SPA_MINBLOCKSHIFT);
                                        sbp.blk_dva[0].dva_word[1] = (dva_off >> SPA_MINBLOCKSHIFT);
                                        uint64_t lsz = (4096ULL >> SPA_MINBLOCKSHIFT) - 1ULL;
                                        uint64_t psz_f = (4096ULL >> SPA_MINBLOCKSHIFT) - 1ULL;
                                        uint64_t comp_f = dh->compressed_lz4 ? ZIO_COMPRESS_LZ4 : ZIO_COMPRESS_OFF;
                                        sbp.blk_prop = (lsz) |
                                                       (psz_f << 16) |
                                                       (comp_f << 32) |
                                                       ((uint64_t)ZIO_CHECKSUM_FLETCHER_4 << 40) |
                                                       ((uint64_t)DMU_OT_OBJSET << 48) |
                                                       (ZFS_HOST_BYTEORDER << 63);
                                        sbp.blk_birth_word[1] = dh->birth_txg;
                                        zfs_cksum_fletcher4(raw_mos, 4096, false, &sbp.blk_cksum);

                                        if (zfs_pool_load_mos(&tp, &sbp) == ZFS_IO_OK) {
                                            zfs_dataset_entry_t *ds = malloc(MAX_DISCOVERED_DATASETS * sizeof(*ds));
                                            int nds = ds ? zfs_enumerate_datasets(&tp, ds, MAX_DISCOVERED_DATASETS) : 0;
                                            bool name_ok = true;
                                            if (target_pool && target_pool[0] && nds > 0) {
                                                size_t tlen = strlen(target_pool);
                                                name_ok = (strncmp(ds[0].name, target_pool, tlen) == 0 &&
                                                           (ds[0].name[tlen] == '\0' || ds[0].name[tlen] == '/'));
                                            }
                                            if (nds > 0 && name_ok) {
                                                printf("    ==> [ADOPTED SYNTHETIC MOS] root='%s' (%d datasets)\n",
                                                       ds[0].name, nds);
                                                state.part_start = ps;
                                                state.psize = P2ALIGN_U64(disk.size - ps, VDEV_LABEL_SIZE);
                                                state.ashift = 12;
                                                state.best_txg = dh->birth_txg;
                                                state.best_ub.ub_magic = UBERBLOCK_MAGIC;
                                                state.best_ub.ub_version = 5000;
                                                state.best_ub.ub_txg = dh->birth_txg;
                                                state.best_ub.ub_rootbp = sbp;
                                                snprintf(state.pool_name, sizeof(state.pool_name), "%s", ds[0].name);
                                            }
                                            free(ds);
                                        }
                                    }
                                }
                            } else if (dh->os_type == DMU_OST_ZFS && verified_fs < 32) {
                                printf("  [VERIFIED FS ] disk_off=%llu (%s) part_start=%llu meta_birth=%llu\n",
                                       (unsigned long long)dh->disk_off,
                                       dh->compressed_lz4 ? "LZ4" : "RAW",
                                       (unsigned long long)ps,
                                       (unsigned long long)dh->birth_txg);
                                if (state.n_orphan_objsets < 64)
                                    state.orphan_objset_offsets[state.n_orphan_objsets++] = dh->disk_off;
                                verified_fs++;
                                if (state.part_start == 0) {
                                    state.part_start = ps;
                                    state.psize = P2ALIGN_U64(disk.size - ps, VDEV_LABEL_SIZE);
                                    state.ashift = 12;
                                }
                            }
                            zfs_pool_destroy(&tp);
                            break;
                        }
                        zfs_pool_destroy(&tp);
                    }
                }
                free(tmp_blk);
            }
            pthread_mutex_destroy(&sh.lock);
            free(sh.hits);
        }
    }

    if (state_out_path && state_out_path[0] && (state.best_txg > 0 || state.n_orphan_objsets > 0)) {
        if (zfs_state_save(state_out_path, &state) == 0) {
            printf("\n[OK] Saved recovery state to: %s\n", state_out_path);
            printf("     Next steps:\n");
            printf("       Phase 2 (Zero-write pool test): sudo ./zfsfix mount-ro --state %s\n", state_out_path);
            printf("       Phase 3 (File list & verify)  : sudo ./zfsfix list --state %s --out files.tsv\n", state_out_path);
        } else {
            fprintf(stderr, "ERROR: failed to save state file %s\n", state_out_path);
        }
    }

    zfs_disk_close(&disk);
    return (state.best_txg > 0 || state.n_orphan_objsets > 0) ? 0 : 2;
}

/* ==================== State File Serialization ==================== */

#define ZFSFIX_STATE_MAGIC 0x5A46534649583031ULL /* "ZFSFIX01" */

int zfs_state_save(const char *path, const zfs_scan_state_t *st) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return -errno;
    uint64_t magic = ZFSFIX_STATE_MAGIC;
    if (fwrite(&magic, sizeof(magic), 1, fp) != 1 ||
        fwrite(st, sizeof(*st), 1, fp) != 1) {
        fclose(fp);
        return -EIO;
    }
    fclose(fp);
    return 0;
}

int zfs_state_load(const char *path, zfs_scan_state_t *st) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return -errno;
    uint64_t magic = 0;
    if (fread(&magic, sizeof(magic), 1, fp) != 1 || magic != ZFSFIX_STATE_MAGIC ||
        fread(st, sizeof(*st), 1, fp) != 1) {
        fclose(fp);
        return -EINVAL;
    }
    fclose(fp);
    return 0;
}
