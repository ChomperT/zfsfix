/*
 * zfs_io.h - Strictly read-only ZFS disk, block, dnode, ZAP, and SA reader
 */
#ifndef ZFSFIX_IO_H
#define ZFSFIX_IO_H

#include "zfs_ondisk.h"

/* Result codes for zfs_read_bp / dnode block reads */
typedef enum {
    ZFS_IO_OK = 0,
    ZFS_IO_HOLE = 1,
    ZFS_IO_REDACTED = 2,
    ZFS_IO_ERR_RANGE = -1,
    ZFS_IO_ERR_READ = -2,
    ZFS_IO_ERR_CKSUM = -3,
    ZFS_IO_ERR_DECOMP = -4,
    ZFS_IO_ERR_ENCRYPTED = -5,
    ZFS_IO_ERR_INVAL = -6
} zfs_io_status_t;

/* Read-only disk handle */
typedef struct zfs_disk {
    int      fd;
    uint64_t size;
    uint32_t sectorsize;
    char     path[512];
} zfs_disk_t;

/* Simple direct-mapped/set-associative metadata block cache */
#define ZFS_CACHE_BUCKETS 2048
typedef struct zfs_cache_ent {
    uint64_t key_w0;
    uint64_t key_w1;
    uint32_t lsize;
    uint8_t *data;
    uint64_t stamp;
} zfs_cache_ent_t;

typedef struct zfs_pool {
    zfs_disk_t     *disk;
    uint64_t        part_start;
    uint64_t        psize;
    uint64_t        ashift;
    uint64_t        txg;
    objset_phys_t   mos;
    bool            has_mos;
    bool            skip_cksum; /* optional fallback if unsupported cksum */
    zfs_cache_ent_t cache[ZFS_CACHE_BUCKETS];
    uint64_t        cache_clock;
    uint64_t        stat_blocks_read;
    uint64_t        stat_cksum_errs;
    uint64_t        stat_dva_failovers;
} zfs_pool_t;

/* Large-dnode buffer (up to 16 KiB) */
typedef struct zfs_dnode_buf {
    union {
        dnode_phys_t dn;
        uint8_t      raw[16384];
    };
    size_t size; /* (dn_extra_slots + 1) * 512 */
} zfs_dnode_buf_t;

/* ZAP iteration callback:
 * name: NUL-terminated key
 * int_size: 1, 2, 4, or 8 bytes per element
 * num_ints: number of elements in values
 * values: host-endian array of elements (int_size * num_ints bytes)
 * Return non-zero to stop iteration early. */
typedef int (*zfs_zap_cb_t)(const char *name, uint8_t int_size,
                            uint32_t num_ints, const void *values, void *ctx);

/* SA (System Attributes) schema for a ZFS filesystem dataset */
#define SA_MAX_ATTRS    128
#define SA_MAX_LAYOUTS  1024

typedef struct sa_layout_def {
    bool      present;
    uint16_t *attrs;
    uint32_t  count;
    uint32_t  var_count;
} sa_layout_def_t;

typedef struct zfs_sa_ctx {
    bool            loaded;
    uint16_t        attr_len[SA_MAX_ATTRS];
    bool            attr_present[SA_MAX_ATTRS];
    int             id_mode;
    int             id_size;
    int             id_mtime;
    int             id_uid;
    int             id_gid;
    int             id_parent;
    int             id_links;
    int             id_symlink;
    sa_layout_def_t layouts[SA_MAX_LAYOUTS];
} zfs_sa_ctx_t;

typedef struct zfs_znode_stat {
    bool     valid;
    uint64_t mode;
    uint64_t size;
    uint64_t mtime_sec;
    uint64_t mtime_nsec;
    uint64_t uid;
    uint64_t gid;
    uint64_t parent;
    uint64_t links;
    char     symlink[1024];
    bool     has_symlink;
} zfs_znode_stat_t;

/* Disk operations (STRICTLY O_RDONLY!) */
int  zfs_disk_open_ro(const char *path, zfs_disk_t *disk);
void zfs_disk_close(zfs_disk_t *disk);
ssize_t zfs_disk_pread(const zfs_disk_t *disk, void *buf, size_t len, uint64_t offset);

/* Pool lifecycle */
void zfs_pool_init(zfs_pool_t *pool, zfs_disk_t *disk, uint64_t part_start,
                   uint64_t psize, uint64_t ashift);
void zfs_pool_destroy(zfs_pool_t *pool);
void zfs_pool_cache_clear(zfs_pool_t *pool);

/* Low-level BP reader (allocates or fills caller's dst[lsize]) */
zfs_io_status_t zfs_read_bp(zfs_pool_t *pool, const blkptr_t *bp,
                            void *dst, size_t dst_cap, size_t *out_lsize,
                            bool use_cache);

/* Load MOS from ub_rootbp */
zfs_io_status_t zfs_pool_load_mos(zfs_pool_t *pool, const blkptr_t *rootbp);

/* Dnode indirect block & object access */
zfs_io_status_t zfs_read_dnode_block(zfs_pool_t *pool, const dnode_phys_t *dnp,
                                     uint64_t blkid, void *dst, size_t dst_cap,
                                     size_t *out_len, bool use_cache);

zfs_io_status_t zfs_read_dnode(zfs_pool_t *pool, const dnode_phys_t *meta_dnode,
                               uint64_t obj_id, zfs_dnode_buf_t *out);

/* ZAP operations (fault-tolerant: skips corrupted FatZAP leaves and counts them) */
int zfs_zap_iter(zfs_pool_t *pool, const dnode_phys_t *dnp,
                 zfs_zap_cb_t cb, void *ctx, uint64_t *damaged_leaves_out);
bool zfs_zap_lookup_u64(zfs_pool_t *pool, const dnode_phys_t *dnp,
                        const char *key, uint64_t *val_out);

/* SA operations */
void zfs_sa_init(zfs_pool_t *pool, const objset_phys_t *os, zfs_sa_ctx_t *sa);
void zfs_sa_free(zfs_sa_ctx_t *sa);
bool zfs_sa_parse_znode(zfs_pool_t *pool, const zfs_sa_ctx_t *sa,
                        const zfs_dnode_buf_t *dnb, zfs_znode_stat_t *st);

#endif /* ZFSFIX_IO_H */
