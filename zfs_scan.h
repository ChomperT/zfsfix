/*
 * zfs_scan.h - Phase 0 (probe) and Phase 1 (scan) discovery & health audit
 */
#ifndef ZFSFIX_SCAN_H
#define ZFSFIX_SCAN_H

#include "zfs_ondisk.h"
#include "zfs_nvlist.h"
#include "zfs_io.h"

#define MAX_DISCOVERED_DATASETS 256
#define MAX_DISCOVERED_TXGS     128

typedef struct zfs_dataset_entry {
    char     name[512];
    uint64_t dsl_dir_obj;
    uint64_t dataset_obj;
    uint64_t creation_time;
    uint64_t referenced_bytes;
    uint64_t used_bytes;
    uint64_t os_type;
    bool     is_snapshot;
    bool     objset_ok;
    bool     root_dir_ok;
    uint64_t root_obj;
    blkptr_t ds_bp;
} zfs_dataset_entry_t;

typedef struct zfs_txg_candidate {
    uint64_t    part_start;
    uint64_t    psize;
    uint64_t    ashift;
    uint64_t    txg;
    uint64_t    timestamp;
    uint64_t    guid_sum;
    uint64_t    source_offset; /* disk offset where uberblock/MOS was found */
    int         source_label;  /* 0..3 or -1 if orphan/deep */
    uberblock_t ub;
    bool        mos_ok;
    bool        mos_dir_ok;
    int         datasets_total;
    int         datasets_ok;
    uint64_t    total_ref_bytes;
    uint64_t    dva_failovers;
} zfs_txg_candidate_t;

typedef struct zfs_scan_state {
    char                disk_path[512];
    uint64_t            disk_size;
    char                pool_name[256];
    uint64_t            pool_guid;
    uint64_t            part_start;
    uint64_t            psize;
    uint64_t            ashift;
    uint64_t            best_txg;
    uint64_t            best_timestamp;
    uberblock_t         best_ub;
    bool                has_nvlist;
    uint8_t             nvlist_raw[VDEV_PHYS_SIZE - sizeof(zio_eck_t)];
    size_t              nvlist_len;
    zfs_label_info_t    label_info;
    /* Fallback: directly discovered dataset objsets when MOS is unavailable */
    int                 n_orphan_objsets;
    uint64_t            orphan_objset_offsets[64];
} zfs_scan_state_t;

/* Phase 0: Read-only probe (GPT, new zroot usage, TRIM sampling, quick label check) */
int zfs_cmd_probe(const char *disk_path, const char *target_pool);

/* Phase 1: Full label/uberblock scan + optional deep metadata scan + MOS audit */
int zfs_cmd_scan(const char *disk_path, const char *target_pool,
                 const char *state_out_path, bool deep_scan, int threads);

/* Enumerate datasets from a loaded MOS */
int zfs_enumerate_datasets(zfs_pool_t *pool, zfs_dataset_entry_t *out, int max_out);

/* Save and load scan state file */
int zfs_state_save(const char *path, const zfs_scan_state_t *st);
int zfs_state_load(const char *path, zfs_scan_state_t *st);

/* Utility: format human-readable bytes & UTC/local timestamp */
void zfs_fmt_bytes(uint64_t bytes, char *buf, size_t cap);
void zfs_fmt_time(uint64_t ts, char *buf, size_t cap);

#endif /* ZFSFIX_SCAN_H */
