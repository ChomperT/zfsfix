/*
 * zfs_nvlist.h - Safe standalone XDR nvlist parser for OpenZFS labels and MOS configs
 */
#ifndef ZFSFIX_NVLIST_H
#define ZFSFIX_NVLIST_H

#include "zfs_ondisk.h"
#include <stdio.h>

typedef struct zfs_label_info {
    bool     valid;
    char     name[256];
    char     hostname[128];
    uint64_t hostid;
    uint64_t version;
    uint64_t state;
    uint64_t txg;
    uint64_t pool_guid;
    uint64_t top_guid;
    uint64_t guid;
    uint64_t vdev_children;
    /* vdev_tree leaf fields */
    char     vdev_type[64];
    char     vdev_path[256];
    uint64_t vdev_id;
    uint64_t vdev_guid;
    uint64_t ashift;
    uint64_t asize;
    uint64_t metaslab_shift;
    uint64_t metaslab_array;
    uint64_t whole_disk;
    bool     has_whole_disk;
    /* features_for_read */
    int      n_features;
    char     features[64][96];
    /* Raw packed size of the XDR nvlist (for label synthesis) */
    size_t   packed_len;
} zfs_label_info_t;

/* Parse an XDR-packed nvlist buffer (starting with 4-byte nvs_header_t).
 * Returns true if valid OpenZFS nvlist was parsed. */
bool zfs_nvlist_parse_label(const void *buf, size_t len, zfs_label_info_t *out);

/* Dump all key/values of an XDR-packed nvlist for diagnostics. */
bool zfs_nvlist_dump(const void *buf, size_t len, FILE *fp);

#endif /* ZFSFIX_NVLIST_H */
