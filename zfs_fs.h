/*
 * zfs_fs.h - Phase 3: Fault-tolerant directory listing, checksum verification & selective extraction
 */
#ifndef ZFSFIX_FS_H
#define ZFSFIX_FS_H

#include "zfs_scan.h"

typedef struct zfs_list_opts {
    const char *state_path;
    const char *override_disk;
    const char *dataset_filter;   /* NULL = all FS datasets */
    const char *path_prefix;      /* NULL or "/" = root */
    const char *out_tsv_path;     /* NULL = stdout only */
    bool        verify_data;      /* false = fast metadata scan; true = verify all data block checksums */
    bool        include_snapshots;
    uint64_t    override_txg;     /* 0 = use state.best_txg */
} zfs_list_opts_t;

typedef struct zfs_extract_opts {
    const char  *state_path;
    const char  *override_disk;
    const char  *default_dataset; /* optional default dataset when input line has only /path */
    const char  *list_file;       /* optional file with paths or TSV lines from `list` */
    const char **cli_targets;     /* optional positional paths */
    int          n_cli_targets;
    const char  *out_dir;         /* destination directory (MUST NOT be on source disk!) */
    bool         dry_run;         /* verify & compute required space without writing files */
} zfs_extract_opts_t;

int zfs_cmd_list(const zfs_list_opts_t *opts);
int zfs_cmd_extract(const zfs_extract_opts_t *opts);

#endif /* ZFSFIX_FS_H */
