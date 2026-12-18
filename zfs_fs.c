/*
 * zfs_fs.c - Phase 3: Fault-tolerant directory listing, checksum verification & selective extraction
 */
#include "zfs_fs.h"
#include "zfs_crypto.h"
#include "zfs_io.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

/* ==================== Path & Directory Helpers ==================== */

static int mkdir_p(const char *path) {
    char tmp[4096];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len == 0) return 0;
    while (len > 1 && tmp[len - 1] == '/')
        tmp[--len] = '\0';

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
                return -errno;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
        return -errno;
    return 0;
}

static bool sanitize_rel_component(const char *name) {
    if (!name || name[0] == '\0') return false;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return false;
    if (strchr(name, '/') != NULL) return false;
    return true;
}

/* ==================== Visited Object Set (cycle guard) ==================== */

typedef struct obj_set {
    uint64_t *keys;
    size_t    cap;
    size_t    cnt;
} obj_set_t;

static void obj_set_init(obj_set_t *s, size_t initial_cap) {
    s->cap = initial_cap ? initial_cap : 1024;
    s->cnt = 0;
    s->keys = calloc(s->cap, sizeof(uint64_t));
}

static void obj_set_free(obj_set_t *s) {
    free(s->keys);
    s->keys = NULL;
    s->cap = s->cnt = 0;
}

static bool obj_set_insert(obj_set_t *s, uint64_t id) {
    if (id == 0 || !s->keys) return false;
    if (s->cnt * 2 >= s->cap) {
        size_t ncap = s->cap * 2;
        uint64_t *nkeys = calloc(ncap, sizeof(uint64_t));
        if (!nkeys) return true;
        for (size_t i = 0; i < s->cap; i++) {
            if (s->keys[i]) {
                size_t idx = (size_t)((s->keys[i] * 11400714819323198485ULL) & (ncap - 1));
                while (nkeys[idx]) idx = (idx + 1) & (ncap - 1);
                nkeys[idx] = s->keys[i];
            }
        }
        free(s->keys);
        s->keys = nkeys;
        s->cap = ncap;
    }
    size_t idx = (size_t)((id * 11400714819323198485ULL) & (s->cap - 1));
    while (s->keys[idx]) {
        if (s->keys[idx] == id) return false; /* already visited */
        idx = (idx + 1) & (s->cap - 1);
    }
    s->keys[idx] = id;
    s->cnt++;
    return true;
}

/* ==================== Directory Entry Collector ==================== */

typedef struct dir_ent {
    char     name[512];
    uint64_t obj_id;
    uint8_t  dt_type;
} dir_ent_t;

typedef struct dir_list {
    dir_ent_t *ents;
    size_t     cnt;
    size_t     cap;
} dir_list_t;

static int dir_zap_collect_cb(const char *name, uint8_t int_size, uint32_t num_ints,
                              const void *values, void *arg) {
    dir_list_t *dl = (dir_list_t *)arg;
    if (int_size != 8 || num_ints < 1) return 0;
    if (!sanitize_rel_component(name)) return 0;

    if (dl->cnt >= dl->cap) {
        size_t ncap = dl->cap ? dl->cap * 2 : 64;
        dir_ent_t *ne = realloc(dl->ents, ncap * sizeof(dir_ent_t));
        if (!ne) return 1;
        dl->ents = ne;
        dl->cap = ncap;
    }
    uint64_t raw = *(const uint64_t *)values;
    dir_ent_t *e = &dl->ents[dl->cnt++];
    snprintf(e->name, sizeof(e->name), "%s", name);
    e->obj_id = ZFS_DIRENT_OBJ(raw);
    e->dt_type = (uint8_t)ZFS_DIRENT_TYPE(raw);
    return 0;
}

static int dir_ent_cmp(const void *a, const void *b) {
    return strcmp(((const dir_ent_t *)a)->name, ((const dir_ent_t *)b)->name);
}

/* ==================== File Block Verification & Extraction ==================== */

typedef struct file_check_res {
    uint64_t total_blocks;
    uint64_t ok_blocks;
    uint64_t hole_blocks;
    uint64_t bad_blocks;
} file_check_res_t;

static void verify_file_blocks(zfs_pool_t *pool, const dnode_phys_t *dnp, uint64_t file_size,
                               file_check_res_t *res) {
    memset(res, 0, sizeof(*res));
    if (file_size == 0) return;

    size_t blksz = (size_t)dnp->dn_datablkszsec << SPA_MINBLOCKSHIFT;
    if (blksz == 0 || blksz > SPA_MAXBLOCKSIZE) {
        res->total_blocks = 1;
        res->bad_blocks = 1;
        return;
    }

    uint64_t nblks = (file_size + blksz - 1) / blksz;
    res->total_blocks = nblks;

    uint8_t *buf = malloc(blksz);
    if (!buf) {
        res->bad_blocks = nblks;
        return;
    }

    for (uint64_t b = 0; b < nblks; b++) {
        size_t got = 0;
        zfs_io_status_t st = zfs_read_dnode_block(pool, dnp, b, buf, blksz, &got, false);
        if (st == ZFS_IO_OK) {
            res->ok_blocks++;
        } else if (st == ZFS_IO_HOLE || st == ZFS_IO_REDACTED) {
            res->hole_blocks++;
        } else {
            res->bad_blocks++;
        }
    }

    free(buf);
}

/* ==================== Path Resolution inside a Dataset ==================== */

static bool resolve_path_in_dataset(zfs_pool_t *pool, const objset_phys_t *os,
                                    uint64_t root_obj, const char *path,
                                    uint64_t *out_obj) {
    if (!path || path[0] == '\0' || strcmp(path, "/") == 0) {
        *out_obj = root_obj;
        return true;
    }

    char copy[4096];
    snprintf(copy, sizeof(copy), "%s", path);

    uint64_t cur_obj = root_obj;
    char *p = copy;
    while (*p == '/') p++;

    while (*p) {
        char *slash = strchr(p, '/');
        if (slash) *slash = '\0';

        if (p[0] != '\0' && strcmp(p, ".") != 0) {
            zfs_dnode_buf_t dir_dn;
            if (zfs_read_dnode(pool, &os->os_meta_dnode, cur_obj, &dir_dn) != ZFS_IO_OK)
                return false;
            if (dir_dn.dn.dn_type != DMU_OT_DIRECTORY_CONTENTS)
                return false;

            uint64_t raw = 0;
            if (!zfs_zap_lookup_u64(pool, &dir_dn.dn, p, &raw))
                return false;
            cur_obj = ZFS_DIRENT_OBJ(raw);
            if (cur_obj == 0)
                return false;
        }

        if (!slash) break;
        p = slash + 1;
        while (*p == '/') p++;
    }

    *out_obj = cur_obj;
    return true;
}

/* ==================== Phase 3A: List & Verify ==================== */

typedef struct list_walk_ctx {
    zfs_pool_t          *pool;
    const objset_phys_t *os;
    const zfs_sa_ctx_t  *sa;
    const char          *ds_name;
    FILE                *out_fp;
    bool                 verify_data;
    obj_set_t            visited_dirs;
    uint64_t             cnt_dirs;
    uint64_t             cnt_files;
    uint64_t             cnt_symlinks;
    uint64_t             cnt_meta_err;
    uint64_t             cnt_intact_files;
    uint64_t             cnt_partial_files;
    uint64_t             cnt_damaged_files;
    uint64_t             cnt_damaged_zap_leaves;
    uint64_t             bytes_total;
    uint64_t             bytes_intact;
    uint64_t             bytes_partial;
} list_walk_ctx_t;

static void walk_dir_for_list(list_walk_ctx_t *wc, uint64_t dir_obj,
                              const char *cur_path, int depth) {
    if (depth > 128) return;
    if (!obj_set_insert(&wc->visited_dirs, dir_obj)) return;

    zfs_dnode_buf_t dir_dn;
    if (zfs_read_dnode(wc->pool, &wc->os->os_meta_dnode, dir_obj, &dir_dn) != ZFS_IO_OK) {
        fprintf(wc->out_fp, "META_ERR\tDIR\t0\tn/a\t0/0\t%s\t%s\n", wc->ds_name, cur_path);
        wc->cnt_meta_err++;
        return;
    }

    dir_list_t dl = { 0 };
    uint64_t bad_leaves = 0;
    if (zfs_zap_iter(wc->pool, &dir_dn.dn, dir_zap_collect_cb, &dl, &bad_leaves) != 0) {
        fprintf(wc->out_fp, "DIR_ERR\tDIR\t0\tn/a\t0/0\t%s\t%s\n", wc->ds_name, cur_path);
        wc->cnt_meta_err++;
        free(dl.ents);
        return;
    }
    wc->cnt_damaged_zap_leaves += bad_leaves;

    if (dl.cnt > 1)
        qsort(dl.ents, dl.cnt, sizeof(dir_ent_t), dir_ent_cmp);

    for (size_t i = 0; i < dl.cnt; i++) {
        dir_ent_t *e = &dl.ents[i];
        char child_path[4096];
        if (strcmp(cur_path, "/") == 0)
            snprintf(child_path, sizeof(child_path), "/%s", e->name);
        else
            snprintf(child_path, sizeof(child_path), "%s/%s", cur_path, e->name);

        zfs_dnode_buf_t cdn;
        if (zfs_read_dnode(wc->pool, &wc->os->os_meta_dnode, e->obj_id, &cdn) != ZFS_IO_OK) {
            fprintf(wc->out_fp, "META_ERR\tUNKNOWN\t0\tn/a\t0/0\t%s\t%s\n",
                    wc->ds_name, child_path);
            wc->cnt_meta_err++;
            continue;
        }

        zfs_znode_stat_t st;
        bool stat_ok = zfs_sa_parse_znode(wc->pool, wc->sa, &cdn, &st);
        char tbuf[32];
        zfs_fmt_time(stat_ok ? st.mtime_sec : 0, tbuf, sizeof(tbuf));

        bool is_dir = (cdn.dn.dn_type == DMU_OT_DIRECTORY_CONTENTS) ||
                      (stat_ok && S_ISDIR(st.mode)) ||
                      (e->dt_type == 4 /* DT_DIR */);
        bool is_lnk = (stat_ok && S_ISLNK(st.mode)) || (e->dt_type == 10 /* DT_LNK */);
        bool is_reg = (cdn.dn.dn_type == DMU_OT_PLAIN_FILE_CONTENTS && !is_lnk) ||
                      (stat_ok && S_ISREG(st.mode));

        if (is_dir) {
            wc->cnt_dirs++;
            fprintf(wc->out_fp, "OK\tDIR\t0\t%s\t0/0\t%s\t%s\n",
                    tbuf, wc->ds_name, child_path);
            walk_dir_for_list(wc, e->obj_id, child_path, depth + 1);
        } else if (is_lnk) {
            wc->cnt_symlinks++;
            fprintf(wc->out_fp, "OK\tSYMLINK\t%llu\t%s\t0/0\t%s\t%s\n",
                    (unsigned long long)(stat_ok ? st.size : 0),
                    tbuf, wc->ds_name, child_path);
        } else if (is_reg) {
            uint64_t fsz = stat_ok ? st.size : ((cdn.dn.dn_maxblkid + 1) * ((uint64_t)cdn.dn.dn_datablkszsec << 9));
            wc->cnt_files++;
            wc->bytes_total += fsz;

            if (wc->verify_data) {
                file_check_res_t cr;
                verify_file_blocks(wc->pool, &cdn.dn, fsz, &cr);
                const char *status = "INTACT";
                if (cr.bad_blocks == 0) {
                    wc->cnt_intact_files++;
                    wc->bytes_intact += fsz;
                } else if (cr.ok_blocks + cr.hole_blocks > 0) {
                    status = "PARTIAL";
                    wc->cnt_partial_files++;
                    wc->bytes_partial += fsz;
                } else {
                    status = "DAMAGED";
                    wc->cnt_damaged_files++;
                }
                fprintf(wc->out_fp, "%s\tFILE\t%llu\t%s\t%llu/%llu\t%s\t%s\n",
                        status, (unsigned long long)fsz, tbuf,
                        (unsigned long long)(cr.ok_blocks + cr.hole_blocks),
                        (unsigned long long)cr.total_blocks,
                        wc->ds_name, child_path);
            } else {
                wc->cnt_intact_files++;
                wc->bytes_intact += fsz;
                fprintf(wc->out_fp, "%s\tFILE\t%llu\t%s\t-\t%s\t%s\n",
                        stat_ok ? "META_OK" : "META_PARTIAL",
                        (unsigned long long)fsz, tbuf, wc->ds_name, child_path);
            }

            if ((wc->cnt_files % 1000) == 0) {
                fprintf(stderr, "\r  [list] %s: %llu files, %llu dirs scanned...   ",
                        wc->ds_name, (unsigned long long)wc->cnt_files,
                        (unsigned long long)wc->cnt_dirs);
                fflush(stderr);
            }
        } else {
            fprintf(wc->out_fp, "OK\tOTHER\t%llu\t%s\t-\t%s\t%s\n",
                    (unsigned long long)(stat_ok ? st.size : 0),
                    tbuf, wc->ds_name, child_path);
        }
    }

    free(dl.ents);
}

int zfs_cmd_list(const zfs_list_opts_t *opts) {
    zfs_scan_state_t st;
    int rc = zfs_state_load(opts->state_path, &st);
    if (rc != 0) {
        fprintf(stderr, "ERROR: cannot load state %s: %s\n", opts->state_path, strerror(-rc));
        return 1;
    }

    const char *dpath = (opts->override_disk && opts->override_disk[0]) ? opts->override_disk : st.disk_path;
    zfs_disk_t disk;
    rc = zfs_disk_open_ro(dpath, &disk);
    if (rc != 0) {
        fprintf(stderr, "ERROR: cannot open %s read-only: %s\n", dpath, strerror(-rc));
        return 1;
    }

    zfs_pool_t pool;
    zfs_pool_init(&pool, &disk, st.part_start, st.psize, st.ashift);

    if (zfs_pool_load_mos(&pool, &st.best_ub.ub_rootbp) != ZFS_IO_OK) {
        fprintf(stderr, "ERROR: failed to load MOS from state (TXG %llu).\n",
                (unsigned long long)st.best_txg);
        zfs_pool_destroy(&pool);
        zfs_disk_close(&disk);
        return 1;
    }

    FILE *out_fp = stdout;
    if (opts->out_tsv_path && opts->out_tsv_path[0]) {
        out_fp = fopen(opts->out_tsv_path, "w");
        if (!out_fp) {
            fprintf(stderr, "ERROR: cannot create output file %s: %s\n",
                    opts->out_tsv_path, strerror(errno));
            zfs_pool_destroy(&pool);
            zfs_disk_close(&disk);
            return 1;
        }
    }

    fprintf(out_fp, "# STATUS\tTYPE\tSIZE\tMTIME\tBLOCKS_OK/TOT\tDATASET\tPATH\n");

    zfs_dataset_entry_t *dsets = malloc(MAX_DISCOVERED_DATASETS * sizeof(*dsets));
    int nds = dsets ? zfs_enumerate_datasets(&pool, dsets, MAX_DISCOVERED_DATASETS) : 0;

    uint64_t g_dirs = 0, g_files = 0, g_links = 0, g_intact = 0, g_partial = 0, g_damaged = 0;
    uint64_t g_meta_err = 0, g_bad_leaves = 0;
    uint64_t g_bytes_total = 0, g_bytes_intact = 0;

    for (int i = 0; i < nds; i++) {
        zfs_dataset_entry_t *ds = &dsets[i];
        if (!ds->objset_ok || ds->os_type != DMU_OST_ZFS) continue;
        if (ds->is_snapshot && !opts->include_snapshots) continue;
        if (opts->dataset_filter && opts->dataset_filter[0] &&
            strcmp(ds->name, opts->dataset_filter) != 0)
            continue;

        objset_phys_t os;
        size_t got = 0;
        if (zfs_read_bp(&pool, &ds->ds_bp, &os, sizeof(os), &got, true) != ZFS_IO_OK)
            continue;

        zfs_sa_ctx_t sa;
        zfs_sa_init(&pool, &os, &sa);

        const char *start_path = (opts->path_prefix && opts->path_prefix[0]) ? opts->path_prefix : "/";
        uint64_t start_obj = 0;
        if (!resolve_path_in_dataset(&pool, &os, ds->root_obj, start_path, &start_obj)) {
            fprintf(stderr, "  [warn] path '%s' not found in dataset '%s'\n", start_path, ds->name);
            zfs_sa_free(&sa);
            continue;
        }

        fprintf(stderr, "Scanning dataset '%s' starting at '%s' (%s)...\n",
                ds->name, start_path,
                opts->verify_data ? "FULL DATA CHECKSUM VERIFY" : "FAST METADATA SCAN");

        list_walk_ctx_t wc;
        memset(&wc, 0, sizeof(wc));
        wc.pool = &pool;
        wc.os = &os;
        wc.sa = &sa;
        wc.ds_name = ds->name;
        wc.out_fp = out_fp;
        wc.verify_data = opts->verify_data;
        obj_set_init(&wc.visited_dirs, 2048);

        walk_dir_for_list(&wc, start_obj, start_path, 0);
        fprintf(stderr, "\n");

        g_dirs += wc.cnt_dirs;
        g_files += wc.cnt_files;
        g_links += wc.cnt_symlinks;
        g_intact += wc.cnt_intact_files;
        g_partial += wc.cnt_partial_files;
        g_damaged += wc.cnt_damaged_files;
        g_meta_err += wc.cnt_meta_err;
        g_bad_leaves += wc.cnt_damaged_zap_leaves;
        g_bytes_total += wc.bytes_total;
        g_bytes_intact += wc.bytes_intact;

        obj_set_free(&wc.visited_dirs);
        zfs_sa_free(&sa);
    }

    free(dsets);
    if (out_fp != stdout)
        fclose(out_fp);

    char btot[32], bint[32];
    zfs_fmt_bytes(g_bytes_total, btot, sizeof(btot));
    zfs_fmt_bytes(g_bytes_intact, bint, sizeof(bint));

    fprintf(stderr, "=================================================================\n");
    fprintf(stderr, " File List Summary (%s)\n",
            opts->verify_data ? "DATA VERIFIED" : "METADATA SCAN");
    fprintf(stderr, "=================================================================\n");
    fprintf(stderr, "  Directories : %llu  |  Files: %llu  |  Symlinks: %llu\n",
            (unsigned long long)g_dirs, (unsigned long long)g_files, (unsigned long long)g_links);
    fprintf(stderr, "  Total size  : %s\n", btot);
    if (opts->verify_data) {
        fprintf(stderr, "  INTACT      : %llu files (%s)\n", (unsigned long long)g_intact, bint);
        fprintf(stderr, "  PARTIAL     : %llu files\n", (unsigned long long)g_partial);
        fprintf(stderr, "  DAMAGED     : %llu files\n", (unsigned long long)g_damaged);
    }
    fprintf(stderr, "  Meta errors : %llu  |  Damaged ZAP leaves: %llu  |  DVA failovers: %llu\n",
            (unsigned long long)g_meta_err, (unsigned long long)g_bad_leaves,
            (unsigned long long)pool.stat_dva_failovers);
    if (opts->out_tsv_path && opts->out_tsv_path[0]) {
        fprintf(stderr, "  Catalog file: %s\n", opts->out_tsv_path);
        fprintf(stderr, "  Tip: filter wanted lines into wanted.txt and run:\n");
        fprintf(stderr, "       sudo ./zfsfix extract --state %s --list-file wanted.txt --out /path/to/dest\n",
                opts->state_path);
    }

    zfs_pool_destroy(&pool);
    zfs_disk_close(&disk);
    return 0;
}

/* ==================== Phase 3B: Selective Extraction ==================== */

typedef struct extract_target {
    char dataset[512]; /* empty = use default or match all */
    char path[4096];
} extract_target_t;

typedef struct extract_stats {
    uint64_t files_ok;
    uint64_t files_partial;
    uint64_t files_failed;
    uint64_t dirs_created;
    uint64_t symlinks_created;
    uint64_t bytes_written;
    uint64_t bad_blocks;
} extract_stats_t;

static bool parse_target_line(const char *raw_line, const char *default_ds, extract_target_t *out) {
    memset(out, 0, sizeof(*out));
    char line[4608];
    snprintf(line, sizeof(line), "%s", raw_line);

    /* Strip trailing CR/LF/whitespace */
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' ||
                       line[len - 1] == ' ' || line[len - 1] == '\t'))
        line[--len] = '\0';

    /* Strip leading whitespace */
    char *s = line;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '\0' || *s == '#') return false;

    /* Auto-detect 7-column TSV line directly from `zfsfix list` output:
     * STATUS \t TYPE \t SIZE \t MTIME \t BLOCKS \t DATASET \t PATH */
    int tabs = 0;
    for (char *p = s; *p; p++)
        if (*p == '\t') tabs++;

    if (tabs >= 6) {
        char *cols[8] = { 0 };
        int c = 0;
        cols[c++] = s;
        for (char *p = s; *p && c < 8; p++) {
            if (*p == '\t') {
                *p = '\0';
                cols[c++] = p + 1;
            }
        }
        if (c >= 7 && cols[5][0] && cols[6][0]) {
            snprintf(out->dataset, sizeof(out->dataset), "%s", cols[5]);
            snprintf(out->path, sizeof(out->path), "%s", cols[6]);
            return true;
        }
    }

    /* Check "dataset:/path" syntax */
    char *colon = strchr(s, ':');
    if (colon && colon > s && colon[1] == '/') {
        *colon = '\0';
        snprintf(out->dataset, sizeof(out->dataset), "%s", s);
        snprintf(out->path, sizeof(out->path), "%s", colon + 1);
        return true;
    }

    /* Plain path: "/foo/bar" or "foo/bar" */
    if (default_ds && default_ds[0])
        snprintf(out->dataset, sizeof(out->dataset), "%s", default_ds);
    if (s[0] == '/')
        snprintf(out->path, sizeof(out->path), "%s", s);
    else
        snprintf(out->path, sizeof(out->path), "/%s", s);
    return true;
}

static void extract_single_file(zfs_pool_t *pool, const zfs_dnode_buf_t *dnb,
                                const zfs_znode_stat_t *st, const char *dest_path,
                                const char *display_path, bool dry_run,
                                extract_stats_t *stats) {
    const dnode_phys_t *dnp = &dnb->dn;
    size_t blksz = (size_t)dnp->dn_datablkszsec << SPA_MINBLOCKSHIFT;
    uint64_t fsz = st->valid ? st->size : ((dnp->dn_maxblkid + 1) * (uint64_t)blksz);
    if (fsz > 0 && (blksz == 0 || blksz > SPA_MAXBLOCKSIZE)) {
        fprintf(stderr, "  [FAIL] %s (invalid datablksz %zu)\n", display_path, blksz);
        stats->files_failed++;
        return;
    }

    if (dry_run) {
        file_check_res_t cr;
        verify_file_blocks(pool, dnp, fsz, &cr);
        char bsz[32];
        zfs_fmt_bytes(fsz, bsz, sizeof(bsz));
        if (cr.bad_blocks == 0) {
            printf("  [DRY-RUN INTACT]  %-10s  %s\n", bsz, display_path);
            stats->files_ok++;
        } else {
            printf("  [DRY-RUN PARTIAL] %-10s  bad_blks=%llu/%llu  %s\n",
                   bsz, (unsigned long long)cr.bad_blocks,
                   (unsigned long long)cr.total_blocks, display_path);
            stats->files_partial++;
            stats->bad_blocks += cr.bad_blocks;
        }
        stats->bytes_written += fsz;
        return;
    }

    /* Create parent directory */
    char parent[4096];
    snprintf(parent, sizeof(parent), "%s", dest_path);
    char *slash = strrchr(parent, '/');
    if (slash && slash > parent) {
        *slash = '\0';
        if (mkdir_p(parent) != 0) {
            fprintf(stderr, "  [FAIL] mkdir %s: %s\n", parent, strerror(errno));
            stats->files_failed++;
            return;
        }
    }

    int fd = open(dest_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        fprintf(stderr, "  [FAIL] create %s: %s\n", dest_path, strerror(errno));
        stats->files_failed++;
        return;
    }

    uint64_t nblks = (fsz > 0) ? ((fsz + blksz - 1) / blksz) : 0;
    uint8_t *buf = nblks ? malloc(blksz) : NULL;
    if (nblks && !buf) {
        close(fd);
        stats->files_failed++;
        return;
    }

    uint64_t bad_blks = 0;
    uint64_t written = 0;
    bool write_err = false;

    for (uint64_t b = 0; b < nblks; b++) {
        uint64_t rem = fsz - (b * blksz);
        size_t want = (rem < blksz) ? (size_t)rem : blksz;

        size_t got = 0;
        zfs_io_status_t io = zfs_read_dnode_block(pool, dnp, b, buf, blksz, &got, false);
        if (io == ZFS_IO_OK) {
            /* buf already filled */
        } else if (io == ZFS_IO_HOLE || io == ZFS_IO_REDACTED) {
            memset(buf, 0, want);
        } else {
            /* Corrupted/overwritten block: zero-fill & report exact offset! */
            memset(buf, 0, want);
            bad_blks++;
            if (bad_blks <= 5) {
                fprintf(stderr, "    [bad-blk] %s @ offset %llu..%llu (io=%d)\n",
                        display_path,
                        (unsigned long long)(b * blksz),
                        (unsigned long long)(b * blksz + want), (int)io);
            }
        }

        size_t off = 0;
        while (off < want) {
            ssize_t w = write(fd, buf + off, want - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                fprintf(stderr, "  [FAIL] write %s: %s\n", dest_path, strerror(errno));
                write_err = true;
                break;
            }
            off += (size_t)w;
        }
        if (write_err) break;
        written += want;
    }

    free(buf);

    if (!write_err) {
        if (st->valid) {
            fchmod(fd, (mode_t)(st->mode & 07777));
            struct timespec ts[2];
            ts[0].tv_sec = (time_t)st->mtime_sec;
            ts[0].tv_nsec = (long)(st->mtime_nsec < 1000000000ULL ? st->mtime_nsec : 0);
            ts[1] = ts[0];
            futimens(fd, ts);
        }
    }
    close(fd);

    char bsz[32];
    zfs_fmt_bytes(written, bsz, sizeof(bsz));
    if (write_err) {
        stats->files_failed++;
    } else if (bad_blks == 0) {
        printf("  [OK]      %-10s  %s\n", bsz, display_path);
        stats->files_ok++;
        stats->bytes_written += written;
    } else {
        printf("  [PARTIAL] %-10s  (%llu/%llu bad blocks zeroed)  %s\n",
               bsz, (unsigned long long)bad_blks, (unsigned long long)nblks, display_path);
        stats->files_partial++;
        stats->bad_blocks += bad_blks;
        stats->bytes_written += written;
    }
}

static void extract_object_recursive(zfs_pool_t *pool, const objset_phys_t *os,
                                     const zfs_sa_ctx_t *sa, const char *ds_name,
                                     uint64_t obj_id, const char *rel_path,
                                     const char *out_root, bool dry_run,
                                     obj_set_t *visited, extract_stats_t *stats,
                                     int depth) {
    if (depth > 128) return;

    zfs_dnode_buf_t dnb;
    if (zfs_read_dnode(pool, &os->os_meta_dnode, obj_id, &dnb) != ZFS_IO_OK) {
        fprintf(stderr, "  [FAIL] cannot read dnode %llu for %s:%s\n",
                (unsigned long long)obj_id, ds_name, rel_path);
        stats->files_failed++;
        return;
    }

    zfs_znode_stat_t st;
    zfs_sa_parse_znode(pool, sa, &dnb, &st);

    char display[4608];
    snprintf(display, sizeof(display), "%s:%s", ds_name, rel_path);

    char dest[4608];
    if (strcmp(rel_path, "/") == 0)
        snprintf(dest, sizeof(dest), "%s/%s", out_root, ds_name);
    else
        snprintf(dest, sizeof(dest), "%s/%s%s", out_root, ds_name, rel_path);

    bool is_dir = (dnb.dn.dn_type == DMU_OT_DIRECTORY_CONTENTS) ||
                  (st.valid && S_ISDIR(st.mode));
    bool is_lnk = (st.valid && S_ISLNK(st.mode));

    if (is_dir) {
        if (!obj_set_insert(visited, obj_id)) return;
        if (!dry_run) mkdir_p(dest);
        stats->dirs_created++;

        dir_list_t dl = { 0 };
        uint64_t bad_l = 0;
        if (zfs_zap_iter(pool, &dnb.dn, dir_zap_collect_cb, &dl, &bad_l) == 0) {
            if (dl.cnt > 1) qsort(dl.ents, dl.cnt, sizeof(dir_ent_t), dir_ent_cmp);
            for (size_t i = 0; i < dl.cnt; i++) {
                char child_rel[4096];
                if (strcmp(rel_path, "/") == 0)
                    snprintf(child_rel, sizeof(child_rel), "/%s", dl.ents[i].name);
                else
                    snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_path, dl.ents[i].name);
                extract_object_recursive(pool, os, sa, ds_name, dl.ents[i].obj_id,
                                         child_rel, out_root, dry_run, visited, stats, depth + 1);
            }
        }
        free(dl.ents);
        return;
    }

    if (is_lnk) {
        char link_target[1024] = "";
        if (st.has_symlink) {
            snprintf(link_target, sizeof(link_target), "%s", st.symlink);
        } else if (st.size > 0 && st.size < sizeof(link_target)) {
            /* Long symlink stored in block 0 of file dnode */
            size_t got = 0;
            size_t bsz = (size_t)dnb.dn.dn_datablkszsec << 9;
            if (bsz >= st.size && bsz <= 131072) {
                uint8_t *tmp = malloc(bsz);
                if (tmp) {
                    if (zfs_read_dnode_block(pool, &dnb.dn, 0, tmp, bsz, &got, false) == ZFS_IO_OK) {
                        size_t cp = st.size < sizeof(link_target) - 1 ? (size_t)st.size : sizeof(link_target) - 1;
                        memcpy(link_target, tmp, cp);
                        link_target[cp] = '\0';
                    }
                    free(tmp);
                }
            }
        }
        if (dry_run) {
            printf("  [DRY-RUN SYMLINK] %s -> %s\n", display, link_target);
        } else if (link_target[0]) {
            char parent[4096];
            snprintf(parent, sizeof(parent), "%s", dest);
            char *sl = strrchr(parent, '/');
            if (sl && sl > parent) { *sl = '\0'; mkdir_p(parent); }
            unlink(dest);
            if (symlink(link_target, dest) == 0)
                printf("  [SYMLINK] %s -> %s\n", display, link_target);
        }
        stats->symlinks_created++;
        return;
    }

    /* Regular file */
    extract_single_file(pool, &dnb, &st, dest, display, dry_run, stats);
}

int zfs_cmd_extract(const zfs_extract_opts_t *opts) {
    if (!opts->dry_run && (!opts->out_dir || !opts->out_dir[0])) {
        fprintf(stderr, "ERROR: --out <dest_dir> is required (or use --dry-run).\n");
        return 1;
    }

    /* Gather all requested targets from --list-file and CLI args */
    extract_target_t *targets = NULL;
    size_t nt = 0, cap = 0;

    if (opts->list_file && opts->list_file[0]) {
        FILE *fp = fopen(opts->list_file, "r");
        if (!fp) {
            fprintf(stderr, "ERROR: cannot open list file %s: %s\n",
                    opts->list_file, strerror(errno));
            return 1;
        }
        char line[4608];
        while (fgets(line, sizeof(line), fp)) {
            extract_target_t t;
            if (parse_target_line(line, opts->default_dataset, &t)) {
                if (nt >= cap) {
                    cap = cap ? cap * 2 : 64;
                    targets = realloc(targets, cap * sizeof(*targets));
                }
                targets[nt++] = t;
            }
        }
        fclose(fp);
    }

    for (int i = 0; i < opts->n_cli_targets; i++) {
        extract_target_t t;
        if (parse_target_line(opts->cli_targets[i], opts->default_dataset, &t)) {
            if (nt >= cap) {
                cap = cap ? cap * 2 : 64;
                targets = realloc(targets, cap * sizeof(*targets));
            }
            targets[nt++] = t;
        }
    }

    if (nt == 0) {
        fprintf(stderr, "ERROR: no targets specified (pass paths or --list-file <file>).\n");
        free(targets);
        return 1;
    }

    zfs_scan_state_t st;
    int rc = zfs_state_load(opts->state_path, &st);
    if (rc != 0) {
        fprintf(stderr, "ERROR: cannot load state %s: %s\n", opts->state_path, strerror(-rc));
        free(targets);
        return 1;
    }

    const char *dpath = (opts->override_disk && opts->override_disk[0]) ? opts->override_disk : st.disk_path;
    zfs_disk_t disk;
    rc = zfs_disk_open_ro(dpath, &disk);
    if (rc != 0) {
        fprintf(stderr, "ERROR: cannot open %s read-only: %s\n", dpath, strerror(-rc));
        free(targets);
        return 1;
    }

    zfs_pool_t pool;
    zfs_pool_init(&pool, &disk, st.part_start, st.psize, st.ashift);
    if (zfs_pool_load_mos(&pool, &st.best_ub.ub_rootbp) != ZFS_IO_OK) {
        fprintf(stderr, "ERROR: failed to load MOS from state.\n");
        zfs_pool_destroy(&pool);
        zfs_disk_close(&disk);
        free(targets);
        return 1;
    }

    zfs_dataset_entry_t *dsets = malloc(MAX_DISCOVERED_DATASETS * sizeof(*dsets));
    int nds = dsets ? zfs_enumerate_datasets(&pool, dsets, MAX_DISCOVERED_DATASETS) : 0;

    printf("=================================================================\n");
    printf(" zfsfix Phase 3: Selective Recovery (%zu target(s), %s)\n",
           nt, opts->dry_run ? "DRY-RUN" : opts->out_dir);
    printf("=================================================================\n");

    if (!opts->dry_run)
        mkdir_p(opts->out_dir);

    extract_stats_t stats;
    memset(&stats, 0, sizeof(stats));

    /* Process dataset-by-dataset so each dataset's SA table is loaded once */
    bool *matched = calloc(nt, sizeof(bool));

    for (int d = 0; d < nds; d++) {
        zfs_dataset_entry_t *ds = &dsets[d];
        if (!ds->objset_ok || ds->os_type != DMU_OST_ZFS) continue;

        /* Check if any target wants this dataset */
        bool any = false;
        for (size_t i = 0; i < nt; i++) {
            if (targets[i].dataset[0] == '\0') {
                if (!ds->is_snapshot) { any = true; break; }
            } else if (strcmp(targets[i].dataset, ds->name) == 0) {
                any = true;
                break;
            }
        }
        if (!any) continue;

        objset_phys_t os;
        size_t got = 0;
        if (zfs_read_bp(&pool, &ds->ds_bp, &os, sizeof(os), &got, true) != ZFS_IO_OK)
            continue;

        zfs_sa_ctx_t sa;
        zfs_sa_init(&pool, &os, &sa);
        obj_set_t visited;
        obj_set_init(&visited, 1024);

        for (size_t i = 0; i < nt; i++) {
            if (targets[i].dataset[0] != '\0' && strcmp(targets[i].dataset, ds->name) != 0)
                continue;
            if (targets[i].dataset[0] == '\0' && ds->is_snapshot)
                continue;

            uint64_t obj_id = 0;
            if (!resolve_path_in_dataset(&pool, &os, ds->root_obj, targets[i].path, &obj_id)) {
                if (targets[i].dataset[0] != '\0') {
                    fprintf(stderr, "  [NOT FOUND] %s:%s\n", ds->name, targets[i].path);
                }
                continue;
            }
            matched[i] = true;
            extract_object_recursive(&pool, &os, &sa, ds->name, obj_id,
                                     targets[i].path,
                                     opts->out_dir ? opts->out_dir : ".",
                                     opts->dry_run, &visited, &stats, 0);
        }

        obj_set_free(&visited);
        zfs_sa_free(&sa);
    }

    for (size_t i = 0; i < nt; i++) {
        if (!matched[i] && targets[i].dataset[0] == '\0') {
            fprintf(stderr, "  [NOT FOUND] %s (in any head dataset)\n", targets[i].path);
        }
    }

    char bsz[32];
    zfs_fmt_bytes(stats.bytes_written, bsz, sizeof(bsz));
    printf("=================================================================\n");
    printf(" Extraction Summary (%s)\n", opts->dry_run ? "DRY-RUN" : "DONE");
    printf("=================================================================\n");
    printf("  Files intact  : %llu\n", (unsigned long long)stats.files_ok);
    printf("  Files partial : %llu  (bad blocks zeroed: %llu)\n",
           (unsigned long long)stats.files_partial, (unsigned long long)stats.bad_blocks);
    printf("  Files failed  : %llu\n", (unsigned long long)stats.files_failed);
    printf("  Dirs / Links  : %llu / %llu\n",
           (unsigned long long)stats.dirs_created, (unsigned long long)stats.symlinks_created);
    printf("  Total bytes   : %s  |  DVA failovers used: %llu\n",
           bsz, (unsigned long long)pool.stat_dva_failovers);

    free(matched);
    free(dsets);
    free(targets);
    zfs_pool_destroy(&pool);
    zfs_disk_close(&disk);
    return (stats.files_failed > 0) ? 2 : 0;
}
