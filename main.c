/*
 * main.c - CLI entrypoint for zfsfix (Read-Only ZFS Recovery & Virtual Reconstruction Tool)
 */
#include "zfs_scan.h"
#include "zfs_ggate.h"
#include "zfs_fs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(const char *prog) {
    fprintf(stderr,
        "zfsfix - Strictly Read-Only OpenZFS Pool & Selective File Recovery Tool\n\n"
        "Usage:\n"
        "  Phase 0 (Triage & TRIM check):\n"
        "    %s probe <device> [--pool <name>]\n\n"
        "  Phase 1 (Discover labels/uberblocks/MOS & audit TXGs):\n"
        "    %s scan <device> [--pool <name>] [--state <file>] [--deep] [--threads N]\n\n"
        "  Phase 2 (Zero-write virtual overlay for native `zpool import -o readonly=on`):\n"
        "    %s mount-ro --state <file> [--disk <device>] [--unit N]\n\n"
        "  Phase 3a (Scan & verify recoverable file list without extracting):\n"
        "    %s list --state <file> [--dataset <ds>] [--path </sub/dir>]\n"
        "            [--verify-data] [--snapshots] [--out <files.tsv>]\n\n"
        "  Phase 3b (Extract ONLY selected files/folders from a list or CLI args):\n"
        "    %s extract --state <file> --out <dest_dir>\n"
        "               [--list-file <wanted.txt>] [--dataset <ds>] [--dry-run]\n"
        "               [dataset:/path ...]\n\n"
        "Safety:\n"
        "  All subcommands open the source device strictly O_RDONLY (ZERO writes).\n",
        prog, prog, prog, prog, prog);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    const char *cmd = argv[1];

    if (strcmp(cmd, "-h") == 0 || strcmp(cmd, "--help") == 0 || strcmp(cmd, "help") == 0) {
        print_usage(argv[0]);
        return 0;
    }

    /* Phase 0: probe */
    if (strcmp(cmd, "probe") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: %s probe <device> [--pool <name>]\n", argv[0]);
            return 1;
        }
        const char *dev = argv[2];
        const char *pool = NULL;
        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "--pool") == 0 && i + 1 < argc)
                pool = argv[++i];
            else {
                fprintf(stderr, "Unknown option: %s\n", argv[i]);
                return 1;
            }
        }
        return zfs_cmd_probe(dev, pool);
    }

    /* Phase 1: scan */
    if (strcmp(cmd, "scan") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: %s scan <device> [--pool <name>] [--state <file>] [--deep] [--threads N]\n", argv[0]);
            return 1;
        }
        const char *dev = argv[2];
        const char *pool = NULL;
        const char *state_out = "recovery.state";
        bool deep = false;
        int threads = 4;
        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "--pool") == 0 && i + 1 < argc)
                pool = argv[++i];
            else if (strcmp(argv[i], "--state") == 0 && i + 1 < argc)
                state_out = argv[++i];
            else if (strcmp(argv[i], "--deep") == 0)
                deep = true;
            else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc)
                threads = atoi(argv[++i]);
            else {
                fprintf(stderr, "Unknown option: %s\n", argv[i]);
                return 1;
            }
        }
        return zfs_cmd_scan(dev, pool, state_out, deep, threads);
    }

    /* Phase 2: mount-ro (zero-write GEOM Gate overlay) */
    if (strcmp(cmd, "mount-ro") == 0 || strcmp(cmd, "reconstruct") == 0) {
        const char *state_path = NULL;
        const char *override_disk = NULL;
        int unit = -1;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--state") == 0 && i + 1 < argc)
                state_path = argv[++i];
            else if (strcmp(argv[i], "--disk") == 0 && i + 1 < argc)
                override_disk = argv[++i];
            else if (strcmp(argv[i], "--unit") == 0 && i + 1 < argc)
                unit = atoi(argv[++i]);
            else {
                fprintf(stderr, "Unknown option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!state_path) {
            fprintf(stderr, "ERROR: --state <file> is required.\n");
            return 1;
        }
        return zfs_cmd_mount_ro(state_path, override_disk, unit);
    }

    /* Phase 3a: list / verify */
    if (strcmp(cmd, "list") == 0 || strcmp(cmd, "verify") == 0) {
        zfs_list_opts_t opts;
        memset(&opts, 0, sizeof(opts));
        if (strcmp(cmd, "verify") == 0)
            opts.verify_data = true;

        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--state") == 0 && i + 1 < argc)
                opts.state_path = argv[++i];
            else if (strcmp(argv[i], "--disk") == 0 && i + 1 < argc)
                opts.override_disk = argv[++i];
            else if (strcmp(argv[i], "--dataset") == 0 && i + 1 < argc)
                opts.dataset_filter = argv[++i];
            else if (strcmp(argv[i], "--path") == 0 && i + 1 < argc)
                opts.path_prefix = argv[++i];
            else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc)
                opts.out_tsv_path = argv[++i];
            else if (strcmp(argv[i], "--verify-data") == 0)
                opts.verify_data = true;
            else if (strcmp(argv[i], "--snapshots") == 0)
                opts.include_snapshots = true;
            else {
                fprintf(stderr, "Unknown option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!opts.state_path) {
            fprintf(stderr, "ERROR: --state <file> is required.\n");
            return 1;
        }
        return zfs_cmd_list(&opts);
    }

    /* Phase 3b: extract */
    if (strcmp(cmd, "extract") == 0) {
        zfs_extract_opts_t opts;
        memset(&opts, 0, sizeof(opts));
        const char *cli_targets[1024];
        int n_cli = 0;

        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--state") == 0 && i + 1 < argc)
                opts.state_path = argv[++i];
            else if (strcmp(argv[i], "--disk") == 0 && i + 1 < argc)
                opts.override_disk = argv[++i];
            else if (strcmp(argv[i], "--dataset") == 0 && i + 1 < argc)
                opts.default_dataset = argv[++i];
            else if (strcmp(argv[i], "--list-file") == 0 && i + 1 < argc)
                opts.list_file = argv[++i];
            else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc)
                opts.out_dir = argv[++i];
            else if (strcmp(argv[i], "--dry-run") == 0)
                opts.dry_run = true;
            else if (argv[i][0] == '-') {
                fprintf(stderr, "Unknown option: %s\n", argv[i]);
                return 1;
            } else if (n_cli < 1024) {
                cli_targets[n_cli++] = argv[i];
            }
        }
        if (!opts.state_path) {
            fprintf(stderr, "ERROR: --state <file> is required.\n");
            return 1;
        }
        opts.cli_targets = cli_targets;
        opts.n_cli_targets = n_cli;
        return zfs_cmd_extract(&opts);
    }

    fprintf(stderr, "Unknown command: %s\n\n", cmd);
    print_usage(argv[0]);
    return 1;
}
