/*
 * zfs_ggate.c - Phase 2: Zero-write GEOM Gate virtual overlay for native ZFS readonly import
 */
#include "zfs_ggate.h"
#include "zfs_crypto.h"
#include "zfs_io.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/bio.h>
#include <sys/linker.h>
#include <sys/module.h>
#ifdef __FreeBSD__
#include <geom/gate/g_gate.h>
#endif

static volatile sig_atomic_t g_stop = 0;

static void handle_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

int zfs_synthesize_labels(const zfs_scan_state_t *st, uint8_t *labels_out) {
    if (!st || !labels_out || !st->has_nvlist || st->best_txg == 0 || st->psize < SPA_MINDEVSIZE)
        return -EINVAL;

    memset(labels_out, 0, 4ULL * VDEV_LABEL_SIZE);

    uint64_t ashift = st->ashift ? st->ashift : 12;
    uint64_t ub_shift = ashift;
    if (ub_shift < UBERBLOCK_SHIFT) ub_shift = UBERBLOCK_SHIFT;
    if (ub_shift > MAX_UBERBLOCK_SHIFT) ub_shift = MAX_UBERBLOCK_SHIFT;
    size_t ub_size = 1ULL << ub_shift;

    /* Put uberblock in slot (txg % ub_count) just like OpenZFS does */
    size_t ub_count = VDEV_UBERBLOCK_RING >> ub_shift;
    size_t ub_slot = (size_t)(st->best_ub.ub_txg % ub_count);
    size_t ub_rel_off = VDEV_SKIP_SIZE + VDEV_PHYS_SIZE + (ub_slot << ub_shift);

    for (int l = 0; l < 4; l++) {
        uint8_t *lbl = labels_out + (size_t)l * VDEV_LABEL_SIZE;

        /* 1. Boot envblock (8 KiB at offset 8 KiB) with valid label checksum */
        uint64_t be_off = vdev_label_offset(st->psize, l, VDEV_PAD_SIZE);
        zio_cksum_t be_ver = {{ be_off, 0, 0, 0 }};
        zfs_stamp_embedded_checksum(lbl + VDEV_PAD_SIZE, VDEV_PAD_SIZE, &be_ver);

        /* 2. vdev_phys nvlist (112 KiB at offset 16 KiB) */
        memcpy(lbl + VDEV_SKIP_SIZE, st->nvlist_raw, sizeof(st->nvlist_raw));
        uint64_t vp_off = vdev_label_offset(st->psize, l, VDEV_SKIP_SIZE);
        zio_cksum_t vp_ver = {{ vp_off, 0, 0, 0 }};
        zfs_stamp_embedded_checksum(lbl + VDEV_SKIP_SIZE, VDEV_PHYS_SIZE, &vp_ver);

        /* 3. Best Uberblock in ring (128 KiB at offset 128 KiB) */
        memcpy(lbl + ub_rel_off, &st->best_ub, sizeof(uberblock_t));
        uint64_t ub_off = vdev_label_offset(st->psize, l, ub_rel_off);
        zio_cksum_t ub_ver = {{ ub_off, 0, 0, 0 }};
        zfs_stamp_embedded_checksum(lbl + ub_rel_off, ub_size, &ub_ver);
    }

    return 0;
}

/* Serve a virtual read [voff, voff + len) from RAM labels or underlying RO disk */
static int serve_virtual_read(const zfs_disk_t *disk, uint64_t part_start, uint64_t psize,
                              const uint8_t *labels, uint64_t voff, size_t len, uint8_t *dst) {
    if (voff >= psize || len > psize - voff)
        return EIO;

    /* First read underlying raw disk region (fast path for 99.99% of I/Os) */
    ssize_t r = zfs_disk_pread(disk, dst, len, part_start + voff);
    if (r != (ssize_t)len)
        return EIO;

    /* Overlay any bytes intersecting L0, L1, L2, or L3 */
    const uint64_t l_starts[4] = {
        0ULL,
        VDEV_LABEL_SIZE,
        psize - 2ULL * VDEV_LABEL_SIZE,
        psize - VDEV_LABEL_SIZE
    };

    uint64_t vend = voff + len;
    for (int l = 0; l < 4; l++) {
        uint64_t ls = l_starts[l];
        uint64_t le = ls + VDEV_LABEL_SIZE;
        uint64_t ov_s = (voff > ls) ? voff : ls;
        uint64_t ov_e = (vend < le) ? vend : le;
        if (ov_s < ov_e) {
            memcpy(dst + (ov_s - voff),
                   labels + (size_t)l * VDEV_LABEL_SIZE + (ov_s - ls),
                   (size_t)(ov_e - ov_s));
        }
    }

    return 0;
}

int zfs_cmd_mount_ro(const char *state_path, const char *override_disk, int unit) {
#ifndef __FreeBSD__
    (void)state_path; (void)override_disk; (void)unit;
    fprintf(stderr, "ERROR: GEOM Gate virtual overlay is only supported on FreeBSD.\n");
    return 1;
#else
    zfs_scan_state_t st;
    int rc = zfs_state_load(state_path, &st);
    if (rc != 0) {
        fprintf(stderr, "ERROR: cannot load scan state %s: %s\n", state_path, strerror(-rc));
        return 1;
    }

    if (!st.has_nvlist || st.best_txg == 0) {
        fprintf(stderr, "ERROR: state file does not contain a complete label+uberblock for pool reconstruction.\n");
        fprintf(stderr, "       Use Phase 3 (`zfsfix list` / `zfsfix extract`) for direct metadata extraction.\n");
        return 1;
    }

    const char *dpath = (override_disk && override_disk[0]) ? override_disk : st.disk_path;
    zfs_disk_t disk;
    rc = zfs_disk_open_ro(dpath, &disk);
    if (rc != 0) {
        fprintf(stderr, "ERROR: cannot open %s read-only: %s\n", dpath, strerror(-rc));
        return 1;
    }

    uint8_t *labels = malloc(4ULL * VDEV_LABEL_SIZE);
    if (!labels) {
        zfs_disk_close(&disk);
        return 1;
    }

    if (zfs_synthesize_labels(&st, labels) != 0) {
        fprintf(stderr, "ERROR: failed to synthesize VDEV labels.\n");
        free(labels);
        zfs_disk_close(&disk);
        return 1;
    }

    /* Open /dev/ggctl (load geom_gate kernel module if needed) */
    int ctlfd = open("/dev/" G_GATE_CTL_NAME, O_RDWR);
    if (ctlfd < 0 && errno == ENOENT) {
        if (kldload("geom_gate") >= 0)
            ctlfd = open("/dev/" G_GATE_CTL_NAME, O_RDWR);
    }
    if (ctlfd < 0) {
        fprintf(stderr, "ERROR: cannot open /dev/%s: %s\n", G_GATE_CTL_NAME, strerror(errno));
        fprintf(stderr, "Hint: run `sudo kldload geom_gate` and re-run as root.\n");
        free(labels);
        zfs_disk_close(&disk);
        return 1;
    }

    struct g_gate_ctl_create ggi;
    memset(&ggi, 0, sizeof(ggi));
    ggi.gctl_version = G_GATE_VERSION;
    ggi.gctl_mediasize = (off_t)st.psize;
    ggi.gctl_sectorsize = disk.sectorsize ? disk.sectorsize : 512;
    ggi.gctl_flags = G_GATE_FLAG_READONLY;
    ggi.gctl_maxcount = 256;
    ggi.gctl_timeout = 30;
    ggi.gctl_unit = (unit >= 0) ? unit : G_GATE_UNIT_AUTO;
    snprintf(ggi.gctl_info, sizeof(ggi.gctl_info),
             "zfsfix RO overlay for pool '%s' on %s", st.pool_name, dpath);

    if (ioctl(ctlfd, G_GATE_CMD_CREATE, &ggi) < 0) {
        fprintf(stderr, "ERROR: G_GATE_CMD_CREATE failed: %s\n", strerror(errno));
        close(ctlfd);
        free(labels);
        zfs_disk_close(&disk);
        return 1;
    }

    char psz[64], tbuf[32];
    zfs_fmt_bytes(st.psize, psz, sizeof(psz));
    zfs_fmt_time(st.best_timestamp, tbuf, sizeof(tbuf));

    printf("=================================================================\n");
    printf(" zfsfix Phase 2: Zero-Write Virtual ZFS Overlay ACTIVE\n");
    printf("=================================================================\n");
    printf("Virtual Device : /dev/ggate%d  (READ-ONLY! ZERO writes to %s)\n", ggi.gctl_unit, dpath);
    printf("Backing Disk   : %s  (part_start=%llu, psize=%s)\n",
           dpath, (unsigned long long)st.part_start, psz);
    printf("Target Pool    : %s  (TXG %llu @ %s)\n\n",
           st.pool_name, (unsigned long long)st.best_txg, tbuf);
    printf("In ANOTHER terminal, you can now safely test native OpenZFS:\n");
    printf("  1) Inspect labels : sudo zdb -l /dev/ggate%d\n", ggi.gctl_unit);
    printf("  2) Test RO import : sudo zpool import -o readonly=on -N -d /dev %s\n",
           st.pool_name);
    printf("  3) List datasets  : zfs list -r %s\n", st.pool_name);
    printf("  4) Mount a dataset: sudo mount -t zfs -o ro %s /mnt/recover\n", st.pool_name);
    printf("  5) When done      : sudo zpool export %s  (then press Ctrl-C here!)\n\n", st.pool_name);
    printf("Serving read-only requests... Press Ctrl-C to stop & destroy /dev/ggate%d.\n",
           ggi.gctl_unit);
    fflush(stdout);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sig;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    size_t buf_cap = 1ULL << 20; /* 1 MiB initial I/O buffer */
    uint8_t *iobuf = malloc(buf_cap);
    uint64_t io_count = 0;

    while (!g_stop && iobuf) {
        struct g_gate_ctl_io ggio;
        memset(&ggio, 0, sizeof(ggio));
        ggio.gctl_version = G_GATE_VERSION;
        ggio.gctl_unit = ggi.gctl_unit;
        ggio.gctl_data = iobuf;
        ggio.gctl_length = (off_t)buf_cap;
        ggio.gctl_error = 0;

        if (ioctl(ctlfd, G_GATE_CMD_START, &ggio) < 0) {
            if (errno == EINTR) continue;
            if (errno == ECANCELED || errno == ENXIO)
                break;
            fprintf(stderr, "G_GATE_CMD_START ioctl error: %s\n", strerror(errno));
            break;
        }

        if (ggio.gctl_error == ECANCELED || ggio.gctl_error == ENXIO)
            break;
        if (ggio.gctl_error == ENOMEM && (size_t)ggio.gctl_length > buf_cap) {
            uint8_t *nb = realloc(iobuf, (size_t)ggio.gctl_length);
            if (!nb) break;
            iobuf = nb;
            buf_cap = (size_t)ggio.gctl_length;
            continue;
        }
        if (ggio.gctl_error != 0) {
            fprintf(stderr, "G_GATE_CMD_START gctl_error: %s\n", strerror(ggio.gctl_error));
            break;
        }

        if (ggio.gctl_cmd == BIO_READ) {
            if ((size_t)ggio.gctl_length > buf_cap) {
                uint8_t *nb = realloc(iobuf, (size_t)ggio.gctl_length);
                if (!nb) {
                    ggio.gctl_error = ENOMEM;
                } else {
                    iobuf = nb;
                    buf_cap = (size_t)ggio.gctl_length;
                    ggio.gctl_data = iobuf;
                    ggio.gctl_error = serve_virtual_read(&disk, st.part_start, st.psize,
                                                         labels, (uint64_t)ggio.gctl_offset,
                                                         (size_t)ggio.gctl_length, iobuf);
                    io_count++;
                }
            } else {
                ggio.gctl_error = serve_virtual_read(&disk, st.part_start, st.psize,
                                                     labels, (uint64_t)ggio.gctl_offset,
                                                     (size_t)ggio.gctl_length, iobuf);
                io_count++;
            }
        } else {
            /* Strictly refuse all writes / deletes / flushes */
            ggio.gctl_error = EROFS;
        }

        if (ioctl(ctlfd, G_GATE_CMD_DONE, &ggio) < 0) {
            if (errno != EINTR) {
                fprintf(stderr, "G_GATE_CMD_DONE error: %s\n", strerror(errno));
                break;
            }
        }
    }

    printf("\nShutting down /dev/ggate%d (served %llu read I/Os, 0 writes to %s)...\n",
           ggi.gctl_unit, (unsigned long long)io_count, dpath);

    struct g_gate_ctl_destroy ggd;
    memset(&ggd, 0, sizeof(ggd));
    ggd.gctl_version = G_GATE_VERSION;
    ggd.gctl_unit = ggi.gctl_unit;
    ggd.gctl_force = 1;
    ioctl(ctlfd, G_GATE_CMD_DESTROY, &ggd);

    free(iobuf);
    close(ctlfd);
    free(labels);
    zfs_disk_close(&disk);
    return 0;
#endif
}
