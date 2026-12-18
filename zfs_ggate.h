/*
 * zfs_ggate.h - Phase 2: Zero-write GEOM Gate virtual overlay for native ZFS readonly import
 */
#ifndef ZFSFIX_GGATE_H
#define ZFSFIX_GGATE_H

#include "zfs_scan.h"

/* Build 4 x 256 KiB synthesized VDEV labels (L0..L3) into labels_out[4 * VDEV_LABEL_SIZE].
 * Returns 0 on success. */
int zfs_synthesize_labels(const zfs_scan_state_t *st, uint8_t *labels_out);

/* Serve the reconstructed pool vdev strictly READ-ONLY via FreeBSD GEOM Gate (/dev/ggate<unit>).
 * Never writes a single byte to the underlying physical disk.
 * Runs until SIGINT/SIGTERM, then cleanly destroys the ggate device. */
int zfs_cmd_mount_ro(const char *state_path, const char *override_disk, int unit);

#endif /* ZFSFIX_GGATE_H */
