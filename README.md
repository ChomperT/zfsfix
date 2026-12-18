# zfsfix — Strictly Read-Only OpenZFS Pool & Selective File Recovery Tool

**Language**: **English** | [简体中文](README.zh-CN.md)

`zfsfix` is a standalone C11 data-recovery and forensic tool designed for **OpenZFS 2.x** pools on **FreeBSD** when a single-disk ZFS data pool has been accidentally repartitioned and overwritten with a newly created pool (e.g., an OS installer mistakenly recreating GPT partitions and a new `zroot` pool on a data disk).

It implements a **four-phase, zero-write recovery workflow**:
1. **Phase 0 (`probe`)** — Read-only triage: inspect GPT, estimate how much data the new pool actually wrote, sample the disk to check for NVMe TRIM/Deallocate, and hunt for surviving old VDEV labels.
2. **Phase 1 (`scan`)** — Deep discovery & TXG health audit: find surviving VDEV labels/uberblocks (Layer A) or full-disk scan for raw/LZ4-compressed `objset_phys_t` blocks when all 4 labels are wiped (Layer B), verify MOS and dataset trees, and save a portable `.state` snapshot.
3. **Phase 2 (`mount-ro`)** — Zero-write pool reconstruction test: synthesize L0–L3 VDEV labels in RAM and expose the reconstructed pool via FreeBSD's **GEOM Gate** (`/dev/ggate<N>`) in strict `G_GATE_FLAG_READONLY` mode so native OpenZFS (`zpool import -o readonly=on`) can verify and mount the pool without touching a single byte on the physical disk.
4. **Phase 3 (`list` / `verify` / `extract`)** — Fault-tolerant catalog & selective recovery: generate a verified TSV catalog of all recoverable files/directories without consuming target storage, then selectively extract only user-specified files or directories (via CLI arguments or a `--list-file`) when spare disk space is limited.

---

## ⚠️ Safety Guarantees & Prerequisites

- **Strictly `O_RDONLY` on source device**: Every subcommand opens the source disk exclusively with `O_RDONLY`. `zfsfix` **never** writes to the source disk.
- **Double-layer read-only protection in Phase 2**: The virtual overlay device `/dev/ggate<N>` is created with `G_GATE_FLAG_READONLY` and explicitly returns `EROFS` on any non-read BIO request.
- **Stop writing immediately**: Before running `zfsfix`, export the accidentally created pool (`zpool export`) and never run `zpool trim`, `zpool scrub`, or `zpool upgrade` on the affected disk.
- **Important physical realities**:
  - **NVMe TRIM / Discard**: If full-disk TRIM was issued to the NVMe drive, the controller maps discarded LBAs to zeros and software recovery is impossible. Phase 0 (`probe`) detects this immediately via disk-wide sampling.
  - **Encryption**: Currently targets unencrypted single-disk stripe pools. Encrypted pools (ZFS native encryption or LUKS) are not decrypted by Phase 3 (though Phase 2 native `zpool import -o readonly=on` can still load keys natively if metadata survived).

---

## Architecture & Technical Design

### Why Recovery Succeeds on Overwritten OpenZFS Disks

1. **Partition Offset Mismatch Often Preserves Old Labels (L2 / L3)**:
   When OpenZFS on Linux creates a whole-disk pool, it reserves an **8 MiB `Solaris Reserved` partition** at the end of the disk, placing old labels L2 & L3 roughly 8.5 MiB before the disk end. A FreeBSD installer typically extends `freebsd-zfs` to the very end of the disk, leaving old L2/L3 (containing the full XDR `nvlist` and 32 historical uberblocks) completely intact.
2. **Exact Geometry Recovery via Embedded Label Checksums**:
   Each 256 KiB VDEV label embeds a SHA-256 `zio_eck_t` verifier keyed by `vdev_label_offset(psize, l, rel_offset)`. Combining `asize` from the surviving `nvlist` (`psize = asize + 4 MiB + 512 KiB`) with the verified label index (`L0`–`L3`) pinpoints the exact original `part_start` to the byte.
3. **Self-Verifying Block Pointers & Multi-Copy Failover**:
   Every ZFS `blkptr_t` carries up to 3 DVAs (`copies=2/3` for MOS and metadata) and a 256-bit checksum. If copy 0 was overwritten by the new pool, `zfsfix` automatically fails over to `dva[1]` and `dva[2]`.
4. **Recovery Even When All 4 Labels Are Wiped (Layer B)**:
   `scan --deep` runs a multi-threaded 4 KiB-aligned full-disk scan detecting both uncompressed and OpenZFS LZ4-compressed `objset_phys_t` (`DMU_OST_META` & `DMU_OST_ZFS`), infers `part_start` by validating child `os_meta_dnode.dn_blkptr[0]` checksums, and synthesizes a verified MOS root pointer for Phase 3.

### Workflow Diagram

```text
  /dev/<disk> (O_RDONLY)
         │
         ▼
  [Phase 0: probe] ──► GPT layout + new pool usage + TRIM sample + head/tail 64 MiB label check
         │
         ▼
  [Phase 1: scan]  ──► Layer A: head 512 MiB / tail 64 MiB label & uberblock audit
         │             Layer B (--deep): multi-threaded full-disk objset_phys_t scan
         │             Outputs: recovery.state (verified part_start, psize, best_ub, nvlist)
         ├──────────────────────────────────────────────────────────┐
         ▼                                                          ▼
  [Phase 2: mount-ro]                                    [Phase 3: list / verify / extract]
   Synthesize L0–L3 in RAM (1 MiB)                        Fault-tolerant MOS -> DSL -> ZAP -> SA
   Expose /dev/ggateN (G_GATE_FLAG_READONLY)               ├─ list/verify -> files.tsv (INTACT/PARTIAL/DAMAGED)
   Native: zpool import -o readonly=on -N -d /dev <pool>   └─ extract --list-file wanted.txt --out <dest>
```

### Source Module Layout

| File | Responsibility |
| :--- | :--- |
| `zfs_ondisk.h` | Bit-exact OpenZFS 2.x on-disk structures (`blkptr_t`, `uberblock_t`, `vdev_label_t`, `objset_phys_t`, `dnode_phys_t`, `dsl_dir_phys_t`, `dsl_dataset_phys_t`, MicroZAP/FatZAP, SA, GPT) with compile-time `_Static_assert` checks. |
| `zfs_crypto.h` / `zfs_crypto.c` | Checksums (`fletcher2`, `fletcher4`, `sha256` BE-word, `sha512/256`, embedded `ZIO_CHECKSUM_LABEL` / `ZIO_CHECKSUM_GANG_HEADER` verify & stamp) and decompression (`off`, `empty`, `lz4`, OpenZFS magicless `zstd`, `gzip1-9`, `lzjb`, `zle`, embedded BPs). |
| `zfs_nvlist.h` / `zfs_nvlist.c` | Bounds-checked standalone XDR `nvlist` parser for VDEV labels and MOS `config` objects. |
| `zfs_io.h` / `zfs_io.c` | Strictly `O_RDONLY` disk reader with automatic FreeBSD sector-alignment bounce buffering (`DIOCGMEDIASIZE` / `DIOCGSECTORSIZE`), 2048-bucket metadata block cache, multi-DVA failover, gang blocks (512B–4096B headers), large dnodes (up to 16 KiB), fault-tolerant MicroZAP/FatZAP reader, and 8-byte-aligned SA + spill block parser. |
| `zfs_scan.h` / `zfs_scan.c` | Phase 0 (`probe`) and Phase 1 (`scan` Layer A & multi-threaded Layer B), recursive DSL dataset/snapshot enumeration, TXG audit table, and `.state` serialization. |
| `zfs_ggate.h` / `zfs_ggate.c` | Phase 2 (`mount-ro`): in-memory L0–L3 label synthesizer (stamping `vl_be`, `vl_vdev_phys`, and `vl_uberblock`) and FreeBSD GEOM Gate read-only server loop. |
| `zfs_fs.h` / `zfs_fs.c` | Phase 3 (`list`, `verify`, `extract`): cycle-guarded recursive directory walker, full-file block checksum verifier, flexible `--list-file` parser (plain paths, `dataset:/path`, or direct `files.tsv` lines), partial-block zeroing with damaged range logs, permissions & mtime preservation. |
| `main.c` & `Makefile` | Unified CLI dispatcher and FreeBSD `clang` (`-std=gnu11`) build script. |

### Supported On-Disk Features & Current Limitations

- **Supported**: Single-disk stripe vdevs (`vdev_id == 0`), `ashift` 9–13, large dnodes, embedded `blkptr_t`, gang blocks, snapshots, MicroZAP & FatZAP (embedded & external pointer tables), SA bonus + spill blocks, legacy `DMU_OT_ZNODE`, compression (`off`, `empty`, `lz4`, `zstd`, `gzip-1..9`, `lzjb`, `zle`), checksums (`off`, `fletcher2`, `fletcher4`, `sha256`, `sha512`).
- **Not yet supported in standalone Phase 3**: Multi-vdev / RAIDZ striping, ZFS native encryption, `blake3` / `skein` / `edonr` checksums (if a pool uses these and labels survived, **Phase 2 `mount-ro`** delegates directly to FreeBSD's native OpenZFS kernel, which supports all of them).

---

## Build Instructions (FreeBSD)

### Dependencies
- Base FreeBSD: `/usr/bin/clang`, `libz`, `libcrypto`, `geom_gate` kernel module
- Ports/pkg libraries in `/usr/local`: `liblz4`, `zstd` (`pkg install liblz4 zstd`)

### Compile
```sh
cd zfsfix
make
```

Clean build artifacts:
```sh
make clean
```

---

## Step-by-Step Usage Guide

> All examples below use `/dev/ndaX` as a placeholder for the overwritten disk device (e.g., `/dev/nda0`, `/dev/da1`, or a disk image file) and `datapool` as the original pool name. Accessing raw GEOM devices on FreeBSD requires `root` (`sudo`).

### Phase 0: Read-Only Triage & TRIM Check
Check current GPT partitions, estimate how much data was written to the newly created pool, verify whether TRIM wiped the drive, and quick-scan head/tail 64 MiB for surviving old labels:
```sh
sudo ./zfsfix probe /dev/ndaX --pool datapool
```

### Phase 1: Deep Discovery & TXG Health Audit
Scan head 512 MiB and tail 64 MiB, audit all surviving `datapool` uberblock TXGs from newest to oldest, list discovered datasets/snapshots, and save the best verified state to `recovery.state`:
```sh
sudo ./zfsfix scan /dev/ndaX --pool datapool --state recovery.state
```

If Layer A reports that all 4 old VDEV labels were wiped in-place, run Layer B multi-threaded full-disk `objset_phys_t` scanning:
```sh
sudo ./zfsfix scan /dev/ndaX --pool datapool --state recovery.state --deep --threads 8
```

### Phase 2: Zero-Write Pool Reconstruction Test (Optional / Recommended)
Expose the reconstructed `datapool` pool as a read-only virtual device `/dev/ggate0` (**zero writes to `/dev/ndaX`**):

Terminal 1:
```sh
sudo ./zfsfix mount-ro --state recovery.state
```

Terminal 2 (test native OpenZFS read-only import):
```sh
# 1. Verify synthesized labels
sudo zdb -l /dev/ggate0

# 2. Import pool strictly read-only without auto-mounting
sudo zpool import -o readonly=on -N -d /dev datapool

# 3. Inspect pool health and datasets
zpool status datapool
zfs list -r -t all datapool

# 4. Mount a dataset read-only to inspect/copy files directly
sudo mkdir -p /mnt/recover
sudo mount -t zfs -o ro datapool /mnt/recover

# 5. Clean teardown when finished
sudo umount /mnt/recover
sudo zpool export datapool
# Then press Ctrl-C in Terminal 1 to destroy /dev/ggate0
```

### Phase 3a: Generate & Verify Recoverable File Catalog (Zero Extra Disk Space)
If Phase 2 cannot import the pool (e.g., partial MOS/metaslab overwrite) or you want an exact integrity inventory before copying anything:

1. **Fast metadata scan** (lists all directories, files, sizes, mtimes in seconds):
   ```sh
   sudo ./zfsfix list --state recovery.state --out files.tsv
   ```
2. **Full data-block checksum verification** (reads and verifies every data block's 256-bit ZFS checksum; marks each file `INTACT`, `PARTIAL`, or `DAMAGED`):
   ```sh
   sudo ./zfsfix verify --state recovery.state --out files_verified.tsv
   ```
   Optional filters:
   - `--dataset datapool/media` — inspect a specific dataset only
   - `--path /Documents` — inspect a specific subdirectory only
   - `--snapshots` — include ZFS snapshots

#### TSV Output Format (`files.tsv`)
```tsv
# STATUS	TYPE	SIZE	MTIME	BLOCKS_OK/TOT	DATASET	PATH
OK	DIR	0	2026-01-15 18:10:02	0/0	datapool	/Photos
INTACT	FILE	4821904	2026-01-15 18:10:02	37/37	datapool	/Photos/IMG_001.jpg
PARTIAL	FILE	104857600	2026-01-14 09:00:11	798/800	datapool	/Backups/archive.tar
```
- `INTACT`: All data blocks passed ZFS checksum verification.
- `PARTIAL`: Some blocks were overwritten/corrupted; undamaged portions can still be recovered (corrupted blocks are zero-filled and logged with exact byte offsets).
- `DAMAGED`: No valid data blocks remain for this file.
- `META_OK` / `META_PARTIAL`: Shown in fast `list` mode (dnode metadata readable; data blocks not yet checksum-checked).
- `META_ERR` / `DIR_ERR`: Dnode or directory ZAP block unreadable.

### Phase 3b: Selective Recovery from a File List
Create a text file `wanted.txt` containing only the files/folders you want to recover. Three line formats are accepted (and can be freely mixed; `#` comments and blank lines are ignored):

```text
# 1. Direct dataset:/path (directories are extracted recursively)
datapool:/Photos/2026
datapool/work:/Projects/report.pdf

# 2. Plain path (matched across head datasets, or scoped with --dataset)
/Documents/important.docx

# 3. Lines copied or grepped directly from files.tsv / files_verified.tsv!
INTACT	FILE	4821904	2026-01-15 18:10:02	37/37	datapool	/Photos/IMG_001.jpg
```

Example workflow using `grep`:
```sh
grep -E "Photos|Documents" files_verified.tsv > wanted.txt

# Step 1: Dry-run to verify integrity and total bytes required (writes nothing!)
sudo ./zfsfix extract --state recovery.state --list-file wanted.txt --dry-run

# Step 2: Extract selected files to another disk/mountpoint (NEVER onto the source disk!)
sudo ./zfsfix extract --state recovery.state --list-file wanted.txt --out /mnt/recovery_out
```

You can also pass paths directly on the command line:
```sh
sudo ./zfsfix extract --state recovery.state --out /mnt/recovery_out datapool:/Documents/taxes.pdf datapool:/Photos/2026
```

---

## CLI Reference

| Subcommand | Options | Description |
| :--- | :--- | :--- |
| `probe <dev>` | `--pool <name>` | Phase 0 read-only GPT, new-pool usage, TRIM sampling, and quick label probe. |
| `scan <dev>` | `--pool <name>`, `--state <file>` (default `recovery.state`), `--deep`, `--threads <N>` (default `4`) | Phase 1 label/uberblock discovery, MOS/dataset TXG audit, optional Layer B deep scan. |
| `mount-ro` (alias `reconstruct`) | `--state <file>`, `--disk <dev>`, `--unit <N>` | Phase 2 zero-write GEOM Gate virtual overlay (`/dev/ggate<N>`). |
| `list` | `--state <file>`, `--disk <dev>`, `--dataset <ds>`, `--path </dir>`, `--verify-data`, `--snapshots`, `--out <file>` | Phase 3a fault-tolerant directory listing and optional checksum verification. |
| `verify` | Same as `list` | Shorthand for `list --verify-data`. |
| `extract` | `--state <file>`, `--out <dir>`, `--list-file <file>`, `--dataset <ds>`, `--disk <dev>`, `--dry-run`, `[targets...]` | Phase 3b selective file/directory extraction with checksum verification. |

---

## Troubleshooting

- **`cannot open /dev/ndaX read-only: Permission denied`**: Run with `sudo` (FreeBSD raw disks are `root:operator 0640`).
- **`cannot open /dev/ggctl`**: Run `sudo kldload geom_gate` before `mount-ro`.
- **`All sampled blocks are ZERO` during `probe`**: The NVMe drive likely received a full-disk TRIM/Deallocate; software-level recovery is generally not possible if blocks return zeroed data.
- **No old labels found in `scan`**: Re-run with `--deep --threads 8` to search for raw/LZ4 `objset_phys_t` blocks directly.
- **Partial files during `extract`**: Corrupted/overwritten blocks are printed to `stderr` with exact `[bad-blk] ... @ offset X..Y` ranges and zero-filled in the output file so the rest of the file remains usable.

---

## License

This project is licensed under the **BSD 2-Clause License** — see [LICENSE](LICENSE) for details.
