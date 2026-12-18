/*
 * zfs_crypto.h - OpenZFS checksum verification and decompression routines
 */
#ifndef ZFSFIX_CRYPTO_H
#define ZFSFIX_CRYPTO_H

#include "zfs_ondisk.h"

/* Compute checksums */
void zfs_cksum_fletcher2(const void *buf, size_t size, bool byteswap, zio_cksum_t *out);
void zfs_cksum_fletcher4(const void *buf, size_t size, bool byteswap, zio_cksum_t *out);
void zfs_cksum_sha256(const void *buf, size_t size, zio_cksum_t *out);
void zfs_cksum_sha512_256(const void *buf, size_t size, bool byteswap, zio_cksum_t *out);

/* Verify a block pointer's checksum against raw on-disk physical buffer.
 * Returns: 1 = valid, 0 = mismatch, -1 = unsupported checksum algorithm. */
int zfs_verify_bp_checksum(const blkptr_t *bp, const void *raw_buf, size_t psize);

/* Verify embedded checksum (ZIO_CHECKSUM_LABEL or ZIO_CHECKSUM_GANG_HEADER).
 * Does NOT mutate caller's buffer (copies to temporary buffer if needed).
 * Returns: true if magic and SHA-256 checksum match. */
bool zfs_verify_embedded_checksum(const void *buf, size_t size, const zio_cksum_t *verifier);

/* Compute and stamp embedded ZEC_MAGIC + SHA-256 checksum into buf[size - 40..size]. */
void zfs_stamp_embedded_checksum(void *buf, size_t size, const zio_cksum_t *verifier);

/* Decompress a ZFS block (raw_buf[psize] -> dst[lsize]).
 * Returns 0 on success, negative on error. */
int zfs_decompress_block(uint8_t comp, const void *src, size_t s_len, void *dst, size_t d_len);

/* Decode an embedded blkptr_t into dst[lsize]. Returns 0 on success. */
int zfs_decode_embedded_bp(const blkptr_t *bp, void *dst, size_t dst_len);

/* Fast partial LZ4 probe for scanning compressed metadata blocks.
 * Returns decoded bytes (>= 0) on success, < 0 on failure. */
int zfs_lz4_probe_partial(const void *src, size_t s_len, void *dst, size_t target_out, size_t max_out);

/* Human-readable names */
const char *zfs_checksum_name(uint8_t cksum);
const char *zfs_compress_name(uint8_t comp);

#endif /* ZFSFIX_CRYPTO_H */
