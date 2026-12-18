/*
 * zfs_crypto.c - OpenZFS checksum verification and decompression routines
 */
#include "zfs_crypto.h"

#include <stdlib.h>
#include <string.h>
#include <lz4.h>
#include <zstd.h>
#include <zlib.h>
#include <openssl/evp.h>
#include <openssl/sha.h>

static inline bool cksum_equal(const zio_cksum_t *a, const zio_cksum_t *b) {
    return a->zc_word[0] == b->zc_word[0] &&
           a->zc_word[1] == b->zc_word[1] &&
           a->zc_word[2] == b->zc_word[2] &&
           a->zc_word[3] == b->zc_word[3];
}

void zfs_cksum_fletcher2(const void *buf, size_t size, bool byteswap, zio_cksum_t *out) {
    const uint64_t *ip = (const uint64_t *)buf;
    const uint64_t *ipend = ip + (size / sizeof(uint64_t));
    uint64_t a0 = 0, a1 = 0, b0 = 0, b1 = 0;

    if (!byteswap) {
        for (; ip + 1 < ipend; ip += 2) {
            a0 += ip[0];
            a1 += ip[1];
            b0 += a0;
            b1 += a1;
        }
    } else {
        for (; ip + 1 < ipend; ip += 2) {
            a0 += bswap64_u(ip[0]);
            a1 += bswap64_u(ip[1]);
            b0 += a0;
            b1 += a1;
        }
    }
    out->zc_word[0] = a0;
    out->zc_word[1] = a1;
    out->zc_word[2] = b0;
    out->zc_word[3] = b1;
}

void zfs_cksum_fletcher4(const void *buf, size_t size, bool byteswap, zio_cksum_t *out) {
    const uint32_t *ip = (const uint32_t *)buf;
    const uint32_t *ipend = ip + (size / sizeof(uint32_t));
    uint64_t a = 0, b = 0, c = 0, d = 0;

    if (!byteswap) {
        for (; ip < ipend; ip++) {
            a += ip[0];
            b += a;
            c += b;
            d += c;
        }
    } else {
        for (; ip < ipend; ip++) {
            a += bswap32_u(ip[0]);
            b += a;
            c += b;
            d += c;
        }
    }
    out->zc_word[0] = a;
    out->zc_word[1] = b;
    out->zc_word[2] = c;
    out->zc_word[3] = d;
}

void zfs_cksum_sha256(const void *buf, size_t size, zio_cksum_t *out) {
    uint8_t digest[32];
    SHA256((const unsigned char *)buf, size, digest);
    /* OpenZFS stores SHA-256 words in big-endian word order (see sha2_zfs.c) */
    for (int i = 0; i < 4; i++) {
        out->zc_word[i] = be64_read(digest + i * 8);
    }
}

void zfs_cksum_sha512_256(const void *buf, size_t size, bool byteswap, zio_cksum_t *out) {
    uint8_t digest[32];
    unsigned int dlen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        memset(out, 0, sizeof(*out));
        return;
    }
    EVP_DigestInit_ex(ctx, EVP_sha512_256(), NULL);
    EVP_DigestUpdate(ctx, buf, size);
    EVP_DigestFinal_ex(ctx, digest, &dlen);
    EVP_MD_CTX_free(ctx);

    memcpy(out->zc_word, digest, 32);
    if (byteswap) {
        for (int i = 0; i < 4; i++)
            out->zc_word[i] = bswap64_u(out->zc_word[i]);
    }
}

int zfs_verify_bp_checksum(const blkptr_t *bp, const void *raw_buf, size_t psize) {
    uint8_t cksum = (uint8_t)BP_GET_CHECKSUM(bp);
    bool bswap = BP_SHOULD_BYTESWAP(bp);
    zio_cksum_t actual;

    switch (cksum) {
    case ZIO_CHECKSUM_OFF:
    case ZIO_CHECKSUM_NOPARITY:
        return 1;
    case ZIO_CHECKSUM_FLETCHER_2:
        zfs_cksum_fletcher2(raw_buf, psize, bswap, &actual);
        return cksum_equal(&actual, &bp->blk_cksum) ? 1 : 0;
    case ZIO_CHECKSUM_FLETCHER_4:
        zfs_cksum_fletcher4(raw_buf, psize, bswap, &actual);
        return cksum_equal(&actual, &bp->blk_cksum) ? 1 : 0;
    case ZIO_CHECKSUM_SHA256:
        zfs_cksum_sha256(raw_buf, psize, &actual);
        return cksum_equal(&actual, &bp->blk_cksum) ? 1 : 0;
    case ZIO_CHECKSUM_SHA512:
        zfs_cksum_sha512_256(raw_buf, psize, bswap, &actual);
        return cksum_equal(&actual, &bp->blk_cksum) ? 1 : 0;
    default:
        return -1;
    }
}

bool zfs_verify_embedded_checksum(const void *buf, size_t size, const zio_cksum_t *verifier) {
    if (size < sizeof(zio_eck_t))
        return false;

    const uint8_t *b = (const uint8_t *)buf;
    size_t eck_off = size - sizeof(zio_eck_t);
    zio_eck_t eck;
    memcpy(&eck, b + eck_off, sizeof(eck));

    bool bswap = false;
    if (eck.zec_magic == ZEC_MAGIC) {
        bswap = false;
    } else if (eck.zec_magic == bswap64_u(ZEC_MAGIC)) {
        bswap = true;
    } else {
        return false;
    }

    zio_cksum_t ver = *verifier;
    zio_cksum_t expected = eck.zec_cksum;
    if (bswap) {
        for (int i = 0; i < 4; i++) {
            ver.zc_word[i] = bswap64_u(ver.zc_word[i]);
            expected.zc_word[i] = bswap64_u(expected.zc_word[i]);
        }
    }

    /* Stream SHA-256: prefix + zec_magic + verifier (no full copy needed!) */
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    uint8_t digest[32];
    unsigned int dlen = 0;

    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, b, eck_off + offsetof(zio_eck_t, zec_cksum));
    EVP_DigestUpdate(ctx, &ver, sizeof(ver));
    EVP_DigestFinal_ex(ctx, digest, &dlen);
    EVP_MD_CTX_free(ctx);

    zio_cksum_t actual;
    for (int i = 0; i < 4; i++)
        actual.zc_word[i] = be64_read(digest + i * 8);

    return cksum_equal(&actual, &expected);
}

void zfs_stamp_embedded_checksum(void *buf, size_t size, const zio_cksum_t *verifier) {
    if (size < sizeof(zio_eck_t))
        return;

    uint8_t *b = (uint8_t *)buf;
    size_t eck_off = size - sizeof(zio_eck_t);
    zio_eck_t eck;
    eck.zec_magic = ZEC_MAGIC;
    eck.zec_cksum = *verifier;
    memcpy(b + eck_off, &eck, sizeof(eck));

    zio_cksum_t actual;
    zfs_cksum_sha256(b, size, &actual);
    eck.zec_cksum = actual;
    memcpy(b + eck_off, &eck, sizeof(eck));
}

/* LZJB decompression (exact OpenZFS lzjb.c) */
static int decompress_lzjb(const uint8_t *src, size_t s_len, uint8_t *dst, size_t d_len) {
    const uint8_t *s_end = src + s_len;
    uint8_t *d_start = dst;
    uint8_t *d_end = dst + d_len;
    uint8_t copymap = 0;
    int copymask = 1 << 7;

    while (dst < d_end) {
        if ((copymask <<= 1) == (1 << 8)) {
            copymask = 1;
            if (src >= s_end) return -1;
            copymap = *src++;
        }
        if (copymap & copymask) {
            if (src + 2 > s_end) return -1;
            int mlen = (src[0] >> 2) + 3;
            int offset = (((int)src[0] << 8) | src[1]) & ((1 << 10) - 1);
            src += 2;
            if (offset == 0 || dst - offset < d_start)
                return -1;
            uint8_t *cpy = dst - offset;
            while (--mlen >= 0 && dst < d_end)
                *dst++ = *cpy++;
        } else {
            if (src >= s_end) return -1;
            *dst++ = *src++;
        }
    }
    return 0;
}

/* ZLE decompression (exact OpenZFS zle.c with n = 64) */
static int decompress_zle(const uint8_t *src, size_t s_len, uint8_t *dst, size_t d_len) {
    const uint8_t *s_end = src + s_len;
    uint8_t *d_end = dst + d_len;
    const int n = 64;

    while (src < s_end && dst < d_end) {
        int len = 1 + (int)*src++;
        if (len <= n) {
            if (src + len > s_end || dst + len > d_end)
                return -1;
            memcpy(dst, src, (size_t)len);
            src += len;
            dst += len;
        } else {
            len -= n;
            if (dst + len > d_end)
                return -1;
            memset(dst, 0, (size_t)len);
            dst += len;
        }
    }
    return (dst == d_end) ? 0 : -1;
}

/* GZIP / zlib decompression */
static int decompress_gzip(const uint8_t *src, size_t s_len, uint8_t *dst, size_t d_len) {
    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    strm.next_in = (Bytef *)(uintptr_t)src;
    strm.avail_in = (uInt)s_len;
    strm.next_out = (Bytef *)dst;
    strm.avail_out = (uInt)d_len;

    /* 15 + 32 auto-detects both zlib and gzip headers */
    if (inflateInit2(&strm, 15 + 32) != Z_OK)
        return -1;

    int ret = inflate(&strm, Z_FINISH);
    size_t out_sz = strm.total_out;
    inflateEnd(&strm);

    if (ret != Z_STREAM_END || out_sz != d_len)
        return -1;
    return 0;
}

/* OpenZFS LZ4 decompression: 4-byte BE compressed length + raw LZ4 block */
static int decompress_lz4(const uint8_t *src, size_t s_len, uint8_t *dst, size_t d_len) {
    if (s_len < 4) return -1;
    uint32_t c_len = be32_read(src);
    if (c_len == 0 || (size_t)c_len + 4 > s_len)
        return -1;

    int decoded = LZ4_decompress_safe((const char *)(src + 4), (char *)dst, (int)c_len, (int)d_len);
    if (decoded < 0 || (size_t)decoded != d_len)
        return -1;
    return 0;
}

/* OpenZFS ZSTD decompression: 8-byte header (BE32 c_len, BE32 ver_lvl) + magicless ZSTD frame */
static int decompress_zstd(const uint8_t *src, size_t s_len, uint8_t *dst, size_t d_len) {
    if (s_len < 8) return -1;
    uint32_t c_len = be32_read(src);
    if (c_len == 0 || (size_t)c_len + 8 > s_len)
        return -1;

    /* Prepend the 4-byte standard ZSTD frame magic (0xFD2FB528 LE) to convert
     * OpenZFS's magicless frame into a standard ZSTD frame for libzstd. */
    uint8_t stack_buf[65536];
    uint8_t *tmp = ((size_t)c_len + 4 <= sizeof(stack_buf)) ? stack_buf : malloc((size_t)c_len + 4);
    if (!tmp) return -1;

    tmp[0] = 0x28;
    tmp[1] = 0xB5;
    tmp[2] = 0x2F;
    tmp[3] = 0xFD;
    memcpy(tmp + 4, src + 8, c_len);

    size_t r = ZSTD_decompress(dst, d_len, tmp, (size_t)c_len + 4);
    if (tmp != stack_buf)
        free(tmp);

    if (ZSTD_isError(r) || r != d_len)
        return -1;
    return 0;
}

int zfs_decompress_block(uint8_t comp, const void *src, size_t s_len, void *dst, size_t d_len) {
    const uint8_t *s = (const uint8_t *)src;
    uint8_t *d = (uint8_t *)dst;

    switch (comp) {
    case ZIO_COMPRESS_OFF:
        if (s_len < d_len) return -1;
        memcpy(d, s, d_len);
        return 0;
    case ZIO_COMPRESS_EMPTY:
        memset(d, 0, d_len);
        return 0;
    case ZIO_COMPRESS_LZJB:
        return decompress_lzjb(s, s_len, d, d_len);
    case ZIO_COMPRESS_ZLE:
        return decompress_zle(s, s_len, d, d_len);
    case ZIO_COMPRESS_LZ4:
        return decompress_lz4(s, s_len, d, d_len);
    case ZIO_COMPRESS_ZSTD:
        return decompress_zstd(s, s_len, d, d_len);
    case ZIO_COMPRESS_GZIP_1:
    case ZIO_COMPRESS_GZIP_2:
    case ZIO_COMPRESS_GZIP_3:
    case ZIO_COMPRESS_GZIP_4:
    case ZIO_COMPRESS_GZIP_5:
    case ZIO_COMPRESS_GZIP_6:
    case ZIO_COMPRESS_GZIP_7:
    case ZIO_COMPRESS_GZIP_8:
    case ZIO_COMPRESS_GZIP_9:
        return decompress_gzip(s, s_len, d, d_len);
    default:
        return -2;
    }
}

int zfs_decode_embedded_bp(const blkptr_t *bp, void *dst, size_t dst_len) {
    if (!BP_IS_EMBEDDED(bp))
        return -1;
    if (BPE_GET_ETYPE(bp) != BP_EMBEDDED_TYPE_DATA)
        return -1;

    size_t lsize = (size_t)BPE_GET_LSIZE(bp);
    size_t psize = (size_t)BPE_GET_PSIZE(bp);
    if (lsize > dst_len || psize > BPE_PAYLOAD_SIZE)
        return -1;

    uint8_t raw[BPE_PAYLOAD_SIZE];
    const uint64_t *bp64 = (const uint64_t *)bp;
    uint64_t w = 0;

    for (size_t i = 0; i < psize; i++) {
        if ((i % 8) == 0) {
            w = *bp64++;
            /* Skip blk_prop (word 6) and blk_birth_word[1] (word 10) */
            if (bp64 == &bp->blk_prop || bp64 == &bp->blk_birth_word[1])
                bp64++;
        }
        raw[i] = (uint8_t)((w >> ((i % 8) * 8)) & 0xFFU);
    }

    uint8_t comp = (uint8_t)BP_GET_COMPRESS(bp);
    if (comp == ZIO_COMPRESS_OFF) {
        if (lsize != psize) return -1;
        memcpy(dst, raw, lsize);
        return 0;
    }
    return zfs_decompress_block(comp, raw, psize, dst, lsize);
}

int zfs_lz4_probe_partial(const void *src, size_t s_len, void *dst, size_t target_out, size_t max_out) {
    const uint8_t *s = (const uint8_t *)src;
    if (s_len < 8) return -1;
    uint32_t c_len = be32_read(s);
    if (c_len < 4 || (size_t)c_len + 4 > s_len)
        return -1;
    return LZ4_decompress_safe_partial((const char *)(s + 4), (char *)dst,
                                       (int)c_len, (int)target_out, (int)max_out);
}

const char *zfs_checksum_name(uint8_t cksum) {
    static const char *names[ZIO_CHECKSUM_FUNCTIONS] = {
        "inherit", "on", "off", "label", "gang_header", "zilog",
        "fletcher2", "fletcher4", "sha256", "zilog2", "noparity",
        "sha512", "skein", "edonr", "blake3"
    };
    return (cksum < ZIO_CHECKSUM_FUNCTIONS) ? names[cksum] : "unknown";
}

const char *zfs_compress_name(uint8_t comp) {
    static const char *names[ZIO_COMPRESS_FUNCTIONS] = {
        "inherit", "on", "off", "lzjb", "empty",
        "gzip-1", "gzip-2", "gzip-3", "gzip-4", "gzip-5",
        "gzip-6", "gzip-7", "gzip-8", "gzip-9",
        "zle", "lz4", "zstd"
    };
    return (comp < ZIO_COMPRESS_FUNCTIONS) ? names[comp] : "unknown";
}
