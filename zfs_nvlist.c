/*
 * zfs_nvlist.c - Safe standalone XDR nvlist parser for OpenZFS labels and MOS configs
 */
#include "zfs_nvlist.h"

#include <string.h>
#include <stdlib.h>

/* OpenZFS nvpair data_type_t values (from include/sys/nvpair.h) */
enum {
    NVP_TYPE_UNKNOWN = 0,
    NVP_TYPE_BOOLEAN = 1,
    NVP_TYPE_BYTE = 2,
    NVP_TYPE_INT16 = 3,
    NVP_TYPE_UINT16 = 4,
    NVP_TYPE_INT32 = 5,
    NVP_TYPE_UINT32 = 6,
    NVP_TYPE_INT64 = 7,
    NVP_TYPE_UINT64 = 8,
    NVP_TYPE_STRING = 9,
    NVP_TYPE_BYTE_ARRAY = 10,
    NVP_TYPE_INT16_ARRAY = 11,
    NVP_TYPE_UINT16_ARRAY = 12,
    NVP_TYPE_INT32_ARRAY = 13,
    NVP_TYPE_UINT32_ARRAY = 14,
    NVP_TYPE_INT64_ARRAY = 15,
    NVP_TYPE_UINT64_ARRAY = 16,
    NVP_TYPE_STRING_ARRAY = 17,
    NVP_TYPE_HRTIME = 18,
    NVP_TYPE_NVLIST = 19,
    NVP_TYPE_NVLIST_ARRAY = 20,
    NVP_TYPE_BOOLEAN_VALUE = 21,
    NVP_TYPE_INT8 = 22,
    NVP_TYPE_UINT8 = 23,
    NVP_TYPE_BOOLEAN_ARRAY = 24,
    NVP_TYPE_INT8_ARRAY = 25,
    NVP_TYPE_UINT8_ARRAY = 26,
    NVP_TYPE_DOUBLE = 27
};

typedef struct xdr_cur {
    const uint8_t *base;
    size_t         len;
    size_t         pos;
} xdr_cur_t;

static inline size_t align4(size_t n) {
    return (n + 3U) & ~3U;
}

static bool xdr_read_u32(xdr_cur_t *c, uint32_t *out) {
    if (c->pos + 4 > c->len) return false;
    *out = be32_read(c->base + c->pos);
    c->pos += 4;
    return true;
}

static bool xdr_read_u64(xdr_cur_t *c, uint64_t *out) {
    if (c->pos + 8 > c->len) return false;
    *out = be64_read(c->base + c->pos);
    c->pos += 8;
    return true;
}

static bool xdr_read_string(xdr_cur_t *c, char *dst, size_t dst_cap) {
    uint32_t slen = 0;
    if (!xdr_read_u32(c, &slen)) return false;
    if (slen > 65536) return false;
    size_t padded = align4(slen);
    if (c->pos + padded > c->len) return false;
    if (dst && dst_cap > 0) {
        size_t cp = slen < dst_cap - 1 ? slen : dst_cap - 1;
        memcpy(dst, c->base + c->pos, cp);
        dst[cp] = '\0';
    }
    c->pos += padded;
    return true;
}

static bool xdr_skip(xdr_cur_t *c, size_t n) {
    if (n > c->len - c->pos) return false;
    c->pos += n;
    return true;
}

typedef struct parse_ctx {
    zfs_label_info_t *info;
    FILE             *dump_fp;
    int               depth;
    int               in_vdev_tree;
    int               in_features_read;
} parse_ctx_t;

static void print_indent(FILE *fp, int depth) {
    for (int i = 0; i < depth; i++)
        fputs("  ", fp);
}

static bool parse_nvlist_body(xdr_cur_t *c, parse_ctx_t *ctx) {
    if (ctx->depth > 16) return false;

    uint32_t nvl_ver = 0, nvl_flag = 0;
    if (!xdr_read_u32(c, &nvl_ver) || !xdr_read_u32(c, &nvl_flag))
        return false;
    if (nvl_ver != 0 || nvl_flag > 3)
        return false;

    int pair_count = 0;
    while (true) {
        if (++pair_count > 4096) return false;

        uint32_t enc_sz = 0, dec_sz = 0;
        if (!xdr_read_u32(c, &enc_sz) || !xdr_read_u32(c, &dec_sz))
            return false;
        if (enc_sz == 0 && dec_sz == 0)
            return true; /* normal end of nvlist */

        /* Basic sanity on nvpair encoded size */
        if (enc_sz < 16 || enc_sz > c->len)
            return false;

        char name[256];
        if (!xdr_read_string(c, name, sizeof(name)))
            return false;

        uint32_t dtype = 0, nelem = 0;
        if (!xdr_read_u32(c, &dtype) || !xdr_read_u32(c, &nelem))
            return false;

        if (ctx->dump_fp) {
            print_indent(ctx->dump_fp, ctx->depth);
            fprintf(ctx->dump_fp, "%s: ", name);
        }

        if (nelem == 0) {
            if (ctx->dump_fp) {
                fprintf(ctx->dump_fp, "%s\n", (dtype == NVP_TYPE_BOOLEAN) ? "true" : "<empty>");
            }
            continue;
        }

        switch (dtype) {
        case NVP_TYPE_BOOLEAN:
            if (ctx->dump_fp) fprintf(ctx->dump_fp, "true\n");
            break;

        case NVP_TYPE_BOOLEAN_VALUE:
        case NVP_TYPE_BYTE:
        case NVP_TYPE_INT8:
        case NVP_TYPE_UINT8:
        case NVP_TYPE_INT16:
        case NVP_TYPE_UINT16:
        case NVP_TYPE_INT32:
        case NVP_TYPE_UINT32: {
            uint32_t v = 0;
            if (!xdr_read_u32(c, &v)) return false;
            if (ctx->dump_fp) fprintf(ctx->dump_fp, "%u\n", v);
            break;
        }

        case NVP_TYPE_INT64:
        case NVP_TYPE_UINT64:
        case NVP_TYPE_HRTIME:
        case NVP_TYPE_DOUBLE: {
            uint64_t v = 0;
            if (!xdr_read_u64(c, &v)) return false;
            if (ctx->dump_fp) fprintf(ctx->dump_fp, "%llu (0x%llx)\n",
                                      (unsigned long long)v, (unsigned long long)v);
            if (ctx->info) {
                zfs_label_info_t *in = ctx->info;
                if (ctx->depth == 0) {
                    if (strcmp(name, "version") == 0) in->version = v;
                    else if (strcmp(name, "state") == 0) in->state = v;
                    else if (strcmp(name, "txg") == 0) in->txg = v;
                    else if (strcmp(name, "pool_guid") == 0) in->pool_guid = v;
                    else if (strcmp(name, "top_guid") == 0) in->top_guid = v;
                    else if (strcmp(name, "guid") == 0) in->guid = v;
                    else if (strcmp(name, "hostid") == 0) in->hostid = v;
                    else if (strcmp(name, "vdev_children") == 0) in->vdev_children = v;
                } else if (ctx->in_vdev_tree) {
                    if (strcmp(name, "id") == 0) in->vdev_id = v;
                    else if (strcmp(name, "guid") == 0) in->vdev_guid = v;
                    else if (strcmp(name, "ashift") == 0) in->ashift = v;
                    else if (strcmp(name, "asize") == 0) in->asize = v;
                    else if (strcmp(name, "metaslab_shift") == 0) in->metaslab_shift = v;
                    else if (strcmp(name, "metaslab_array") == 0) in->metaslab_array = v;
                    else if (strcmp(name, "whole_disk") == 0) {
                        in->whole_disk = v;
                        in->has_whole_disk = true;
                    }
                } else if (ctx->in_features_read) {
                    if (in->n_features < 64) {
                        snprintf(in->features[in->n_features++], 96, "%s", name);
                    }
                }
            }
            break;
        }

        case NVP_TYPE_STRING: {
            char sval[512];
            if (!xdr_read_string(c, sval, sizeof(sval))) return false;
            if (ctx->dump_fp) fprintf(ctx->dump_fp, "'%s'\n", sval);
            if (ctx->info) {
                zfs_label_info_t *in = ctx->info;
                if (ctx->depth == 0) {
                    if (strcmp(name, "name") == 0)
                        snprintf(in->name, sizeof(in->name), "%s", sval);
                    else if (strcmp(name, "hostname") == 0)
                        snprintf(in->hostname, sizeof(in->hostname), "%s", sval);
                } else if (ctx->in_vdev_tree) {
                    if (strcmp(name, "type") == 0)
                        snprintf(in->vdev_type, sizeof(in->vdev_type), "%s", sval);
                    else if (strcmp(name, "path") == 0)
                        snprintf(in->vdev_path, sizeof(in->vdev_path), "%s", sval);
                }
            }
            break;
        }

        case NVP_TYPE_BYTE_ARRAY: {
            if (nelem > 1048576) return false;
            if (!xdr_skip(c, align4(nelem))) return false;
            if (ctx->dump_fp) fprintf(ctx->dump_fp, "<byte[%u]>\n", nelem);
            break;
        }

        case NVP_TYPE_BOOLEAN_ARRAY:
        case NVP_TYPE_INT8_ARRAY:
        case NVP_TYPE_UINT8_ARRAY:
        case NVP_TYPE_INT16_ARRAY:
        case NVP_TYPE_UINT16_ARRAY:
        case NVP_TYPE_INT32_ARRAY:
        case NVP_TYPE_UINT32_ARRAY: {
            uint32_t arr_n = 0;
            if (!xdr_read_u32(c, &arr_n)) return false;
            if (arr_n > 262144) return false;
            if (!xdr_skip(c, (size_t)arr_n * 4)) return false;
            if (ctx->dump_fp) fprintf(ctx->dump_fp, "<u32[%u]>\n", arr_n);
            break;
        }

        case NVP_TYPE_INT64_ARRAY:
        case NVP_TYPE_UINT64_ARRAY: {
            uint32_t arr_n = 0;
            if (!xdr_read_u32(c, &arr_n)) return false;
            if (arr_n > 131072) return false;
            if (!xdr_skip(c, (size_t)arr_n * 8)) return false;
            if (ctx->dump_fp) fprintf(ctx->dump_fp, "<u64[%u]>\n", arr_n);
            break;
        }

        case NVP_TYPE_STRING_ARRAY: {
            if (nelem > 4096) return false;
            if (ctx->dump_fp) fprintf(ctx->dump_fp, "[");
            for (uint32_t i = 0; i < nelem; i++) {
                char s[256];
                if (!xdr_read_string(c, s, sizeof(s))) return false;
                if (ctx->dump_fp) fprintf(ctx->dump_fp, "%s'%s'", i ? ", " : "", s);
            }
            if (ctx->dump_fp) fprintf(ctx->dump_fp, "]\n");
            break;
        }

        case NVP_TYPE_NVLIST: {
            if (ctx->dump_fp) fprintf(ctx->dump_fp, "{\n");
            int saved_vt = ctx->in_vdev_tree;
            int saved_fr = ctx->in_features_read;
            if (ctx->depth == 0 && strcmp(name, "vdev_tree") == 0)
                ctx->in_vdev_tree = 1;
            if (ctx->depth == 0 && strcmp(name, "features_for_read") == 0)
                ctx->in_features_read = 1;
            ctx->depth++;
            bool ok = parse_nvlist_body(c, ctx);
            ctx->depth--;
            ctx->in_vdev_tree = saved_vt;
            ctx->in_features_read = saved_fr;
            if (!ok) return false;
            if (ctx->dump_fp) {
                print_indent(ctx->dump_fp, ctx->depth);
                fprintf(ctx->dump_fp, "}\n");
            }
            break;
        }

        case NVP_TYPE_NVLIST_ARRAY: {
            if (nelem > 256) return false;
            if (ctx->dump_fp) fprintf(ctx->dump_fp, "[\n");
            for (uint32_t i = 0; i < nelem; i++) {
                if (ctx->dump_fp) {
                    print_indent(ctx->dump_fp, ctx->depth + 1);
                    fprintf(ctx->dump_fp, "[%u] {\n", i);
                }
                ctx->depth += 2;
                bool ok = parse_nvlist_body(c, ctx);
                ctx->depth -= 2;
                if (!ok) return false;
                if (ctx->dump_fp) {
                    print_indent(ctx->dump_fp, ctx->depth + 1);
                    fprintf(ctx->dump_fp, "}\n");
                }
            }
            if (ctx->dump_fp) {
                print_indent(ctx->dump_fp, ctx->depth);
                fprintf(ctx->dump_fp, "]\n");
            }
            break;
        }

        default:
            return false;
        }
    }
}

bool zfs_nvlist_parse_label(const void *buf, size_t len, zfs_label_info_t *out) {
    memset(out, 0, sizeof(*out));
    if (len < 16) return false;

    const uint8_t *b = (const uint8_t *)buf;
    /* 4-byte nvs_header_t: encoding=1 (XDR), endian=0 or 1, reserved=0,0 */
    if (b[0] != 1 || (b[1] != 0 && b[1] != 1) || b[2] != 0 || b[3] != 0)
        return false;

    xdr_cur_t cur = { .base = b, .len = len, .pos = 4 };
    parse_ctx_t ctx = { .info = out, .dump_fp = NULL, .depth = 0 };
    if (!parse_nvlist_body(&cur, &ctx))
        return false;

    if (out->pool_guid == 0 || out->name[0] == '\0')
        return false;

    out->packed_len = cur.pos;
    out->valid = true;
    return true;
}

bool zfs_nvlist_dump(const void *buf, size_t len, FILE *fp) {
    if (len < 16) return false;
    const uint8_t *b = (const uint8_t *)buf;
    if (b[0] != 1 || (b[1] != 0 && b[1] != 1) || b[2] != 0 || b[3] != 0)
        return false;

    xdr_cur_t cur = { .base = b, .len = len, .pos = 4 };
    parse_ctx_t ctx = { .info = NULL, .dump_fp = fp, .depth = 0 };
    return parse_nvlist_body(&cur, &ctx);
}
