/*
 * zfs_ondisk.h - OpenZFS on-disk structure definitions (standalone C11)
 *
 * Strictly read-only recovery definitions aligned with OpenZFS 2.x headers.
 */
#ifndef ZFSFIX_ONDISK_H
#define ZFSFIX_ONDISK_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

/* Byte-order helpers (host is little-endian amd64) */
static inline uint16_t bswap16_u(uint16_t x) { return __builtin_bswap16(x); }
static inline uint32_t bswap32_u(uint32_t x) { return __builtin_bswap32(x); }
static inline uint64_t bswap64_u(uint64_t x) { return __builtin_bswap64(x); }

static inline uint32_t be32_read(const void *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return bswap32_u(v);
}

static inline uint64_t be64_read(const void *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return bswap64_u(v);
}

static inline uint16_t le16_read(const void *p) {
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint32_t le32_read(const void *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint64_t le64_read(const void *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline void be32_write(void *p, uint32_t v) {
    uint32_t b = bswap32_u(v);
    memcpy(p, &b, sizeof(b));
}

static inline void be64_write(void *p, uint64_t v) {
    uint64_t b = bswap64_u(v);
    memcpy(p, &b, sizeof(b));
}

/* Bitfield helpers matching OpenZFS BF64_GET / BF64_GET_SB */
#define BF64_DECODE(x, low, len) \
    (((uint64_t)(x) >> (low)) & ((len) == 64 ? ~0ULL : ((1ULL << (len)) - 1ULL)))
#define BF64_GET(x, low, len) BF64_DECODE(x, low, len)
#define BF64_GET_SB(x, low, len, shift, bias) \
    ((BF64_GET(x, low, len) + (uint64_t)(bias)) << (shift))

#define P2ALIGN_U64(x, align) ((uint64_t)(x) & ~((uint64_t)(align) - 1ULL))
#define P2ROUNDUP_U64(x, align) (((uint64_t)(x) + ((uint64_t)(align) - 1ULL)) & ~((uint64_t)(align) - 1ULL))

/* Core SPA constants */
#define SPA_MINBLOCKSHIFT   9
#define SPA_MINBLOCKSIZE    (1ULL << SPA_MINBLOCKSHIFT) /* 512 */
#define SPA_MAXBLOCKSIZE    (16ULL << 20)               /* 16 MiB */
#define SPA_BLKPTRSHIFT     7                           /* 128 bytes */
#define SPA_DVAS_PER_BP     3
#define SPA_ASIZEBITS       24
#define SPA_VDEVBITS        24
#define SPA_LSIZEBITS       16
#define SPA_PSIZEBITS       16
#define SPA_COMPRESSBITS    7
#define SPA_MINDEVSIZE      (64ULL << 20)               /* 64 MiB */

/* Checksum & embedded checksum */
#define ZEC_MAGIC           0x210da7ab10c7a11ULL

typedef struct zio_cksum {
    uint64_t zc_word[4];
} zio_cksum_t;

typedef struct zio_eck {
    uint64_t    zec_magic;
    zio_cksum_t zec_cksum;
} zio_eck_t;

_Static_assert(sizeof(zio_eck_t) == 40, "zio_eck_t must be 40 bytes");

typedef struct dva {
    uint64_t dva_word[2];
} dva_t;

typedef struct blkptr {
    dva_t       blk_dva[SPA_DVAS_PER_BP];
    uint64_t    blk_prop;
    uint64_t    blk_prop2;
    uint64_t    blk_pad;
    uint64_t    blk_birth_word[2];
    uint64_t    blk_fill;
    zio_cksum_t blk_cksum;
} blkptr_t;

_Static_assert(sizeof(blkptr_t) == 128, "blkptr_t must be 128 bytes");

/* DVA accessors */
#define DVA_GET_ASIZE(dva)  BF64_GET_SB((dva)->dva_word[0], 0, SPA_ASIZEBITS, SPA_MINBLOCKSHIFT, 0)
#define DVA_GET_GRID(dva)   BF64_GET((dva)->dva_word[0], 24, 8)
#define DVA_GET_VDEV(dva)   BF64_GET((dva)->dva_word[0], 32, SPA_VDEVBITS)
#define DVA_GET_OFFSET(dva) BF64_GET_SB((dva)->dva_word[1], 0, 63, SPA_MINBLOCKSHIFT, 0)
#define DVA_GET_GANG(dva)   BF64_GET((dva)->dva_word[1], 63, 1)
#define DVA_IS_VALID(dva)   (DVA_GET_ASIZE(dva) != 0)
#define DVA_IS_EMPTY(dva)   ((dva)->dva_word[0] == 0ULL && (dva)->dva_word[1] == 0ULL)

/* BP accessors */
#define BP_IS_EMBEDDED(bp)      BF64_GET((bp)->blk_prop, 39, 1)
#define BPE_GET_ETYPE(bp)       BF64_GET((bp)->blk_prop, 40, 8)
#define BPE_GET_LSIZE(bp)       BF64_GET_SB((bp)->blk_prop, 0, 25, 0, 1)
#define BPE_GET_PSIZE(bp)       BF64_GET_SB((bp)->blk_prop, 25, 7, 0, 1)
#define BPE_PAYLOAD_SIZE        (14 * sizeof(uint64_t))

#define BP_EMBEDDED_TYPE_DATA     0
#define BP_EMBEDDED_TYPE_RESERVED 1
#define BP_EMBEDDED_TYPE_REDACTED 2

#define BP_GET_LSIZE(bp) \
    (BP_IS_EMBEDDED(bp) ? \
     (BPE_GET_ETYPE(bp) == BP_EMBEDDED_TYPE_DATA ? BPE_GET_LSIZE(bp) : 0ULL) : \
     BF64_GET_SB((bp)->blk_prop, 0, SPA_LSIZEBITS, SPA_MINBLOCKSHIFT, 1))

#define BP_GET_PSIZE(bp) \
    (BP_IS_EMBEDDED(bp) ? 0ULL : \
     BF64_GET_SB((bp)->blk_prop, 16, SPA_PSIZEBITS, SPA_MINBLOCKSHIFT, 1))

#define BP_GET_COMPRESS(bp)     BF64_GET((bp)->blk_prop, 32, SPA_COMPRESSBITS)
#define BP_GET_CHECKSUM(bp)     (BP_IS_EMBEDDED(bp) ? 2ULL : BF64_GET((bp)->blk_prop, 40, 8))
#define BP_GET_TYPE(bp)         BF64_GET((bp)->blk_prop, 48, 8)
#define BP_GET_LEVEL(bp)        BF64_GET((bp)->blk_prop, 56, 5)
#define BP_USES_CRYPT(bp)       BF64_GET((bp)->blk_prop, 61, 1)
#define BP_GET_DEDUP(bp)        BF64_GET((bp)->blk_prop, 62, 1)
#define BP_GET_BYTEORDER(bp)    BF64_GET((bp)->blk_prop, 63, 1)

#define ZFS_HOST_BYTEORDER      1ULL /* little-endian */
#define BP_SHOULD_BYTESWAP(bp)  (BP_GET_BYTEORDER(bp) != ZFS_HOST_BYTEORDER)

#define BP_GET_LOGICAL_BIRTH(bp)      ((bp)->blk_birth_word[1])
#define BP_GET_RAW_PHYSICAL_BIRTH(bp) ((bp)->blk_birth_word[0])
#define BP_GET_PHYSICAL_BIRTH(bp) \
    (BP_IS_EMBEDDED(bp) ? 0ULL : \
     (BP_GET_RAW_PHYSICAL_BIRTH(bp) ? BP_GET_RAW_PHYSICAL_BIRTH(bp) : BP_GET_LOGICAL_BIRTH(bp)))

#define BP_IS_HOLE(bp)          (!BP_IS_EMBEDDED(bp) && DVA_IS_EMPTY(&(bp)->blk_dva[0]))
#define BP_IS_GANG(bp)          (!BP_IS_EMBEDDED(bp) && DVA_GET_GANG(&(bp)->blk_dva[0]))
#define BP_IS_REDACTED(bp)      (BP_IS_EMBEDDED(bp) && BPE_GET_ETYPE(bp) == BP_EMBEDDED_TYPE_REDACTED)

/* Compression enums (from sys/zio_compress.h) */
enum zfs_compress {
    ZIO_COMPRESS_INHERIT = 0,
    ZIO_COMPRESS_ON = 1,
    ZIO_COMPRESS_OFF = 2,
    ZIO_COMPRESS_LZJB = 3,
    ZIO_COMPRESS_EMPTY = 4,
    ZIO_COMPRESS_GZIP_1 = 5,
    ZIO_COMPRESS_GZIP_2 = 6,
    ZIO_COMPRESS_GZIP_3 = 7,
    ZIO_COMPRESS_GZIP_4 = 8,
    ZIO_COMPRESS_GZIP_5 = 9,
    ZIO_COMPRESS_GZIP_6 = 10,
    ZIO_COMPRESS_GZIP_7 = 11,
    ZIO_COMPRESS_GZIP_8 = 12,
    ZIO_COMPRESS_GZIP_9 = 13,
    ZIO_COMPRESS_ZLE = 14,
    ZIO_COMPRESS_LZ4 = 15,
    ZIO_COMPRESS_ZSTD = 16,
    ZIO_COMPRESS_FUNCTIONS = 17
};

/* Checksum enums (from sys/zio.h) */
enum zfs_checksum {
    ZIO_CHECKSUM_INHERIT = 0,
    ZIO_CHECKSUM_ON = 1,
    ZIO_CHECKSUM_OFF = 2,
    ZIO_CHECKSUM_LABEL = 3,
    ZIO_CHECKSUM_GANG_HEADER = 4,
    ZIO_CHECKSUM_ZILOG = 5,
    ZIO_CHECKSUM_FLETCHER_2 = 6,
    ZIO_CHECKSUM_FLETCHER_4 = 7,
    ZIO_CHECKSUM_SHA256 = 8,
    ZIO_CHECKSUM_ZILOG2 = 9,
    ZIO_CHECKSUM_NOPARITY = 10,
    ZIO_CHECKSUM_SHA512 = 11,
    ZIO_CHECKSUM_SKEIN = 12,
    ZIO_CHECKSUM_EDONR = 13,
    ZIO_CHECKSUM_BLAKE3 = 14,
    ZIO_CHECKSUM_FUNCTIONS = 15
};

/* VDEV label structures (from sys/vdev_impl.h) */
#define VDEV_PAD_SIZE           (8ULL << 10)
#define VDEV_SKIP_SIZE          (16ULL << 10)
#define VDEV_PHYS_SIZE          (112ULL << 10)
#define VDEV_UBERBLOCK_RING     (128ULL << 10)
#define VDEV_LABEL_SIZE         (256ULL << 10)
#define VDEV_BOOT_SIZE          (7ULL << 19)    /* 3.5 MiB */
#define VDEV_LABEL_START_SIZE   (2ULL * VDEV_LABEL_SIZE + VDEV_BOOT_SIZE) /* 4 MiB */
#define VDEV_LABEL_END_SIZE     (2ULL * VDEV_LABEL_SIZE)                  /* 512 KiB */
#define VDEV_LABELS             4

#define UBERBLOCK_MAGIC         0x00bab10cULL
#define UBERBLOCK_SHIFT         10
#define MAX_UBERBLOCK_SHIFT     13
#define MMP_MAGIC               0xa11cea11ULL

typedef struct uberblock {
    uint64_t ub_magic;
    uint64_t ub_version;
    uint64_t ub_txg;
    uint64_t ub_guid_sum;
    uint64_t ub_timestamp;
    blkptr_t ub_rootbp;
    uint64_t ub_software_version;
    uint64_t ub_mmp_magic;
    uint64_t ub_mmp_delay;
    uint64_t ub_mmp_config;
    uint64_t ub_checkpoint_txg;
    uint64_t ub_raidz_reflow_info;
} uberblock_t;

_Static_assert(sizeof(uberblock_t) == 216, "uberblock_t must be 216 bytes");

typedef struct vdev_phys {
    char      vp_nvlist[VDEV_PHYS_SIZE - sizeof(zio_eck_t)];
    zio_eck_t vp_zbt;
} vdev_phys_t;

typedef struct vdev_boot_envblock {
    uint64_t  vbe_version;
    char      vbe_bootenv[VDEV_PAD_SIZE - sizeof(uint64_t) - sizeof(zio_eck_t)];
    zio_eck_t vbe_zbt;
} vdev_boot_envblock_t;

typedef struct vdev_label {
    char                 vl_pad1[VDEV_PAD_SIZE];
    vdev_boot_envblock_t vl_be;
    vdev_phys_t          vl_vdev_phys;
    char                 vl_uberblock[VDEV_UBERBLOCK_RING];
} vdev_label_t;

_Static_assert(sizeof(vdev_label_t) == VDEV_LABEL_SIZE, "vdev_label_t must be 256 KiB");

static inline uint64_t vdev_label_offset(uint64_t psize, int l, uint64_t offset) {
    return offset + (uint64_t)l * VDEV_LABEL_SIZE +
           (l < 2 ? 0ULL : psize - 4ULL * VDEV_LABEL_SIZE);
}

/* DMU object and objset types */
enum zfs_dmu_ost {
    DMU_OST_NONE = 0,
    DMU_OST_META = 1,
    DMU_OST_ZFS = 2,
    DMU_OST_ZVOL = 3,
    DMU_OST_OTHER = 4,
    DMU_OST_ANY = 5,
    DMU_OST_NUMTYPES = 6
};

enum zfs_dmu_ot {
    DMU_OT_NONE = 0,
    DMU_OT_OBJECT_DIRECTORY = 1,
    DMU_OT_OBJECT_ARRAY = 2,
    DMU_OT_PACKED_NVLIST = 3,
    DMU_OT_PACKED_NVLIST_SIZE = 4,
    DMU_OT_BPOBJ = 5,
    DMU_OT_BPOBJ_HDR = 6,
    DMU_OT_SPACE_MAP_HEADER = 7,
    DMU_OT_SPACE_MAP = 8,
    DMU_OT_INTENT_LOG = 9,
    DMU_OT_DNODE = 10,
    DMU_OT_OBJSET = 11,
    DMU_OT_DSL_DIR = 12,
    DMU_OT_DSL_DIR_CHILD_MAP = 13,
    DMU_OT_DSL_DS_SNAP_MAP = 14,
    DMU_OT_DSL_PROPS = 15,
    DMU_OT_DSL_DATASET = 16,
    DMU_OT_ZNODE = 17,
    DMU_OT_OLDACL = 18,
    DMU_OT_PLAIN_FILE_CONTENTS = 19,
    DMU_OT_DIRECTORY_CONTENTS = 20,
    DMU_OT_MASTER_NODE = 21,
    DMU_OT_UNLINKED_SET = 22,
    DMU_OT_ZVOL = 23,
    DMU_OT_ZVOL_PROP = 24,
    DMU_OT_SA = 44,
    DMU_OT_SA_MASTER_NODE = 45,
    DMU_OT_SA_ATTR_REGISTRATION = 46,
    DMU_OT_SA_ATTR_LAYOUTS = 47
};

#define DMU_POOL_DIRECTORY_OBJECT   1ULL
#define DMU_POOL_ROOT_DATASET       "root_dataset"
#define DMU_POOL_CONFIG             "config"

/* Dnode physical layout (512 bytes base) */
#define DNODE_SHIFT                 9
#define DNODE_MIN_SIZE              512
#define DNODE_CORE_SIZE             64
#define DN_OLD_MAX_BONUSLEN         (DNODE_MIN_SIZE - DNODE_CORE_SIZE - sizeof(blkptr_t)) /* 320 */
#define DNODE_FLAG_USED_BYTES       (1 << 0)
#define DNODE_FLAG_SPILL_BLKPTR     (1 << 2)

typedef struct dnode_phys {
    uint8_t  dn_type;
    uint8_t  dn_indblkshift;
    uint8_t  dn_nlevels;
    uint8_t  dn_nblkptr;
    uint8_t  dn_bonustype;
    uint8_t  dn_checksum;
    uint8_t  dn_compress;
    uint8_t  dn_flags;
    uint16_t dn_datablkszsec;
    uint16_t dn_bonuslen;
    uint8_t  dn_extra_slots;
    uint8_t  dn_pad2[3];
    uint64_t dn_maxblkid;
    uint64_t dn_used;
    uint64_t dn_pad3[4];
    union {
        blkptr_t dn_blkptr[3];
        struct {
            blkptr_t __dn_ignore1;
            uint8_t  dn_bonus[DN_OLD_MAX_BONUSLEN];
        };
        uint8_t dn_tail[448];
    };
} dnode_phys_t;

_Static_assert(sizeof(dnode_phys_t) == 512, "dnode_phys_t must be 512 bytes");

static inline const uint8_t *dn_bonus_ptr(const dnode_phys_t *dnp) {
    return (const uint8_t *)dnp + DNODE_CORE_SIZE + (size_t)dnp->dn_nblkptr * sizeof(blkptr_t);
}

static inline const blkptr_t *dn_spill_bp(const dnode_phys_t *dnp) {
    size_t total_sz = ((size_t)dnp->dn_extra_slots + 1) << DNODE_SHIFT;
    return (const blkptr_t *)((const uint8_t *)dnp + total_sz - sizeof(blkptr_t));
}

static inline size_t dn_max_bonus_len(const dnode_phys_t *dnp) {
    size_t total_sz = ((size_t)dnp->dn_extra_slots + 1) << DNODE_SHIFT;
    size_t bonus_off = DNODE_CORE_SIZE + (size_t)dnp->dn_nblkptr * sizeof(blkptr_t);
    size_t end_off = (dnp->dn_flags & DNODE_FLAG_SPILL_BLKPTR) ? (total_sz - sizeof(blkptr_t)) : total_sz;
    return (end_off > bonus_off) ? (end_off - bonus_off) : 0;
}

/* ZIL header (192 bytes) */
typedef struct zil_header {
    uint64_t zh_claim_txg;
    uint64_t zh_replay_seq;
    blkptr_t zh_log;
    uint64_t zh_claim_blk_seq;
    uint64_t zh_flags;
    uint64_t zh_claim_lr_seq;
    uint64_t zh_pad[3];
} zil_header_t;

_Static_assert(sizeof(zil_header_t) == 192, "zil_header_t must be 192 bytes");

#define OBJSET_PHYS_SIZE_V1 1024
#define OBJSET_PHYS_SIZE_V2 2048
#define OBJSET_PHYS_SIZE_V3 4096
#define ZIO_OBJSET_MAC_LEN  32

typedef struct objset_phys {
    dnode_phys_t os_meta_dnode;         /* 0..511 */
    zil_header_t os_zil_header;         /* 512..703 */
    uint64_t     os_type;               /* 704..711 */
    uint64_t     os_flags;              /* 712..719 */
    uint8_t      os_portable_mac[32];   /* 720..751 */
    uint8_t      os_local_mac[32];      /* 752..783 */
    uint8_t      os_pad0[240];          /* 784..1023 */
    dnode_phys_t os_userused_dnode;     /* 1024..1535 */
    dnode_phys_t os_groupused_dnode;    /* 1536..2047 */
    dnode_phys_t os_projectused_dnode;  /* 2048..2559 */
    uint8_t      os_pad1[1536];         /* 2560..4095 */
} objset_phys_t;

_Static_assert(sizeof(objset_phys_t) == OBJSET_PHYS_SIZE_V3, "objset_phys_t must be 4096 bytes");
_Static_assert(offsetof(objset_phys_t, os_type) == 704, "os_type offset must be 704");

/* DSL directory & dataset physical structures (stored in dnode bonus buffer) */
typedef struct dsl_dir_phys {
    uint64_t dd_creation_time;
    uint64_t dd_head_dataset_obj;
    uint64_t dd_parent_obj;
    uint64_t dd_origin_obj;
    uint64_t dd_child_dir_zapobj;
    uint64_t dd_used_bytes;
    uint64_t dd_compressed_bytes;
    uint64_t dd_uncompressed_bytes;
    uint64_t dd_quota;
    uint64_t dd_reserved;
    uint64_t dd_props_zapobj;
    uint64_t dd_deleg_zapobj;
    uint64_t dd_flags;
    uint64_t dd_used_breakdown[5];
    uint64_t dd_clones;
    uint64_t dd_pad[13];
} dsl_dir_phys_t;

_Static_assert(sizeof(dsl_dir_phys_t) == 256, "dsl_dir_phys_t must be 256 bytes");

typedef struct dsl_dataset_phys {
    uint64_t ds_dir_obj;
    uint64_t ds_prev_snap_obj;
    uint64_t ds_prev_snap_txg;
    uint64_t ds_next_snap_obj;
    uint64_t ds_snapnames_zapobj;
    uint64_t ds_num_children;
    uint64_t ds_creation_time;
    uint64_t ds_creation_txg;
    uint64_t ds_deadlist_obj;
    uint64_t ds_referenced_bytes;
    uint64_t ds_compressed_bytes;
    uint64_t ds_uncompressed_bytes;
    uint64_t ds_unique_bytes;
    uint64_t ds_fsid_guid;
    uint64_t ds_guid;
    uint64_t ds_flags;
    blkptr_t ds_bp;
    uint64_t ds_next_clones_obj;
    uint64_t ds_props_obj;
    uint64_t ds_userrefs_obj;
    uint64_t ds_pad[5];
} dsl_dataset_phys_t;

_Static_assert(sizeof(dsl_dataset_phys_t) == 320, "dsl_dataset_phys_t must be 320 bytes");

/* ZAP structures */
#define ZBT_LEAF        ((1ULL << 63) + 0ULL)
#define ZBT_HEADER      ((1ULL << 63) + 1ULL)
#define ZBT_MICRO       ((1ULL << 63) + 3ULL)
#define ZAP_MAGIC       0x2F52AB2ABULL
#define ZAP_LEAF_MAGIC  0x2AB1EAFU

#define MZAP_ENT_LEN    64
#define MZAP_NAME_LEN   50

typedef struct mzap_ent_phys {
    uint64_t mze_value;
    uint32_t mze_cd;
    uint16_t mze_pad;
    char     mze_name[MZAP_NAME_LEN];
} mzap_ent_phys_t;

_Static_assert(sizeof(mzap_ent_phys_t) == 64, "mzap_ent_phys_t must be 64 bytes");

typedef struct mzap_phys {
    uint64_t        mz_block_type;
    uint64_t        mz_salt;
    uint64_t        mz_normflags;
    uint64_t        mz_pad[5];
    mzap_ent_phys_t mz_chunk[];
} mzap_phys_t;

typedef struct zap_table_phys {
    uint64_t zt_blk;
    uint64_t zt_numblks;
    uint64_t zt_shift;
    uint64_t zt_nextblk;
    uint64_t zt_blks_copied;
} zap_table_phys_t;

typedef struct zap_phys {
    uint64_t         zap_block_type;
    uint64_t         zap_magic;
    zap_table_phys_t zap_ptrtbl;
    uint64_t         zap_freeblk;
    uint64_t         zap_num_leafs;
    uint64_t         zap_num_entries;
    uint64_t         zap_salt;
    uint64_t         zap_normflags;
    uint64_t         zap_flags;
} zap_phys_t;

#define ZAP_LEAF_CHUNKSIZE      24
#define ZAP_LEAF_ARRAY_BYTES    21
#define ZAP_CHUNK_FREE          253
#define ZAP_CHUNK_ENTRY         252
#define ZAP_CHUNK_ARRAY         251
#define ZAP_CHAIN_END           0xFFFF

typedef struct zap_leaf_header {
    uint64_t lh_block_type;
    uint64_t lh_pad1;
    uint64_t lh_prefix;
    uint32_t lh_magic;
    uint16_t lh_nfree;
    uint16_t lh_nentries;
    uint16_t lh_prefix_len;
    uint16_t lh_freelist;
    uint8_t  lh_flags;
    uint8_t  lh_pad2[11];
} zap_leaf_header_t;

_Static_assert(sizeof(zap_leaf_header_t) == 48, "zap_leaf_header_t must be 48 bytes");

typedef union zap_leaf_chunk {
    struct zap_leaf_entry {
        uint8_t  le_type;
        uint8_t  le_value_intlen;
        uint16_t le_next;
        uint16_t le_name_chunk;
        uint16_t le_name_numints;
        uint16_t le_value_chunk;
        uint16_t le_value_numints;
        uint32_t le_cd;
        uint64_t le_hash;
    } l_entry;
    struct zap_leaf_array {
        uint8_t  la_type;
        uint8_t  la_array[ZAP_LEAF_ARRAY_BYTES];
        uint16_t la_next;
    } l_array;
    struct zap_leaf_free {
        uint8_t  lf_type;
        uint8_t  lf_pad[ZAP_LEAF_ARRAY_BYTES];
        uint16_t lf_next;
    } l_free;
} zap_leaf_chunk_t;

_Static_assert(sizeof(zap_leaf_chunk_t) == 24, "zap_leaf_chunk_t must be 24 bytes");

/* ZPL & SA constants */
#define MASTER_NODE_OBJ     1ULL
#define ZFS_ROOT_OBJ        "ROOT"
#define ZFS_SA_ATTRS        "SA_ATTRS"
#define SA_LAYOUTS          "LAYOUTS"
#define SA_REGISTRY         "REGISTRY"
#define SA_MAGIC            0x2F505AU

#define ZFS_DIRENT_TYPE(de) BF64_GET((de), 60, 4)
#define ZFS_DIRENT_OBJ(de)  BF64_GET((de), 0, 48)

typedef struct sa_hdr_phys {
    uint32_t sa_magic;
    uint16_t sa_layout_info;
    uint16_t sa_lengths[1];
} sa_hdr_phys_t;

#define SA_HDR_LAYOUT_NUM(hdr) ((uint16_t)((hdr)->sa_layout_info & 0x03FFU))
#define SA_HDR_SIZE(hdr)       ((size_t)(((hdr)->sa_layout_info >> 10) & 0x3FU) * 8U)

/* SA registry value encoding (from sys/sa_impl.h) */
#define SA_ATTR_NUM(x)      ((uint16_t)((x) & 0xFFFFU))
#define SA_ATTR_BSWAP(x)    ((uint8_t)(((x) >> 16) & 0xFFU))
#define SA_ATTR_LENGTH(x)   ((uint16_t)(((x) >> 24) & 0xFFFFU))

/* Legacy znode_phys_t (for non-SA datasets, just in case) */
typedef struct znode_phys_legacy {
    uint64_t zp_atime[2];
    uint64_t zp_mtime[2];
    uint64_t zp_ctime[2];
    uint64_t zp_crtime[2];
    uint64_t zp_gen;
    uint64_t zp_mode;
    uint64_t zp_size;
    uint64_t zp_parent;
    uint64_t zp_links;
    uint64_t zp_xattr;
    uint64_t zp_rdev;
    uint64_t zp_flags;
    uint64_t zp_uid;
    uint64_t zp_gid;
    uint64_t zp_zap;
    uint64_t zp_pad[3];
} znode_phys_legacy_t;

/* GPT structures */
typedef struct __attribute__((packed)) gpt_hdr {
    char     signature[8];   /* "EFI PART" */
    uint32_t revision;
    uint32_t hdr_size;
    uint32_t hdr_crc32;
    uint32_t reserved;
    uint64_t my_lba;
    uint64_t alt_lba;
    uint64_t first_usable_lba;
    uint64_t last_usable_lba;
    uint8_t  disk_guid[16];
    uint64_t part_entry_lba;
    uint32_t num_part_entries;
    uint32_t part_entry_size;
    uint32_t part_array_crc32;
} gpt_hdr_t;

typedef struct __attribute__((packed)) gpt_ent {
    uint8_t  type_guid[16];
    uint8_t  part_guid[16];
    uint64_t start_lba;
    uint64_t end_lba;
    uint64_t attrs;
    uint16_t name[36];
} gpt_ent_t;

#endif /* ZFSFIX_ONDISK_H */
