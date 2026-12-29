/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KHUSH_CORE_H
#define KHUSH_CORE_H

#if defined(KHUSH_KBUILD) || (defined(__KERNEL__) && !defined(KHUSH_KPM))
#include <linux/types.h>
#include <linux/stddef.h>
#else
#include <stdint.h>
#include <stddef.h>
#endif
#include "uapi.h"

#define KHUSH_VERSION             "0.2-tests.2"

#define KHUSH_MAX_WATCHED_UIDS    64
#define KHUSH_MAX_HIDDEN_PKGS     254
#define KHUSH_MAX_HIDDEN_PATHS    32
#define KHUSH_MAX_HIDDEN_INOS     8192
#define KHUSH_MAX_PKG_LEN         96
#define KHUSH_MAX_PATH_LEN        128
#define KHUSH_MAX_TX_RULES        192
#define KHUSH_TID_SLOTS           64
#define KHUSH_DIR_SLOTS           64
#define KHUSH_PATCH_POOL_SLOTS    16
#define KHUSH_EXC_POOL_SLOTS      16
#define KHUSH_MAX_KBUF_PATCHES    8
#define KHUSH_REPLY_STACK_DEPTH   4
#define KHUSH_KBUF_PATCH_MAX_LEN  (KHUSH_MAX_PKG_LEN * 2 + 8)

#define KHUSH_APPID_BASE          10000U
#define KHUSH_APPID_RANGE         10000U
#define KHUSH_APPID_WORDS         ((KHUSH_APPID_RANGE + 63U) / 64U)
#define KHUSH_WATCH_HT_SIZE       128U
#define KHUSH_HIDDEN_HT_SIZE      512U
#define KHUSH_ALLOW_HASH_SIZE     4096U
#define KHUSH_ISO_POOL_SIZE       32768U

#define KHUSH_IFACE_PMS           0
#define KHUSH_IFACE_PMN           1
#define KHUSH_IFACE_PERM          2
#define KHUSH_IFACE_LAUNCHER      3
#define KHUSH_IFACE_AM            4
#define KHUSH_IFACE_IMM           5
#define KHUSH_IFACE_A11Y          6
#define KHUSH_IFACE_USAGE         7
#define KHUSH_IFACE_INST          8
#define KHUSH_IFACE_SHORTCUT      9
#define KHUSH_IFACE_APPOPS        10
#define KHUSH_IFACE_MAX           10

#define KHUSH_TX_KIND_NONE           0
#define KHUSH_TX_KIND_PKG_ARG0       1
#define KHUSH_TX_KIND_UID_ARG0       2
#define KHUSH_TX_KIND_PERM_UID       3
#define KHUSH_TX_KIND_BULK_FLAGS     4
#define KHUSH_TX_KIND_UID_ARRAY      5
#define KHUSH_TX_KIND_VERPKG_STR8    6
#define KHUSH_TX_KIND_COMPNAME_STR16 7
#define KHUSH_TX_KIND_AUTHORITY      8
#define KHUSH_TX_KIND_INTENT         9
#define KHUSH_TX_KIND_INSTALLER_PKG  10
#define KHUSH_TX_KIND_PKG_ARG1       11
#define KHUSH_TX_KIND_BULK_REPLY     12
#define KHUSH_TX_KIND_LAUNCHER_ACTS  13
#define KHUSH_TX_KIND_BULK_APPS      14
#define KHUSH_TX_KIND_PERM_PID_UID   15
#define KHUSH_TX_KIND_AM_BROADCAST   16
#define KHUSH_TX_KIND_CHANGED_PKGS   17
#define KHUSH_TX_KIND_APPOPS_UID_PKG 18
#define KHUSH_TX_KIND_STR16_ARRAY    19
#define KHUSH_TX_KIND_RESOLVE_SINGLE 20
#define KHUSH_TX_KIND_PKG_PAIR       21
#define KHUSH_TX_KIND_UID_PAIR       22
/* 23 = KHUSH_TX_KIND_STR16_LIST (defined in uapi.h) */
#define KHUSH_TX_KIND_PERM_PKGS_BULK 24
#define KHUSH_TX_KIND_APPOPS_OP_PKG  25
#define KHUSH_TX_KIND_INST_SESSION   26

#define KHUSH_TX_KIND_MAX            26

#define KHUSH_RMODE_NONE             0
#define KHUSH_RMODE_GENERIC          1
#define KHUSH_RMODE_SLICE_ALL        2
#define KHUSH_RMODE_SLICE_PARTIAL    3
#define KHUSH_RMODE_SLICE_RETRIEVER  4
#define KHUSH_RMODE_CHANGED_PKGS     5
#define KHUSH_RMODE_SLICE_LAUNCHER   6
#define KHUSH_RMODE_SLICE_BOOT       7
#define KHUSH_RMODE_EXC_RESTORE      8
#define KHUSH_RMODE_SINGLE_RESOLVE   9
#define KHUSH_RMODE_STR16_RESTORE    10
#define KHUSH_RMODE_STR16_LIST       11

#define KHUSH_DIR_SCOPE_NONE         0
#define KHUSH_DIR_SCOPE_PKG_PARENT   1
#define KHUSH_DIR_SCOPE_SDCARD       2
#define KHUSH_DIR_SCOPE_PATH_PARENT  3

#define KHUSH_DUMMY_APPID            19998U
#define KHUSH_PER_USER_RANGE         100000U

#define KHUSH_INO_USED_BIT           (1U << 31)
#define KHUSH_INO_ISO_ONLY_BIT       (1U << 30)
#define KHUSH_INO_OWNER_MASK         0x000FFFFFU

typedef struct {
    uint64_t raw;
} khush_lock_t;

struct khush_watched_entry {
    uint32_t uid;
    uint32_t flags;
    uint64_t pkg_key;
    uint8_t  used;
};

struct khush_hidden_pkg {
    uint64_t pkg_key;
    uint32_t app_id;
    uint16_t len;
    uint8_t  used;
    char     ascii[KHUSH_MAX_PKG_LEN];
};

struct khush_log_suppress_entry {
    uint32_t uid;
    uint8_t  budget;
    uint8_t  used;
};

struct khush_hidden_path {
    uint16_t len;
    uint16_t parent_len;
    uint16_t leaf_off;
    uint16_t leaf_len;
    uint8_t  is_sdcard;
    uint8_t  used;
    char     path[KHUSH_MAX_PATH_LEN];
};

struct khush_hidden_ino {
    uint64_t ino;
    uint32_t dev;
    uint32_t gen;  /* inode->i_generation; 0 = wildcard (FUSE/sdcardfs/tmpfs/uncalibrated) */
    uint32_t meta; /* bit31=used, bit30=iso_only, bits[19:0]=owner_appid (0=any) */
    uint32_t pad;
};

struct khush_policy_bank {
    struct khush_watched_entry watched[KHUSH_MAX_WATCHED_UIDS];
    int watched_count;

    struct khush_hidden_pkg hidden[KHUSH_MAX_HIDDEN_PKGS];
    int hidden_count;
    uint32_t installed_hidden_count;

    struct khush_hidden_path hidden_paths[KHUSH_MAX_HIDDEN_PATHS];
    int hidden_path_count;

    struct khush_hidden_ino hidden_inos[KHUSH_MAX_HIDDEN_INOS];
    int hidden_ino_count;

    uint32_t apps_hidden;
    uint32_t launcher_hidden;
    uint32_t boot_hidden;
    uint32_t iso_apps_hidden;
    uint32_t iso_launcher_hidden;
    uint32_t iso_boot_hidden;
    uint32_t union_watch_flags;

    uint64_t watch_bloom64;
    uint64_t uid_bloom64;
    uint64_t ino_dev_bloom64;

    uint8_t  watch_ht[KHUSH_WATCH_HT_SIZE];
    uint8_t  hidden_ht[KHUSH_HIDDEN_HT_SIZE];

    uint64_t allow_hashes[KHUSH_ALLOW_HASH_SIZE];
    uint32_t allow_count;
    uint64_t allow_appid_bits[KHUSH_APPID_WORDS];
    uint64_t hidden_appid_bits[KHUSH_APPID_WORDS];

    uint16_t iso_pool_used;
    uint16_t iso_pkg_count;
    char     iso_pool[KHUSH_ISO_POOL_SIZE];
};

struct khush_tx_rule {
    uint32_t code;
    uint8_t  iface;
    uint8_t  kind;
    uint8_t  used;
};

struct khush_kbuf_patch {
    uint32_t off;
    uint16_t len;
    uint8_t  data[KHUSH_KBUF_PATCH_MAX_LEN];
};

#define KHUSH_MAX_STR16_FIXES 8

struct khush_str16_fix {
    uint16_t elem_idx;
    uint16_t iso_off;
    uint8_t  pkg_idx; /* 0..253 -> hidden[], 0xFF -> iso_pool[iso_off] */
    uint8_t  len;
};

struct khush_exc_fix {
    uint32_t gen;
    uint8_t  active;
    uint8_t  has_str;
    uint8_t  has_uid;
    uint8_t  str_len;
    char     orig_ascii[KHUSH_MAX_PKG_LEN];
    uint32_t orig_uid;
    uint32_t dummy_uid;
    uint8_t  arr_count;
    struct khush_str16_fix arr_items[KHUSH_MAX_STR16_FIXES];
};

struct khush_patch_slot {
    uint64_t user_buf;
    uint32_t tid;
    uint32_t tx_data_size;
    uint32_t gen;
    uint8_t  in_use;
    uint8_t  patch_count;
    uint8_t  user_restore;
    uint64_t restore_uaddrs[KHUSH_MAX_KBUF_PATCHES];
    struct khush_kbuf_patch patches[KHUSH_MAX_KBUF_PATCHES];
};

struct khush_pending_reply {
    uint32_t req_idx;
    uint8_t  rmode;
    int8_t   sidx;
    int8_t   exc_slot;
    uint8_t  pad;
};

struct khush_tid_slot {
    uint32_t tid;
    uint32_t uid;
    uint32_t gen;
    uint32_t bulk_budget;
    uint8_t  in_use;
    int8_t   patch_slot;
    uint8_t  reply_depth;
    uint8_t  pad;
    struct khush_pending_reply replies[KHUSH_REPLY_STACK_DEPTH];
};

struct khush_stats {
    uint64_t tx_seen;
    uint64_t pkg_rewritten;
    uint64_t uid_rewritten;
    uint64_t intent_rewritten;
    uint64_t bulk_stripped;
    uint64_t reply_hushed;
    uint64_t slice_excised;
    uint64_t exc_restored;
    uint64_t single_nulled;
    uint64_t vfs_filtered;
    uint64_t ino_filtered;
    uint64_t dents_filtered;
    uint64_t prio_filtered;
    uint64_t logs_suppressed;
    uint64_t policy_drops;
};

struct khush_ioctl_ctx {
    const void *bwr_uaddr;
    uint64_t    orig_read_consumed;
    uint32_t    tid;
    uint16_t    is_compat;
    uint16_t    is_rust;
};

struct khush_state {

    volatile uint32_t fast_gate;
    volatile int      enabled;
    volatile uint32_t pol_active;
    volatile int32_t  bank_readers[2];
    volatile uint64_t watch_bloom64;
    volatile int32_t  armed_patch_count;
    volatile int32_t  active_dir_scopes;
    volatile int32_t  log_suppress_total;
    volatile uint32_t probes_armed;

    khush_lock_t lock;
    volatile int binder_active; /* bit0=binder_ioctl bit1=kbuf_tx */
    volatile int vfs_mode;      /* bit0=path_syscalls/complete_walk bit1=vfs_getattr+vfs_open/inode_permission */
    volatile int dents_active;  /* bit0=getdents64/iterate_dir+filldir64 */
    volatile int prio_mask;     /* bit0=getpriority bit1=ioprio_get bit2=setpriority bit3=ioprio_set */
    volatile int writev_active;
    volatile int intent_ext_flags;
    volatile int intent_uri_flat;
    volatile int ino_calib_ok;
    volatile int task_calib_ok;
    volatile uint32_t sdk_int;
    int          tx_staging;

    volatile int      watched_count;
    volatile int      hidden_count;
    volatile int      hidden_path_count;
    volatile int      hidden_ino_count;
    volatile uint32_t allow_count;
    volatile uint32_t iso_pkg_count;
    volatile uint32_t launcher_hidden;
    volatile uint32_t boot_hidden;

    struct khush_policy_bank banks[2];

    struct khush_tx_rule tx_rules[2][KHUSH_MAX_TX_RULES];
    volatile int tx_rule_count;
    int tx_rule_counts[2];
    uint8_t tx_code_lut[2][KHUSH_IFACE_MAX + 1][256];
    volatile uint32_t codes_active;
    int codes_staging;

    khush_lock_t log_lock;
    struct khush_log_suppress_entry log_suppress[KHUSH_MAX_WATCHED_UIDS];

    struct khush_stats stats;
};

extern struct khush_state g_khush;

extern unsigned long khush_os_lock(khush_lock_t *l);
extern void          khush_os_unlock(khush_lock_t *l, unsigned long flags);
extern int           khush_os_copy_from_user(void *dst, const void *uaddr, size_t n);
extern int           khush_os_copy_to_user(void *uaddr, const void *src, size_t n);
extern int           khush_os_write_ro_user(void *uaddr, const void *orig, const void *patch, size_t n);
extern int           khush_os_binder_copy_to(void *alloc, void *buffer, uint64_t off,
                                             const void *src, size_t n);
extern const char   *khush_os_backend_name(void);

extern void          khush_os_on_gate_change(uint32_t new_gate);
extern int           khush_os_probes_synced(void);
extern void          khush_os_relax(void);

static inline int khush_gate_open(uint32_t gate_bit)
{
    return (__atomic_load_n(&g_khush.fast_gate, __ATOMIC_RELAXED) & gate_bit) != 0U;
}

static inline uint32_t khush_uid_to_appid(uint32_t uid)
{
    return __builtin_expect(uid < KHUSH_PER_USER_RANGE, 1)
         ? uid
         : (uid % KHUSH_PER_USER_RANGE);
}

static inline uint32_t khush_same_user_dummy_uid(uint32_t target_uid)
{
    if (__builtin_expect(target_uid < KHUSH_PER_USER_RANGE, 1)) return KHUSH_DUMMY_APPID;
    return (target_uid / KHUSH_PER_USER_RANGE) * KHUSH_PER_USER_RANGE + KHUSH_DUMMY_APPID;
}

static inline uint32_t khush_hash32(uint32_t v)
{
    return v * 2654435761U;
}

static inline uint64_t khush_bloom_bit32(uint32_t v)
{
    return 1ULL << ((khush_hash32(v) >> 26) & 63U);
}

static inline uint64_t khush_ino_hash(uint32_t dev, uint64_t ino)
{
    uint64_t h = (ino ^ ((uint64_t)dev * 0x9E3779B97F4A7C15ULL)) * 0xBF58476D1CE4E5B9ULL;
    return h ^ (h >> 31);
}

static inline uint64_t khush_pkg_key_u8(const uint8_t *s, uint32_t len)
{
    if (!s || len == 0U || len >= KHUSH_MAX_PKG_LEN) return 0ULL;
    uint64_t h = 0xCBF29CE484222325ULL;
    for (uint32_t i = 0; i < len; i++) {
        uint8_t c = s[i];
        if (c >= 'A' && c <= 'Z') c = (uint8_t)(c + ('a' - 'A'));
        h ^= (uint64_t)c;
        h *= 0x100000001B3ULL;
    }
    uint64_t key = ((uint64_t)(len & 0x7FU) << 56) | (h & 0x00FFFFFFFFFFFFFFULL);
    return key ? key : 1ULL;
}

static inline uint64_t khush_pkg_key_u16(const uint16_t *s, uint32_t len)
{
    if (!s || len == 0U || len >= KHUSH_MAX_PKG_LEN) return 0ULL;
    uint64_t h = 0xCBF29CE484222325ULL;
    for (uint32_t i = 0; i < len; i++) {
        uint16_t c = s[i];
        if (c > 0x7FU) return 0ULL;
        if (c >= 'A' && c <= 'Z') c = (uint16_t)(c + ('a' - 'A'));
        h ^= (uint64_t)(uint8_t)c;
        h *= 0x100000001B3ULL;
    }
    uint64_t key = ((uint64_t)(len & 0x7FU) << 56) | (h & 0x00FFFFFFFFFFFFFFULL);
    return key ? key : 1ULL;
}

static inline int khush_fast_watch_possible(uint32_t uid)
{
    if (__builtin_expect(uid < 10000U || uid >= 0x80000000U, 1)) return 0;
    uint32_t app_id = khush_uid_to_appid(uid);
    if (__builtin_expect(app_id < 10000U, 0)) return 0;
    uint64_t bm = __atomic_load_n(&g_khush.watch_bloom64, __ATOMIC_RELAXED);
    if (__builtin_expect(bm == 0ULL, 1)) return 0;
    return (bm & khush_bloom_bit32(app_id)) != 0ULL;
}

static inline int khush_has_armed_patches(void)
{
    return __atomic_load_n(&g_khush.armed_patch_count, __ATOMIC_RELAXED) > 0;
}

static inline int khush_has_active_dir_scopes(void)
{
    return __atomic_load_n(&g_khush.active_dir_scopes, __ATOMIC_RELAXED) > 0;
}

void     khush_bzero(void *p, size_t n);
void     khush_memcpy(void *dst, const void *src, size_t n);

static inline int khush_memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *x = (const uint8_t *)a;
    const uint8_t *y = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    }
    return 0;
}

static inline size_t khush_strlen(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static inline int khush_strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static inline int khush_u16_eq_ascii(const uint16_t *u16, const char *ascii, uint32_t len)
{
    for (uint32_t i = 0; i < len; i++) {
        if (u16[i] != (uint16_t)(unsigned char)ascii[i]) return 0;
    }
    return 1;
}

static inline void khush_ascii_to_u16(uint16_t *dst, const char *ascii, uint32_t len)
{
    for (uint32_t i = 0; i < len; i++) dst[i] = (uint16_t)(unsigned char)ascii[i];
}

void     khush_policy_init(void);
void     khush_policy_set_enabled(int on);
void     khush_policy_set_sdk(uint32_t sdk);
void     khush_policy_set_counts_ex(uint32_t apps_hidden, uint32_t launcher_hidden,
                                    uint32_t boot_hidden, uint32_t iso_apps_hidden,
                                    uint32_t iso_launcher_hidden, uint32_t iso_boot_hidden);
void     khush_policy_set_counts(uint32_t launcher_hidden, uint32_t boot_hidden);
void     khush_policy_tx_begin(void);
void     khush_policy_tx_commit(void);
void     khush_policy_tx_abort(void);
void     khush_policy_clear(void);
void     khush_policy_codes_begin(void);
void     khush_policy_codes_commit(void);
void     khush_policy_codes_abort(void);
void     khush_policy_reset_codes(void);
int      khush_policy_watch_add_ex(uint32_t uid, uint32_t flags, const char *pkg);
int      khush_policy_watch_add(uint32_t uid, uint32_t flags);
int      khush_policy_watch_del(uint32_t uid);
int      khush_policy_hide_add(uint32_t app_id, const char *pkg);
int      khush_policy_hide_del(const char *pkg);
int      khush_policy_allow_add(const char *pkg, uint32_t app_id);
int      khush_policy_iso_add(const char *pkg);
int      khush_policy_hidepath_add(const char *path);
int      khush_policy_hidepath_del(const char *path);
int      khush_policy_ino_add_gen(uint32_t dev, uint64_t ino, uint32_t gen,
                                  uint32_t owner_appid, int iso_only);
int      khush_policy_ino_add_ex(uint32_t dev, uint64_t ino, uint32_t owner_appid, int iso_only);
int      khush_policy_ino_add(uint32_t dev, uint64_t ino);
void     khush_policy_ino_clear(void);
int      khush_policy_code_add(uint8_t iface, uint8_t kind, uint32_t code);

uint32_t khush_policy_bank_acquire(void);
void     khush_policy_bank_release(uint32_t idx);
uint32_t khush_get_watch_info(uint32_t uid, uint64_t *self_key_out);
uint32_t khush_get_watch_flags(uint32_t uid);
int      khush_should_hide_prio(uint32_t uid, int which, int who, int expect_which);

int      khush_find_hidden_utf16_idx(const uint16_t *u16, uint32_t len);
int      khush_get_hidden_pkg_by_idx(uint8_t idx, uint32_t expected_len, uint16_t *out_u16);
int      khush_find_hidden_for_u16(uint32_t wflags, uint64_t self_key,
                                   const uint16_t *u16, uint32_t len,
                                   uint8_t *pkg_idx_out, uint16_t *iso_off_out);
int      khush_get_hidden_or_iso_u16(uint8_t pkg_idx, uint16_t iso_off,
                                     uint32_t expected_len, uint16_t *out_u16);
int      khush_is_pkg_hidden_for_u16(uint32_t wflags, uint64_t self_key,
                                     const uint16_t *u16, uint32_t len);
int      khush_is_pkg_hidden_for_u8(uint32_t wflags, uint64_t self_key,
                                    const uint8_t *u8, uint32_t len);
int      khush_is_authority_hidden_for_u16(uint32_t wflags, uint64_t self_key,
                                           const uint16_t *u16, uint32_t len);
int      khush_is_uid_hidden_for(uint32_t caller_uid, uint32_t wflags, uint32_t target_uid);
int      khush_is_hidden_ino_gen_for(uint32_t caller_uid, uint32_t wflags,
                                     uint32_t dev, uint64_t ino, uint32_t gen);
int      khush_is_hidden_ino_for(uint32_t caller_uid, uint32_t wflags, uint32_t dev, uint64_t ino);
int      khush_iso_pool_contains_key(const struct khush_policy_bank *b, uint64_t key);
int      khush_allow_contains_key(const struct khush_policy_bank *b, uint64_t key);

int      khush_is_hidden_utf16(const uint16_t *u16, uint32_t len);
int      khush_is_hidden_utf8(const uint8_t *u8, uint32_t len);
int      khush_is_hidden_authority_utf16(const uint16_t *u16, uint32_t len);
int      khush_is_hidden_uid(uint32_t uid);
int      khush_is_hidden_ino(uint32_t dev, uint64_t ino);
uint8_t  khush_lookup_tx_kind(uint8_t iface, uint32_t code);

int      khush_match_resolved_path_for(uint32_t uid, uint32_t wflags, const char *abs_path);
int      khush_match_resolved_path(const char *abs_path);
int      khush_tid_set_dir_scope(uint32_t tid, const char *abs_dir_path, uint32_t dir_dev);
void     khush_tid_clear_dir_scope(uint32_t tid);
int      khush_should_hide_filldir(uint32_t uid, uint32_t tid, uint64_t entry_ino,
                                   const char *name, int namlen);
int      khush_filter_dirents_user(uint32_t uid, uint32_t wflags, uint64_t self_key,
                                   const char *abs_dir_path, uint32_t dir_dev,
                                   void *ubuf, size_t nread, size_t *new_len_out);
int      khush_match_scoped_dirent_for(uint32_t uid, uint32_t wflags, uint64_t self_key,
                                       uint8_t dir_scope, uint8_t dir_is_sdcard,
                                       const char *dir_path, const char *d_name, int namlen);
int      khush_match_scoped_dirent(uint8_t dir_scope, uint8_t dir_is_sdcard,
                                   const char *dir_path, const char *d_name, int namlen);
void     khush_arm_log_suppress(uint32_t uid);
int      khush_should_suppress_writev_ex(uint32_t uid, const void *iov_uaddr, int iovcnt,
                                         int is_compat, long *ret_len_out);
static inline int khush_should_suppress_writev(uint32_t uid, const void *iov_uaddr,
                                               int iovcnt, long *ret_len_out)
{
    return khush_should_suppress_writev_ex(uid, iov_uaddr, iovcnt, 0, ret_len_out);
}

void     khush_binder_state_init(void);
void     khush_binder_clear_sessions(void);
int      khush_binder_plan_tx(uint32_t uid, uint32_t tid, const void *tr_ptr,
                              int *dead_target_out);
int      khush_binder_tid_has_patches(uint32_t tid);
void     khush_binder_clear_kbuf_patches(uint32_t tid);
void     khush_binder_apply_kbuf_patches(uint32_t tid, void *alloc, void *buffer,
                                         uint64_t buf_off, uint64_t bytes);
int      khush_binder_on_ioctl_enter_ex(uint32_t uid, uint32_t tid, const void *bwr_uaddr,
                                        int is_compat, int is_rust, struct khush_ioctl_ctx *ctx);
int      khush_binder_on_ioctl_enter(uint32_t uid, uint32_t tid, const void *bwr_uaddr,
                                     int is_compat, struct khush_ioctl_ctx *ctx);
void     khush_binder_on_ioctl_exit(uint32_t uid, const struct khush_ioctl_ctx *ctx);

long     khush_ctl_exec(const char *cmdline, char *out_buf, size_t out_cap);

#ifdef KHUSH_DEBUG
#define KHUSH_TRACE_SLOTS   256U
#define KHUSH_TRACE_MASK    (KHUSH_TRACE_SLOTS - 1U)
#define KHUSH_TRACE_TAG_MAX 44U

#define KHUSH_TEV_INIT      1U
#define KHUSH_TEV_CALIB     2U
#define KHUSH_TEV_BINDER    3U
#define KHUSH_TEV_VFS       4U
#define KHUSH_TEV_INO       5U
#define KHUSH_TEV_DENTS     6U
#define KHUSH_TEV_PRIO      7U
#define KHUSH_TEV_LOG       8U
#define KHUSH_TEV_ERR       9U

#define KHUSH_TACT_OK       0U
#define KHUSH_TACT_HIDE     1U
#define KHUSH_TACT_SKIP     2U
#define KHUSH_TACT_EXC      3U
#define KHUSH_TACT_NULL     4U
#define KHUSH_TACT_FAIL     5U

struct khush_trace_ev {
    uint32_t seq;
    uint32_t uid;
    uint32_t a;
    uint32_t b;
    uint8_t  cat;
    uint8_t  act;
    uint8_t  tag_len;
    uint8_t  pad;
    char     tag[KHUSH_TRACE_TAG_MAX];
};

_Static_assert(sizeof(struct khush_trace_ev) == 64, "khush_trace_ev size");

void     khush_trace_init(void);
void     khush_trace_push(uint8_t cat, uint8_t act, uint32_t uid,
                          uint32_t a, uint32_t b, const char *tag, size_t tag_len);
void     khush_trace_clear(void);
#define KHUSH_TRACE(cat, act, uid, a, b, tag, len) \
    khush_trace_push((cat), (act), (uid), (a), (b), (tag), (len))
#else
#define khush_trace_init()                        ((void)0)
#define KHUSH_TRACE(cat, act, uid, a, b, tag, len) ((void)0)
#endif

#endif
