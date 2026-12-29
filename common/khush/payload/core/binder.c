/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "core.h"
#include "parcel.h"
#include "slice.h"
#include "uapi.h"
#include "binder_tid.h"

#define PM_MATCH_DISABLED_COMPONENTS    0x00000200ULL
#define PM_MATCH_UNINSTALLED_PACKAGES   0x00002000ULL
#define PM_MATCH_DIRECT_BOOT_UNAWARE    0x00040000ULL
#define PM_MATCH_DIRECT_BOOT_AWARE      0x00080000ULL
#define PM_MATCH_SYSTEM_ONLY            0x00100000ULL
#define PM_MATCH_FACTORY_ONLY           0x00200000ULL
#define PM_MATCH_ANY_USER               0x00400000ULL
#define PM_MATCH_INSTANT                0x00800000ULL
#define PM_MATCH_HIDDEN_UNTIL_INSTALLED 0x20000000ULL
#define PM_MATCH_APEX                   0x40000000ULL
#define PM_STRIP_MASK (PM_MATCH_DISABLED_COMPONENTS | PM_MATCH_UNINSTALLED_PACKAGES | PM_MATCH_ANY_USER)
#define PM_SUBSET_MASK (PM_MATCH_SYSTEM_ONLY | PM_MATCH_FACTORY_ONLY | \
                        PM_MATCH_DIRECT_BOOT_AWARE | PM_MATCH_DIRECT_BOOT_UNAWARE | \
                        PM_MATCH_INSTANT | PM_MATCH_HIDDEN_UNTIL_INSTALLED | PM_MATCH_APEX)

#define KHUSH_READ_BUF_CHUNK     192U
#define KHUSH_READ_BUF_SCAN_MAX  1024U
#define KHUSH_MAX_CMDS_PER_IOCTL 32
#define KHUSH_REPLY_SCAN_MAX     (256U * 1024U)
#define KHUSH_REPLY_WIN_SIZE     256U

#define KHUSH_PEDIT_RAW8         0
#define KHUSH_PEDIT_DUM8         1
#define KHUSH_PEDIT_DUM16        2

struct tx_plan_edit {
    uint32_t off;
    uint16_t count; /* byte len (4 or 8) for RAW8; char len for DUM8/DUM16 */
    uint8_t  type;
    uint8_t  pad;
    uint64_t val;
};

struct tx_plan {
    uint8_t  patch_count;
    uint8_t  reply_mode;
    int8_t   slice_sess;
    uint8_t  dead_target;
    uint32_t req_idx;
    uint32_t bulk_budget;
    struct khush_exc_fix exc_fix;
    struct tx_plan_edit  edits[KHUSH_MAX_KBUF_PATCHES];
};

#define KHUSH_BCAST_RING_SLOTS   16U
#define KHUSH_BCAST_RING_MASK    (KHUSH_BCAST_RING_SLOTS - 1U)

struct khush_bcast_fix {
    uint32_t uid;
    uint8_t  len;
    uint8_t  used;
    char     orig[KHUSH_MAX_PKG_LEN];
};

static struct khush_bcast_fix g_bcast_ring[KHUSH_BCAST_RING_SLOTS];
static uint32_t g_bcast_next;
static uint32_t g_bcast_active_cnt;

static void bcast_ring_clear(void)
{
    unsigned long f = khush_os_lock(&g_tid_lock);
    khush_bzero(g_bcast_ring, sizeof(g_bcast_ring));
    g_bcast_next = 0U;
    __atomic_store_n(&g_bcast_active_cnt, 0U, __ATOMIC_RELEASE);
    khush_os_unlock(&g_tid_lock, f);
}

static uint8_t bcast_ring_record(uint32_t uid, const void *orig, uint32_t len, int is_u16)
{
    if (len < 4U || len >= KHUSH_MAX_PKG_LEN) return 0U;
    char ascii[KHUSH_MAX_PKG_LEN];
    if (is_u16) {
        const uint16_t *u = (const uint16_t *)orig;
        for (uint32_t i = 0; i < len; i++) ascii[i] = (char)(u[i] & 0xFFU);
    } else {
        khush_memcpy(ascii, orig, len);
    }
    ascii[len] = '\0';

    unsigned long f = khush_os_lock(&g_tid_lock);
    int slot = -1;
    for (uint32_t i = 0; i < KHUSH_BCAST_RING_SLOTS; i++) {
        if (g_bcast_ring[i].used && g_bcast_ring[i].uid == uid &&
            g_bcast_ring[i].len == (uint8_t)len &&
            khush_memcmp(g_bcast_ring[i].orig, ascii, len) == 0) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) {
        slot = (int)(g_bcast_next++ & KHUSH_BCAST_RING_MASK);
        if (!g_bcast_ring[slot].used) {
            uint32_t c = __atomic_load_n(&g_bcast_active_cnt, __ATOMIC_RELAXED);
            __atomic_store_n(&g_bcast_active_cnt, c + 1U, __ATOMIC_RELEASE);
        }
        g_bcast_ring[slot].uid = uid;
        g_bcast_ring[slot].len = (uint8_t)len;
        g_bcast_ring[slot].used = 1U;
        khush_memcpy(g_bcast_ring[slot].orig, ascii, len + 1U);
    }
    khush_os_unlock(&g_tid_lock, f);
    return (uint8_t)('a' + slot);
}

static int bcast_ring_has_uid(uint32_t uid)
{
    if (__builtin_expect(__atomic_load_n(&g_bcast_active_cnt, __ATOMIC_ACQUIRE) == 0U, 1))
        return 0;
    int hit = 0;
    unsigned long f = khush_os_lock(&g_tid_lock);
    for (uint32_t i = 0; i < KHUSH_BCAST_RING_SLOTS; i++) {
        if (g_bcast_ring[i].used && g_bcast_ring[i].uid == uid) {
            hit = 1;
            break;
        }
    }
    khush_os_unlock(&g_tid_lock, f);
    return hit;
}

void khush_binder_state_init(void)
{
    khush_bzero(&g_tid_lock, sizeof(g_tid_lock));
    khush_bzero(g_tid_slots, sizeof(g_tid_slots));
    khush_bzero(g_patch_pool, sizeof(g_patch_pool));
    khush_bzero(g_exc_pool, sizeof(g_exc_pool));
    for (int i = 0; i < KHUSH_TID_SLOTS; i++) {
        g_tid_slots[i].patch_slot = -1;
        for (uint8_t r = 0; r < KHUSH_REPLY_STACK_DEPTH; r++) {
            g_tid_slots[i].replies[r].sidx = -1;
            g_tid_slots[i].replies[r].exc_slot = -1;
        }
    }
    g_tid_gen = 0;
    g_pool_gen = 0;
    khush_bzero(&g_slice_lock, sizeof(g_slice_lock));
    khush_bzero(g_slice_sess, sizeof(g_slice_sess));
    g_slice_gen = 0;
    khush_bzero(g_bcast_ring, sizeof(g_bcast_ring));
    g_bcast_next = 0U;
    __atomic_store_n(&g_bcast_active_cnt, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&g_khush.armed_patch_count, 0, __ATOMIC_RELEASE);
}

void khush_binder_clear_sessions(void)
{
    slice_sess_clear_all();
    bcast_ring_clear();
}

static int plan_add_raw_patch(struct tx_plan *pl, uint32_t off, const void *data, uint32_t len)
{
    if (!pl || !data || (len != 4U && len != 8U) || (off & 3U) != 0U) return -1;
    if (pl->patch_count >= KHUSH_MAX_KBUF_PATCHES) return -1;
    struct tx_plan_edit *e = &pl->edits[pl->patch_count++];
    e->off = off;
    e->count = (uint16_t)len;
    e->type = KHUSH_PEDIT_RAW8;
    e->pad = 0;
    e->val = 0ULL;
    khush_memcpy(&e->val, data, len);
    return 0;
}

static int plan_add_dummy_patch_tagged(struct tx_plan *pl, uint32_t off, uint32_t count,
                                       int is_u16, uint8_t tag)
{
    if (!pl || count == 0U || count >= KHUSH_MAX_PKG_LEN || (off & 3U) != 0U) return -1;
    uint32_t aligned = is_u16 ? khush_align4((count + 1U) * 2U) : khush_align4(count + 1U);
    if (aligned > KHUSH_KBUF_PATCH_MAX_LEN || pl->patch_count >= KHUSH_MAX_KBUF_PATCHES) return -1;
    struct tx_plan_edit *e = &pl->edits[pl->patch_count++];
    e->off = off;
    e->count = (uint16_t)count;
    e->type = is_u16 ? KHUSH_PEDIT_DUM16 : KHUSH_PEDIT_DUM8;
    e->pad = tag;
    e->val = 0ULL;
    return 0;
}

static int plan_add_dummy_patch(struct tx_plan *pl, uint32_t off, uint32_t count, int is_u16)
{
    return plan_add_dummy_patch_tagged(pl, off, count, is_u16, 0U);
}

static uint16_t materialize_plan_edit(const struct tx_plan_edit *ed, uint8_t *dst_data,
                                      uint32_t *off_out)
{
    if (off_out) *off_out = ed->off;
    if (ed->type == KHUSH_PEDIT_RAW8) {
        uint16_t len = (ed->count <= 8U) ? ed->count : 8U;
        khush_memcpy(dst_data, &ed->val, len);
        return len;
    }
    int is_u16 = (ed->type == KHUSH_PEDIT_DUM16);
    uint32_t cnt = ed->count;
    uint32_t aligned = is_u16 ? khush_align4((cnt + 1U) * 2U) : khush_align4(cnt + 1U);
    if (aligned > KHUSH_KBUF_PATCH_MAX_LEN) return 0U;
    khush_bzero(dst_data, aligned);
    if (is_u16) {
        uint16_t *u = (uint16_t *)dst_data;
        khush_fill_dummy_utf16(u, cnt);
        if (ed->pad && cnt >= 4U) u[3] = (uint16_t)ed->pad;
    } else {
        khush_fill_dummy_utf8(dst_data, cnt);
        if (ed->pad && cnt >= 4U) dst_data[3] = ed->pad;
    }
    return (uint16_t)aligned;
}

static void plan_record_exc_str(struct tx_plan *pl, const void *orig, uint32_t n, int is_u16)
{
    if (n == 0 || n >= KHUSH_MAX_PKG_LEN) return;
    pl->exc_fix.active = 1;
    pl->exc_fix.has_str = 1;
    pl->exc_fix.str_len = (uint8_t)n;
    if (is_u16) {
        const uint16_t *ou = (const uint16_t *)orig;
        for (uint32_t i = 0; i < n; i++) pl->exc_fix.orig_ascii[i] = (char)(ou[i] & 0xFFU);
    } else {
        khush_memcpy(pl->exc_fix.orig_ascii, orig, n);
    }
    pl->exc_fix.orig_ascii[n] = '\0';
}

static void plan_record_exc_uid(struct tx_plan *pl, uint32_t orig_uid, uint32_t dummy_uid)
{
    pl->exc_fix.active = 1;
    pl->exc_fix.has_uid = 1;
    pl->exc_fix.orig_uid = orig_uid;
    pl->exc_fix.dummy_uid = dummy_uid;
}

__attribute__((__noinline__))
static void plan_emit_str_patch(struct tx_plan *pl, uint32_t data_off, const void *orig,
                                uint32_t count, int is_u16, uint64_t *stat_counter)
{
    if (plan_add_dummy_patch(pl, data_off, count, is_u16) == 0) {
        plan_record_exc_str(pl, orig, count, is_u16);
        if (pl->reply_mode == KHUSH_RMODE_NONE) pl->reply_mode = KHUSH_RMODE_EXC_RESTORE;
        __sync_fetch_and_add(stat_counter, 1);
    }
}

static void plan_patch_utf16_raw(struct tx_plan *pl, uint32_t wflags, uint64_t self_key,
                                 uint32_t data_off, const uint16_t *u16,
                                 uint32_t count, int is_authority, uint64_t *stat_counter)
{
    if (count == 0 || count >= KHUSH_MAX_PKG_LEN) return;
    int hit = is_authority
            ? khush_is_authority_hidden_for_u16(wflags, self_key, u16, count)
            : khush_is_pkg_hidden_for_u16(wflags, self_key, u16, count);
    if (hit) plan_emit_str_patch(pl, data_off, u16, count, 1, stat_counter);
}

static void plan_patch_utf8_raw(struct tx_plan *pl, uint32_t wflags, uint64_t self_key,
                                uint32_t data_off, const uint8_t *u8,
                                uint32_t count, uint64_t *stat_counter)
{
    if (count == 0 || count >= KHUSH_MAX_PKG_LEN) return;
    if (khush_is_pkg_hidden_for_u8(wflags, self_key, u8, count))
        plan_emit_str_patch(pl, data_off, u8, count, 0, stat_counter);
}

static int plan_patch_pbuf_str16(struct tx_plan *pl, uint32_t wflags, uint64_t self_key,
                                 const uint8_t *pbuf, uint32_t scan_len, uint32_t off,
                                 int is_authority)
{
    struct khush_str_ref ref;
    if (khush_parcel_read_str16(pbuf, scan_len, off, &ref) != 0) return 0;
    plan_patch_utf16_raw(pl, wflags, self_key, ref.data_offset,
                         (const uint16_t *)(pbuf + ref.data_offset),
                         ref.count, is_authority, &g_khush.stats.pkg_rewritten);
    return 1;
}

__attribute__((__noinline__))
static int plan_patch_user_str16(struct tx_plan *pl, uint32_t wflags, uint64_t self_key,
                                 uint64_t data_base, uint32_t dsize, uint32_t off,
                                 struct khush_str_ref *ref_out)
{
    struct khush_str_ref ref;
    uint16_t sbuf[KHUSH_MAX_PKG_LEN];
    int rc = khush_u_skip_str16(data_base, dsize, off, &ref, sbuf, KHUSH_MAX_PKG_LEN);
    if (ref_out) *ref_out = ref;
    if (rc == 0 && ref.count > 0 && ref.count < KHUSH_MAX_PKG_LEN) {
        plan_patch_utf16_raw(pl, wflags, self_key, ref.data_offset, sbuf,
                             ref.count, 0, &g_khush.stats.pkg_rewritten);
    }
    return rc;
}

static void plan_patch_uid(struct tx_plan *pl, uint32_t caller_uid, uint32_t wflags,
                           const uint8_t *pbuf, uint32_t uid_off, uint32_t scan_len)
{
    if (uid_off + 4U > scan_len) return;
    uint32_t uid = khush_read_u32(pbuf, uid_off);
    if (!khush_is_uid_hidden_for(caller_uid, wflags, uid)) return;

    uint32_t dummy = khush_same_user_dummy_uid(uid);
    if (plan_add_raw_patch(pl, uid_off, &dummy, 4U) == 0) {
        plan_record_exc_uid(pl, uid, dummy);
        if (pl->reply_mode == KHUSH_RMODE_NONE) pl->reply_mode = KHUSH_RMODE_EXC_RESTORE;
        __sync_fetch_and_add(&g_khush.stats.uid_rewritten, 1);
    }
}

/* Broadcast/ContentProvider raw parcel match: check only hidden[] + iso_pool[] (never default-deny actions). */
static int broadcast_matches_known_u8(uint32_t wflags, uint64_t self_key,
                                      const uint8_t *u8, uint32_t len)
{
    uint64_t key = khush_pkg_key_u8(u8, len);
    if (key == 0ULL || (self_key != 0ULL && key == self_key)) return 0;
    if (khush_is_pkg_hidden_for_u8(0U, self_key, u8, len)) return 1;
    if ((wflags & KHUSH_FLAG_ALLOWLIST) == 0U) return 0;
    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_policy_bank *b = &g_khush.banks[bidx];
    int hit = (!khush_allow_contains_key(b, key) && khush_iso_pool_contains_key(b, key));
    khush_policy_bank_release(bidx);
    return hit;
}

__attribute__((__noinline__))
static void plan_emit_bcast_patch(uint32_t uid, struct tx_plan *pl, uint32_t data_off,
                                  const void *orig, uint32_t count, int is_u16)
{
    uint8_t tag = bcast_ring_record(uid, orig, count, is_u16);
    if (plan_add_dummy_patch_tagged(pl, data_off, count, is_u16, tag) == 0) {
        plan_record_exc_str(pl, orig, count, is_u16);
        if (pl->reply_mode == KHUSH_RMODE_NONE) pl->reply_mode = KHUSH_RMODE_EXC_RESTORE;
        __sync_fetch_and_add(&g_khush.stats.intent_rewritten, 1);
    }
}

__attribute__((__noinline__))
static void plan_patch_broadcast(uint32_t uid, struct tx_plan *pl, uint32_t wflags, uint64_t self_key,
                                 uint64_t data_base, uint32_t dsize, uint32_t start_off)
{
    uint32_t total = (dsize > 1024U) ? 1024U : dsize;
    if (start_off + 8U > total) return;

    uint8_t win[256];
    uint32_t pos = start_off;
    uint32_t min_off = start_off;
    while (pos + 8U <= total && pl->patch_count < KHUSH_MAX_KBUF_PATCHES) {
        uint32_t chunk = total - pos;
        if (chunk > sizeof(win)) chunk = sizeof(win);
        if (khush_os_copy_from_user(win, (const void *)(uintptr_t)(data_base + pos), chunk) != 0)
            break;

        for (uint32_t off = 0; off + 8U <= chunk && pl->patch_count < KHUSH_MAX_KBUF_PATCHES; off += 4U) {
            uint32_t abs_off = pos + off;
            if (abs_off < min_off) continue;
            uint32_t len = khush_read_u32(win, off);
            if (len < 3U || len >= KHUSH_MAX_PKG_LEN) continue;

            uint32_t u8_end = off + 4U + khush_align4(len + 1U);
            if (u8_end <= chunk && win[off + 4U + len] == 0 &&
                broadcast_matches_known_u8(wflags, self_key, win + off + 4U, len)) {
                plan_emit_bcast_patch(uid, pl, abs_off + 4U, win + off + 4U, len, 0);
                min_off = pos + u8_end;
                off = u8_end - 4U;
                continue;
            }

            uint32_t u16_end = off + 4U + khush_align4((len + 1U) * 2U);
            if (u16_end <= chunk && khush_read_u16(win, off + 4U + len * 2U) == 0 &&
                khush_is_authority_hidden_for_u16(wflags, self_key, (const uint16_t *)(win + off + 4U), len)) {
                plan_emit_bcast_patch(uid, pl, abs_off + 4U, win + off + 4U, len, 1);
                min_off = pos + u16_end;
                off = u16_end - 4U;
            }
        }

        if (pos + chunk >= total) break;
        pos += 128U;
    }
}

/* IPackageInstaller.createSession(SessionParams params, ...):
 * SessionParams.writeToParcel writes present(4) + mode(4) + installFlags(4) + installLocation(4) +
 * installReason(4) [+ installScenario(4) on API 31+] + sizeBytes(8) + String16(appPackageName) +
 * Parcelable(appIcon) + String16(appLabel) + Parcelable(originatingUri) + int(originatingUid). */
__attribute__((__noinline__))
static void plan_patch_inst_session(struct tx_plan *pl, uint32_t caller_uid, uint32_t wflags,
                                    uint64_t self_key, const uint8_t *pbuf, uint32_t scan_len,
                                    uint32_t arg0_off)
{
    if (arg0_off + 36U > scan_len || khush_read_u32(pbuf, arg0_off) == 0U) return;

    struct khush_str_ref ref;
    uint32_t sdk = __atomic_load_n(&g_khush.sdk_int, __ATOMIC_RELAXED);
    int rc = khush_parcel_read_str16(pbuf, scan_len, arg0_off + 32U, &ref);
    if (rc < 0 || (rc == 1 && sdk > 0U && sdk < 31U)) {
        rc = khush_parcel_read_str16(pbuf, scan_len, arg0_off + 28U, &ref);
    }
    if (rc < 0) return;

    if (rc == 0) {
        plan_patch_utf16_raw(pl, wflags, self_key, ref.data_offset,
                             (const uint16_t *)(pbuf + ref.data_offset),
                             ref.count, 0, &g_khush.stats.pkg_rewritten);
    }

    uint32_t cur = ref.next_offset;
    if (cur + 4U > scan_len) return;
    uint32_t icon_tag = khush_read_u32(pbuf, cur);
    if (icon_tag != 0U && icon_tag != 0xFFFFFFFFU) return;
    cur += 4U;

    struct khush_str_ref lbl;
    if (khush_parcel_read_str16(pbuf, scan_len, cur, &lbl) < 0) return;
    cur = lbl.next_offset;
    if (cur + 8U > scan_len) return;
    uint32_t uri_tag = khush_read_u32(pbuf, cur);
    if (uri_tag != 0U && uri_tag != 0xFFFFFFFFU) return;
    cur += 4U;
    plan_patch_uid(pl, caller_uid, wflags, pbuf, cur, scan_len);
}

__attribute__((__noinline__))
static void plan_patch_uid_array(struct tx_plan *pl, uint32_t caller_uid, uint32_t wflags,
                                 uint64_t data_base, uint32_t data_size, uint32_t arg0_off)
{
    uint32_t count = 0;
    if (khush_u_read_u32(data_base, data_size, arg0_off, &count) != 0) return;
    if (count == 0 || count > 2048U) return;
    if ((uint64_t)arg0_off + 4ULL + (uint64_t)count * 4ULL > (uint64_t)data_size) return;

    uint32_t pos = 0;
    while (pos < count && pl->patch_count < KHUSH_MAX_KBUF_PATCHES) {
        uint32_t batch = count - pos;
        if (batch > 32U) batch = 32U;
        uint32_t uids[32];
        uint32_t byte_off = arg0_off + 4U + pos * 4U;
        if (khush_os_copy_from_user(uids, (const void *)(uintptr_t)(data_base + byte_off),
                                    batch * 4U) != 0)
            break;
        int changed = 0;
        for (uint32_t i = 0; i < batch && pl->patch_count < KHUSH_MAX_KBUF_PATCHES; i++) {
            if (!khush_is_uid_hidden_for(caller_uid, wflags, uids[i])) continue;
            uint32_t orig0 = uids[i];
            uint32_t dum0 = khush_same_user_dummy_uid(orig0);
            plan_record_exc_uid(pl, orig0, dum0);
            if (i + 1U < batch && khush_is_uid_hidden_for(caller_uid, wflags, uids[i + 1U])) {
                uint32_t orig1 = uids[i + 1U];
                uint32_t dum1 = khush_same_user_dummy_uid(orig1);
                plan_record_exc_uid(pl, orig1, dum1);
                uint32_t pair[2] = { dum0, dum1 };
                if (plan_add_raw_patch(pl, byte_off + i * 4U, pair, 8U) == 0) changed = 1;
                i++;
            } else {
                if (plan_add_raw_patch(pl, byte_off + i * 4U, &dum0, 4U) == 0) changed = 1;
            }
        }
        if (changed) __sync_fetch_and_add(&g_khush.stats.uid_rewritten, 1);
        pos += batch;
    }
}

__attribute__((__noinline__))
static void plan_patch_str16_array(struct tx_plan *pl, uint32_t wflags, uint64_t self_key,
                                   uint64_t data_base, uint32_t data_size, uint32_t arg0_off,
                                   int restore_reply)
{
    uint32_t count = 0;
    if (khush_u_read_u32(data_base, data_size, arg0_off, &count) != 0) return;
    if (count == 0 || count > 256U) return;

    uint32_t cur = arg0_off + 4U;
    for (uint32_t i = 0; i < count && cur + 4U <= data_size && pl->patch_count < KHUSH_MAX_KBUF_PATCHES; i++) {
        struct khush_str_ref ref;
        uint16_t sbuf[KHUSH_MAX_PKG_LEN];
        int rc = khush_u_skip_str16(data_base, data_size, cur, &ref, sbuf, KHUSH_MAX_PKG_LEN);
        if (rc < 0) break;
        if (rc == 0 && ref.count > 0 && ref.count < KHUSH_MAX_PKG_LEN) {
            uint8_t pidx = 0xFFU;
            uint16_t ioff = 0xFFFFU;
            if (khush_find_hidden_for_u16(wflags, self_key, sbuf, ref.count, &pidx, &ioff)) {
                plan_emit_str_patch(pl, ref.data_offset, sbuf, ref.count, 1, &g_khush.stats.pkg_rewritten);
                if (restore_reply && i <= 0xFFFFU && pl->exc_fix.arr_count < KHUSH_MAX_STR16_FIXES &&
                    (pidx < KHUSH_MAX_HIDDEN_PKGS || ioff != 0xFFFFU)) {
                    uint8_t k = pl->exc_fix.arr_count++;
                    pl->exc_fix.arr_items[k].elem_idx = (uint16_t)i;
                    pl->exc_fix.arr_items[k].pkg_idx = pidx;
                    pl->exc_fix.arr_items[k].iso_off = ioff;
                    pl->exc_fix.arr_items[k].len = (uint8_t)ref.count;
                    pl->exc_fix.active = 1;
                    pl->reply_mode = KHUSH_RMODE_STR16_RESTORE;
                }
            }
        }
        cur = ref.next_offset;
    }
}

__attribute__((__noinline__))
static void plan_patch_perm_pkgs_bulk(struct tx_plan *pl, uint32_t wflags,
                                      uint64_t data_base, uint32_t dsize, uint32_t arg0_off)
{
    pl->reply_mode = KHUSH_RMODE_SLICE_PARTIAL;
    if ((wflags & KHUSH_FLAG_STRIP_BULK) == 0U) return;

    uint32_t raw_cnt = 0;
    if (khush_u_read_u32(data_base, dsize, arg0_off, &raw_cnt) != 0) return;
    int32_t nperms = (int32_t)raw_cnt;
    if (nperms < -1 || nperms > 64) return;

    uint32_t cur = arg0_off + 4U;
    for (int32_t i = 0; i < nperms; i++) {
        struct khush_str_ref tmp;
        if (khush_u_skip_str16(data_base, dsize, cur, &tmp, NULL, 0U) < 0) return;
        cur = tmp.next_offset;
    }
    if (cur >= dsize) return;
    uint32_t rem = dsize - cur;
    if (rem == 12U) {
        uint32_t lo = 0, hi = 0;
        if (khush_u_read_u32(data_base, dsize, cur, &lo) != 0 ||
            khush_u_read_u32(data_base, dsize, cur + 4U, &hi) != 0)
            return;
        uint64_t flags_val = (uint64_t)lo | ((uint64_t)hi << 32);
        uint64_t clean_f = flags_val & ~PM_STRIP_MASK;
        if (clean_f != flags_val && plan_add_raw_patch(pl, cur, &clean_f, 8U) == 0)
            __sync_fetch_and_add(&g_khush.stats.bulk_stripped, 1);
    } else if (rem == 8U) {
        uint32_t orig_f = 0;
        if (khush_u_read_u32(data_base, dsize, cur, &orig_f) != 0) return;
        uint32_t clean_f = orig_f & ~(uint32_t)PM_STRIP_MASK;
        if (clean_f != orig_f && plan_add_raw_patch(pl, cur, &clean_f, 4U) == 0)
            __sync_fetch_and_add(&g_khush.stats.bulk_stripped, 1);
    }
}

__attribute__((__noinline__))
static void plan_handle_intent(uint32_t uid, uint32_t wflags, uint64_t self_key,
                               uint8_t kind, uint64_t data_base,
                               uint32_t dsize, uint32_t arg0_off, struct tx_plan *pl)
{
    struct khush_intent_targets tgt;
    int ext_f = __atomic_load_n(&g_khush.intent_ext_flags, __ATOMIC_RELAXED);
    int uri_f = __atomic_load_n(&g_khush.intent_uri_flat, __ATOMIC_RELAXED);
    if (khush_parcel_parse_intent_user_ex(data_base, dsize, arg0_off, ext_f, uri_f, &tgt) != 0)
        return;
    if (tgt.has_pkg) {
        plan_patch_utf8_raw(pl, wflags, self_key, tgt.pkg_str8.data_offset, tgt.pkg_copy,
                            tgt.pkg_str8.count, &g_khush.stats.intent_rewritten);
    }
    if (tgt.has_comp) {
        plan_patch_utf16_raw(pl, wflags, self_key, tgt.comp_str16.data_offset, tgt.comp_copy,
                             tgt.comp_str16.count, 0, &g_khush.stats.intent_rewritten);
    }
    if (!tgt.has_pkg && !tgt.has_comp) {
        if (kind == KHUSH_TX_KIND_RESOLVE_SINGLE) {
            pl->reply_mode = KHUSH_RMODE_SINGLE_RESOLVE;
            return;
        }
        static const char act_main[] = "android.intent.action.MAIN";
        static const char act_boot[] = "android.intent.action.BOOT_COMPLETED";
        if (uid < KHUSH_PER_USER_RANGE && tgt.has_action && tgt.has_cat_launcher &&
            tgt.action_str8.count == sizeof(act_main) - 1U &&
            khush_memcmp(tgt.action_copy, act_main, sizeof(act_main) - 1U) == 0) {
            pl->reply_mode = KHUSH_RMODE_SLICE_LAUNCHER;
        } else if (uid < KHUSH_PER_USER_RANGE && tgt.has_action &&
            tgt.action_str8.count == sizeof(act_boot) - 1U &&
            khush_memcmp(tgt.action_copy, act_boot, sizeof(act_boot) - 1U) == 0) {
            pl->reply_mode = KHUSH_RMODE_SLICE_BOOT;
        } else {
            pl->reply_mode = KHUSH_RMODE_SLICE_PARTIAL;
        }
    }
}

__attribute__((__noinline__))
static int plan_slice_retriever_tx(uint32_t uid, const struct khush_binder_tx_data *tr,
                                   struct tx_plan *pl)
{
    struct khush_slice_sess ss;
    int sidx = slice_sess_find(uid, (uint32_t)tr->target, &ss);
    if (sidx < 0) return 0;
    uint32_t client_i = 0;
    if (khush_os_copy_from_user(&client_i, (const void *)(uintptr_t)tr->data_buffer, 4U) == 0) {
        if (client_i >= ss.orig_N || ss.excised >= ss.orig_N - client_i) {
            if (__atomic_load_n(&g_khush.sdk_int, __ATOMIC_RELAXED) >= 34U) {
                /* Android 14+ throws BadParcelableException on dead_target; clamp safely. */
                uint32_t clamped = (ss.orig_N > 0U) ? (ss.orig_N - 1U) : 0U;
                if (clamped != client_i) (void)plan_add_raw_patch(pl, 0U, &clamped, 4U);
                pl->reply_mode = KHUSH_RMODE_SLICE_RETRIEVER;
                pl->slice_sess = (int8_t)sidx;
                pl->req_idx = client_i;
                return 1;
            }
            pl->dead_target = 1;
            khush_arm_log_suppress(uid);
            slice_sess_free(sidx);
            return 1;
        }
        uint32_t server_i = client_i + ss.excised;
        if (ss.excised > 0) (void)plan_add_raw_patch(pl, 0U, &server_i, 4U);
        pl->reply_mode = KHUSH_RMODE_SLICE_RETRIEVER;
        pl->slice_sess = (int8_t)sidx;
        pl->req_idx = client_i;
    }
    return 1;
}

#define KHUSH_BINDER_SHELL_CMD_TX 0x5F434D44U /* ('_'<<24)|('C'<<16)|('M'<<8)|'D' */
#define KHUSH_BINDER_TYPE_FD      0x66642A85U /* BINDER_TYPE_FD */

static int shell_str16_eq(const uint16_t *s, uint32_t len, const char *lit, uint32_t lit_len, int ci)
{
    if (len != lit_len) return 0;
    for (uint32_t i = 0; i < lit_len; i++) {
        uint16_t c = s[i];
        if (ci && c >= (uint16_t)'A' && c <= (uint16_t)'Z') c = (uint16_t)(c + ('a' - 'A'));
        if (c != (uint16_t)(unsigned char)lit[i]) return 0;
    }
    return 1;
}

static int shell_opt_takes_val(const uint16_t *s, uint32_t len)
{
    return shell_str16_eq(s, len, "--user", 6U, 0) ||
           shell_str16_eq(s, len, "--uid", 5U, 0);
}

/* PackageManagerService.onShellCommand() does not restrict callingUid to ROOT/SHELL, so an
 * untrusted app with QUERY_ALL_PACKAGES can run `pm list packages` / `pm path` (or send raw
 * SHELL_COMMAND_TRANSACTION = 0x5F434D44) and enumerate packages in-process inside system_server.
 * Wire layout: 3 x flat_binder_object (in/out/err) + String16[] args + ShellCallback + ResultReceiver. */
__attribute__((__noinline__))
static void plan_shell_command_tx(uint32_t uid, const struct khush_binder_tx_data *tr,
                                  uint32_t wflags, uint64_t self_key, struct tx_plan *pl)
{
    if (!tr->data_buffer || tr->data_size < 52ULL || tr->data_size > 65536ULL) return;
    uint32_t dsize = (uint32_t)tr->data_size;

    uint8_t fds[72];
    uint32_t fds_len = (dsize < sizeof(fds)) ? dsize : (uint32_t)sizeof(fds);
    if (khush_os_copy_from_user(fds, (const void *)(uintptr_t)tr->data_buffer, fds_len) != 0)
        return;

    uint32_t args_off = 0U;
    if (dsize >= 76U && fds_len >= 72U &&
        khush_read_u32(fds, 0U) == KHUSH_BINDER_TYPE_FD &&
        khush_read_u32(fds, 24U) == KHUSH_BINDER_TYPE_FD &&
        khush_read_u32(fds, 48U) == KHUSH_BINDER_TYPE_FD) {
        args_off = 72U;
    } else if (dsize >= 52U && fds_len >= 48U &&
               khush_read_u32(fds, 0U) == KHUSH_BINDER_TYPE_FD &&
               khush_read_u32(fds, 16U) == KHUSH_BINDER_TYPE_FD &&
               khush_read_u32(fds, 32U) == KHUSH_BINDER_TYPE_FD) {
        args_off = 48U;
    } else if (tr->data_offsets && tr->offsets_size >= 24ULL) {
        uint64_t off2 = 0ULL;
        uint32_t t2 = 0U;
        if (khush_os_copy_from_user(&off2, (const void *)(uintptr_t)(tr->data_offsets + 16ULL), 8U) == 0 &&
            off2 + 28ULL <= dsize &&
            khush_u_read_u32(tr->data_buffer, dsize, (uint32_t)off2, &t2) == 0 &&
            t2 == KHUSH_BINDER_TYPE_FD) {
            args_off = (uint32_t)off2 + 24U;
        }
    }
    if (args_off == 0U && tr->data_offsets && tr->offsets_size >= 12ULL) {
        uint32_t off2 = 0U;
        uint32_t t2 = 0U;
        if (khush_os_copy_from_user(&off2, (const void *)(uintptr_t)(tr->data_offsets + 8ULL), 4U) == 0 &&
            off2 + 20U <= dsize &&
            khush_u_read_u32(tr->data_buffer, dsize, off2, &t2) == 0 &&
            t2 == KHUSH_BINDER_TYPE_FD) {
            args_off = off2 + 16U;
        }
    }
    if (args_off == 0U || args_off + 8U > dsize) return;

    uint32_t raw_argc = 0U;
    if (khush_u_read_u32(tr->data_buffer, dsize, args_off, &raw_argc) != 0) return;
    int32_t argc = (int32_t)raw_argc;
    if (argc <= 0 || argc > 32) return;

    __sync_fetch_and_add(&g_khush.stats.tx_seen, 1);

    uint16_t sbuf[KHUSH_MAX_PKG_LEN];
    struct khush_str_ref ref;
    uint32_t cur = args_off + 4U;
    if (khush_u_skip_str16(tr->data_buffer, dsize, cur, &ref, sbuf, KHUSH_MAX_PKG_LEN) != 0)
        return;
    cur = ref.next_offset;

    /* 1=list, 2=block-bulk, 3=single-pkg-lookup, 4=pkg-or-block-all */
    int mode = 0;
    if (shell_str16_eq(sbuf, ref.count, "list", 4U, 0)) {
        mode = 1;
    } else if (shell_str16_eq(sbuf, ref.count, "-l", 2U, 1) ||
               shell_str16_eq(sbuf, ref.count, "-lf", 3U, 1) ||
               shell_str16_eq(sbuf, ref.count, "resolve-activity", 16U, 0) ||
               shell_str16_eq(sbuf, ref.count, "query-activities", 16U, 0) ||
               shell_str16_eq(sbuf, ref.count, "query-services", 14U, 0) ||
               shell_str16_eq(sbuf, ref.count, "query-receivers", 15U, 0)) {
        mode = 2;
    } else if (shell_str16_eq(sbuf, ref.count, "path", 4U, 0) ||
               shell_str16_eq(sbuf, ref.count, "-p", 2U, 1) ||
               shell_str16_eq(sbuf, ref.count, "get-harmful-app-warning", 23U, 0) ||
               shell_str16_eq(sbuf, ref.count, "get-app-metadata", 16U, 0) ||
               shell_str16_eq(sbuf, ref.count, "get-archived-package-metadata", 29U, 0) ||
               shell_str16_eq(sbuf, ref.count, "get-package-storage-stats", 25U, 0) ||
               shell_str16_eq(sbuf, ref.count, "get-moduleinfo", 14U, 0)) {
        mode = 3;
    } else if (shell_str16_eq(sbuf, ref.count, "dump", 4U, 0) ||
               shell_str16_eq(sbuf, ref.count, "dump-package", 12U, 0) ||
               shell_str16_eq(sbuf, ref.count, "get-app-links", 13U, 0)) {
        mode = 4;
    } else {
        KHUSH_TRACE(KHUSH_TEV_BINDER, KHUSH_TACT_SKIP, uid, 0xFFU, tr->code, NULL, 0U);
        return;
    }

    if (mode == 2) {
        pl->dead_target = 1;
        khush_arm_log_suppress(uid);
        __sync_fetch_and_add(&g_khush.stats.intent_rewritten, 1);
        return;
    }

    int start_i = 1;
    if (mode == 1) {
        if (argc < 2) return;
        if (khush_u_skip_str16(tr->data_buffer, dsize, cur, &ref, sbuf, KHUSH_MAX_PKG_LEN) != 0)
            return;
        cur = ref.next_offset;
        int is_pkg_list =
            shell_str16_eq(sbuf, ref.count, "packages", 8U, 0) ||
            shell_str16_eq(sbuf, ref.count, "package", 7U, 0) ||
            shell_str16_eq(sbuf, ref.count, "instrumentation", 15U, 0) ||
            shell_str16_eq(sbuf, ref.count, "sdks", 4U, 0) ||
            shell_str16_eq(sbuf, ref.count, "initial-non-stopped-system-packages", 35U, 0);
        if (!is_pkg_list) return;
        start_i = 2;
    }

    int skip_next = 0;
    int has_pos = 0;
    int patched = 0;
    for (int i = start_i; i < argc && cur < dsize; i++) {
        int rc = khush_u_skip_str16(tr->data_buffer, dsize, cur, &ref, sbuf, KHUSH_MAX_PKG_LEN);
        if (rc < 0) break;
        cur = ref.next_offset;
        if (rc != 0 || ref.count == 0U) continue;
        if (skip_next) {
            skip_next = 0;
            continue;
        }
        if (sbuf[0] == (uint16_t)'-') {
            if (shell_opt_takes_val(sbuf, ref.count)) skip_next = 1;
            continue;
        }
        has_pos = 1;
        if (ref.count < KHUSH_MAX_PKG_LEN &&
            khush_is_pkg_hidden_for_u16(wflags, self_key, sbuf, ref.count)) {
            plan_emit_str_patch(pl, ref.data_offset, sbuf, ref.count, 1,
                                &g_khush.stats.pkg_rewritten);
            patched = 1;
        }
    }

    if ((mode == 1 && !patched) || (mode == 4 && !has_pos)) {
        pl->dead_target = 1;
        khush_arm_log_suppress(uid);
        __sync_fetch_and_add(&g_khush.stats.pkg_rewritten, 1);
    }
}

__attribute__((__noinline__))
static void plan_single_tx(uint32_t uid, const struct khush_binder_tx_data *tr,
                           uint32_t wflags, uint64_t self_key, struct tx_plan *pl)
{
    khush_bzero(pl, sizeof(*pl));
    pl->slice_sess = -1;

    if (tr->code == 1U && tr->data_size == 4ULL && tr->data_buffer &&
        plan_slice_retriever_tx(uid, tr, pl))
        return;

    if (tr->code == KHUSH_BINDER_SHELL_CMD_TX && tr->data_buffer) {
        plan_shell_command_tx(uid, tr, wflags, self_key, pl);
        return;
    }

    if (!tr->data_buffer || tr->data_size < 20ULL) return;
    uint32_t dsize = (tr->data_size > 65536ULL) ? 65536U : (uint32_t)tr->data_size;
    uint32_t scan_len = (dsize > KHUSH_PARCEL_MAX_SCAN) ? KHUSH_PARCEL_MAX_SCAN : dsize;

    uint8_t pbuf[KHUSH_PARCEL_MAX_SCAN];
    if (khush_os_copy_from_user(pbuf, (const void *)(uintptr_t)tr->data_buffer, scan_len) != 0)
        return;

    uint32_t arg0_off = 0;
    int iface = khush_parcel_parse_iface(pbuf, scan_len, &arg0_off);
    if (iface < 0) return;

    __sync_fetch_and_add(&g_khush.stats.tx_seen, 1);

    uint8_t kind = khush_lookup_tx_kind((uint8_t)iface, tr->code);
    if (kind == KHUSH_TX_KIND_NONE) {
        KHUSH_TRACE(KHUSH_TEV_BINDER, KHUSH_TACT_SKIP, uid, (uint32_t)iface, tr->code, NULL, 0U);
        return;
    }

    switch (kind) {
    case KHUSH_TX_KIND_PKG_ARG0:
    case KHUSH_TX_KIND_INSTALLER_PKG:
    case KHUSH_TX_KIND_AUTHORITY:
        plan_patch_pbuf_str16(pl, wflags, self_key, pbuf, scan_len, arg0_off,
                              kind == KHUSH_TX_KIND_AUTHORITY);
        return;

    case KHUSH_TX_KIND_PKG_ARG1: {
        struct khush_str_ref a0;
        if (khush_parcel_read_str16(pbuf, scan_len, arg0_off, &a0) < 0) return;
        if (!plan_patch_pbuf_str16(pl, wflags, self_key, pbuf, scan_len, a0.next_offset, 0))
            (void)plan_patch_user_str16(pl, wflags, self_key, tr->data_buffer, dsize, a0.next_offset, NULL);
        return;
    }

    case KHUSH_TX_KIND_LAUNCHER_ACTS: {
        struct khush_str_ref a0, a1;
        if (khush_parcel_read_str16(pbuf, scan_len, arg0_off, &a0) < 0) return;
        int rc = khush_parcel_read_str16(pbuf, scan_len, a0.next_offset, &a1);
        if (rc == 0) {
            plan_patch_utf16_raw(pl, wflags, self_key, a1.data_offset,
                                 (const uint16_t *)(pbuf + a1.data_offset),
                                 a1.count, 0, &g_khush.stats.pkg_rewritten);
        } else if (rc < 0 && a0.next_offset < dsize) {
            rc = plan_patch_user_str16(pl, wflags, self_key, tr->data_buffer, dsize, a0.next_offset, NULL);
        }
        if (rc == 1) {
            pl->reply_mode = KHUSH_RMODE_SLICE_LAUNCHER;
        }
        return;
    }

    case KHUSH_TX_KIND_INST_SESSION:
        plan_patch_inst_session(pl, uid, wflags, self_key, pbuf, scan_len, arg0_off);
        return;

    case KHUSH_TX_KIND_VERPKG_STR8: {
        if (arg0_off + 4U > scan_len || khush_read_u32(pbuf, arg0_off) == 0U) return;
        struct khush_str_ref ref;
        if (khush_parcel_read_str8(pbuf, scan_len, arg0_off + 4U, &ref) != 0) return;
        plan_patch_utf8_raw(pl, wflags, self_key, ref.data_offset, pbuf + ref.data_offset,
                            ref.count, &g_khush.stats.pkg_rewritten);
        return;
    }

    case KHUSH_TX_KIND_COMPNAME_STR16:
        if (arg0_off + 4U > scan_len || khush_read_u32(pbuf, arg0_off) == 0U) return;
        plan_patch_pbuf_str16(pl, wflags, self_key, pbuf, scan_len, arg0_off + 4U, 0);
        return;

    case KHUSH_TX_KIND_PKG_PAIR: {
        struct khush_str_ref a0;
        int rc0 = khush_parcel_read_str16(pbuf, scan_len, arg0_off, &a0);
        if (rc0 < 0) return;
        if (rc0 == 0) {
            plan_patch_utf16_raw(pl, wflags, self_key, a0.data_offset,
                                 (const uint16_t *)(pbuf + a0.data_offset),
                                 a0.count, 0, &g_khush.stats.pkg_rewritten);
        }
        struct khush_str_ref a1;
        int rc1 = khush_parcel_read_str16(pbuf, scan_len, a0.next_offset, &a1);
        int is_single_pkg = (rc1 == 0 && a1.count >= 3U && a1.count < KHUSH_MAX_PKG_LEN &&
                             khush_read_u16(pbuf, a1.data_offset) >= 0x2EU);
        if (is_single_pkg) {
            plan_patch_utf16_raw(pl, wflags, self_key, a1.data_offset,
                                 (const uint16_t *)(pbuf + a1.data_offset),
                                 a1.count, 0, &g_khush.stats.pkg_rewritten);
        } else if (rc1 != 1) {
            uint32_t u32_1 = 0, u32_2 = 0;
            int looks_array = (khush_u_read_u32(tr->data_buffer, dsize, a0.next_offset, &u32_1) == 0 &&
                               u32_1 >= 1U && u32_1 <= 256U &&
                               khush_u_read_u32(tr->data_buffer, dsize, a0.next_offset + 4U, &u32_2) == 0 &&
                               (int32_t)u32_2 >= -1 && (int32_t)u32_2 < (int32_t)KHUSH_MAX_PKG_LEN);
            if (looks_array) {
                plan_patch_str16_array(pl, wflags, self_key, tr->data_buffer, dsize, a0.next_offset, 0);
            } else {
                (void)plan_patch_user_str16(pl, wflags, self_key, tr->data_buffer, dsize, a0.next_offset, NULL);
            }
        }
        return;
    }

    case KHUSH_TX_KIND_UID_PAIR:
        plan_patch_uid(pl, uid, wflags, pbuf, arg0_off, scan_len);
        plan_patch_uid(pl, uid, wflags, pbuf, arg0_off + 4U, scan_len);
        return;

    case KHUSH_TX_KIND_INTENT:
    case KHUSH_TX_KIND_RESOLVE_SINGLE:
        plan_handle_intent(uid, wflags, self_key, kind, tr->data_buffer, dsize, arg0_off, pl);
        return;

    case KHUSH_TX_KIND_AM_BROADCAST:
        plan_patch_broadcast(uid, pl, wflags, self_key, tr->data_buffer, dsize, arg0_off);
        return;

    case KHUSH_TX_KIND_UID_ARG0:
        plan_patch_uid(pl, uid, wflags, pbuf, arg0_off, scan_len);
        return;

    case KHUSH_TX_KIND_PERM_UID: {
        struct khush_str_ref perm;
        if (khush_parcel_read_str16(pbuf, scan_len, arg0_off, &perm) < 0) return;
        plan_patch_uid(pl, uid, wflags, pbuf, perm.next_offset, scan_len);
        return;
    }

    case KHUSH_TX_KIND_PERM_PID_UID: {
        struct khush_str_ref perm;
        if (khush_parcel_read_str16(pbuf, scan_len, arg0_off, &perm) < 0) return;
        plan_patch_uid(pl, uid, wflags, pbuf, perm.next_offset + 4U, scan_len);
        return;
    }

    case KHUSH_TX_KIND_APPOPS_UID_PKG:
        /* IAppOpsService.checkPackage(int uid, String packageName) */
        plan_patch_uid(pl, uid, wflags, pbuf, arg0_off, scan_len);
        (void)plan_patch_pbuf_str16(pl, wflags, self_key, pbuf, scan_len, arg0_off + 4U, 0);
        return;

    case KHUSH_TX_KIND_APPOPS_OP_PKG:
        /* IAppOpsService.checkOperation/noteOperation/checkOperationRaw(int op, int uid, String pkg, ...) */
        plan_patch_uid(pl, uid, wflags, pbuf, arg0_off + 4U, scan_len);
        (void)plan_patch_pbuf_str16(pl, wflags, self_key, pbuf, scan_len, arg0_off + 8U, 0);
        return;

    case KHUSH_TX_KIND_UID_ARRAY:
        plan_patch_uid_array(pl, uid, wflags, tr->data_buffer, dsize, arg0_off);
        return;

    case KHUSH_TX_KIND_STR16_ARRAY:
        plan_patch_str16_array(pl, wflags, self_key, tr->data_buffer, dsize, arg0_off, 1);
        return;

    case KHUSH_TX_KIND_CHANGED_PKGS:
        pl->reply_mode = KHUSH_RMODE_CHANGED_PKGS;
        return;

    case KHUSH_TX_KIND_STR16_LIST:
        pl->reply_mode = KHUSH_RMODE_STR16_LIST;
        return;

    case KHUSH_TX_KIND_BULK_REPLY:
        pl->reply_mode = KHUSH_RMODE_GENERIC;
        pl->bulk_budget = 64U;
        return;

    case KHUSH_TX_KIND_PERM_PKGS_BULK:
        plan_patch_perm_pkgs_bulk(pl, wflags, tr->data_buffer, dsize, arg0_off);
        return;

    case KHUSH_TX_KIND_BULK_APPS:
    case KHUSH_TX_KIND_BULK_FLAGS: {
        uint64_t flags_val = 0;
        uint32_t user_val = 0;
        uint32_t rem = (dsize > arg0_off) ? (dsize - arg0_off) : 0;

        if (rem >= 12U && arg0_off + 12U <= scan_len) {
            khush_memcpy(&flags_val, pbuf + arg0_off, 8U);
            user_val = khush_read_u32(pbuf, arg0_off + 8U);
        } else if (rem >= 8U && arg0_off + 8U <= scan_len) {
            flags_val = (uint64_t)khush_read_u32(pbuf, arg0_off);
            user_val = khush_read_u32(pbuf, arg0_off + 4U);
        }

        if (kind == KHUSH_TX_KIND_BULK_APPS && uid < KHUSH_PER_USER_RANGE && user_val == 0U &&
            (flags_val & PM_SUBSET_MASK) == 0ULL) {
            pl->reply_mode = KHUSH_RMODE_SLICE_ALL;
        } else {
            pl->reply_mode = KHUSH_RMODE_SLICE_PARTIAL;
        }

        if ((wflags & KHUSH_FLAG_STRIP_BULK) == 0) return;
        if (kind == KHUSH_TX_KIND_BULK_FLAGS && rem != 8U && rem != 12U) return;
        if (rem >= 12U && arg0_off + 8U <= scan_len) {
            uint64_t clean_f = flags_val & ~PM_STRIP_MASK;
            if (clean_f != flags_val && plan_add_raw_patch(pl, arg0_off, &clean_f, 8U) == 0)
                __sync_fetch_and_add(&g_khush.stats.bulk_stripped, 1);
        } else if (rem >= 8U && arg0_off + 4U <= scan_len) {
            uint32_t orig_f = (uint32_t)flags_val;
            uint32_t clean_f = orig_f & ~(uint32_t)PM_STRIP_MASK;
            if (clean_f != orig_f && plan_add_raw_patch(pl, arg0_off, &clean_f, 4U) == 0)
                __sync_fetch_and_add(&g_khush.stats.bulk_stripped, 1);
        }
        return;
    }

    default:
        return;
    }
}

int khush_binder_plan_tx(uint32_t uid, uint32_t tid, const void *tr_ptr,
                         int *dead_target_out)
{
    if (dead_target_out) *dead_target_out = 0;
    if (__builtin_expect(!khush_gate_open(KHUSH_GATE_BINDER), 1)) return 0;
    if (!tr_ptr || tid == 0U) return 0;

    uint64_t self_key = 0ULL;
    uint32_t wflags = khush_get_watch_info(uid, &self_key);
    if ((wflags & KHUSH_FLAG_BINDER) == 0) return 0;

    const struct khush_binder_tx_data *tr = (const struct khush_binder_tx_data *)tr_ptr;
    struct tx_plan pl;
    plan_single_tx(uid, tr, wflags, self_key, &pl);

    if (pl.dead_target) {
        KHUSH_TRACE(KHUSH_TEV_BINDER, KHUSH_TACT_HIDE, uid, tr->code, 1U, "dead_target", 11U);
        if (dead_target_out) *dead_target_out = 1;
        return 1;
    }

    int is_oneway = (tr->flags & 0x01U) != 0U;
    if (pl.patch_count == 0 && (is_oneway || (pl.reply_mode == KHUSH_RMODE_NONE && !pl.exc_fix.active)))
        return 0;

    KHUSH_TRACE(KHUSH_TEV_BINDER, KHUSH_TACT_HIDE, uid, tr->code,
                ((uint32_t)pl.patch_count << 8) | (uint32_t)pl.reply_mode, NULL, 0U);

    unsigned long f = khush_os_lock(&g_tid_lock);
    int idx = tid_slot_get_or_alloc_locked(tid, uid);
    struct khush_tid_slot *s = &g_tid_slots[idx];

    if (pl.patch_count > 0) {
        int ps = patch_slot_alloc_locked(s, tid);
        if (ps >= 0) {
            struct khush_patch_slot *p = &g_patch_pool[ps];
            p->tx_data_size = (tr->data_size > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (uint32_t)tr->data_size;
            p->user_buf = 0ULL;
            p->user_restore = 0;
            uint8_t n = 0;
            for (uint8_t i = 0; i < pl.patch_count && i < KHUSH_MAX_KBUF_PATCHES; i++) {
                uint32_t poff = 0U;
                uint16_t plen = materialize_plan_edit(&pl.edits[i], p->patches[n].data, &poff);
                if (plen > 0U) {
                    p->patches[n].off = poff;
                    p->patches[n].len = plen;
                    n++;
                }
            }
            p->patch_count = n;
            if (n == 0) patch_slot_release_locked(s);
        }
    } else {
        patch_slot_release_locked(s);
    }

    if (!is_oneway) {
        tid_reply_push_locked(s, pl.reply_mode, pl.slice_sess, pl.req_idx, &pl.exc_fix);
        if (pl.bulk_budget > 0 && s->bulk_budget < pl.bulk_budget) s->bulk_budget = pl.bulk_budget;
    }
    khush_os_unlock(&g_tid_lock, f);
    return 1;
}

int khush_binder_tid_has_patches(uint32_t tid)
{
    if (__builtin_expect(!khush_has_armed_patches(), 1)) return 0;
    if (tid == 0U || !__atomic_load_n(&g_khush.enabled, __ATOMIC_RELAXED)) return 0;
    int armed = 0;
    unsigned long f = khush_os_lock(&g_tid_lock);
    int idx = tid_slot_find_locked(tid);
    if (idx >= 0) {
        int ps = (int)g_tid_slots[idx].patch_slot;
        if (ps >= 0 && ps < KHUSH_PATCH_POOL_SLOTS &&
            g_patch_pool[ps].in_use && g_patch_pool[ps].patch_count > 0) {
            armed = 1;
        }
    }
    khush_os_unlock(&g_tid_lock, f);
    return armed;
}

void khush_binder_clear_kbuf_patches(uint32_t tid)
{
    if (tid == 0U || !khush_has_armed_patches()) return;
    unsigned long f = khush_os_lock(&g_tid_lock);
    int idx = tid_slot_find_locked(tid);
    if (idx >= 0) patch_slot_release_locked(&g_tid_slots[idx]);
    khush_os_unlock(&g_tid_lock, f);
}

void khush_binder_apply_kbuf_patches(uint32_t tid, void *alloc, void *buffer,
                                     uint64_t buf_off, uint64_t bytes)
{
    if (tid == 0U || !alloc || !buffer || bytes == 0ULL) return;
    if (bytes > ~0ULL - buf_off) return;
    uint64_t chunk_end = buf_off + bytes;

    for (uint8_t step = 0; step < KHUSH_MAX_KBUF_PATCHES; step++) {
        uint64_t apply_off = 0;
        uint16_t apply_len = 0;
        uint8_t  apply_data[KHUSH_KBUF_PATCH_MAX_LEN];
        int found = 0;

        unsigned long f = khush_os_lock(&g_tid_lock);
        int idx = tid_slot_find_locked(tid);
        if (idx >= 0) {
            int ps = (int)g_tid_slots[idx].patch_slot;
            if (ps >= 0 && ps < KHUSH_PATCH_POOL_SLOTS && g_patch_pool[ps].in_use &&
                !g_patch_pool[ps].user_restore && g_patch_pool[ps].patch_count > 0 &&
                buf_off < (uint64_t)g_patch_pool[ps].tx_data_size) {
                struct khush_patch_slot *slot = &g_patch_pool[ps];
                uint8_t total = slot->patch_count;
                if (total > KHUSH_MAX_KBUF_PATCHES) total = KHUSH_MAX_KBUF_PATCHES;
                for (uint8_t i = 0; i < total; i++) {
                    struct khush_kbuf_patch *p = &slot->patches[i];
                    uint64_t pstart = (uint64_t)p->off;
                    uint64_t pend   = pstart + (uint64_t)p->len;
                    if (pend <= buf_off || pstart >= chunk_end) continue;

                    uint64_t ov_s = (pstart > buf_off) ? pstart : buf_off;
                    uint64_t ov_e = (pend < chunk_end) ? pend : chunk_end;
                    uint16_t ov_len  = (uint16_t)(ov_e - ov_s);
                    uint16_t src_off = (uint16_t)(ov_s - pstart);
                    apply_off = ov_s;
                    apply_len = ov_len;
                    khush_memcpy(apply_data, p->data + src_off, ov_len);
                    found = 1;

                    if (ov_s == pstart && ov_e == pend) {
                        for (uint8_t j = (uint8_t)(i + 1U); j < total; j++) {
                            khush_memcpy(&slot->patches[j - 1U], &slot->patches[j], sizeof(*p));
                        }
                        slot->patch_count = (uint8_t)(total - 1U);
                        if (slot->patch_count == 0) patch_slot_release_locked(&g_tid_slots[idx]);
                    } else if (ov_s == pstart) {
                        uint16_t rem = (uint16_t)(p->len - ov_len);
                        for (uint16_t b = 0; b < rem; b++) p->data[b] = p->data[b + ov_len];
                        p->off = (uint32_t)ov_e;
                        p->len = rem;
                    } else if (ov_e == pend) {
                        p->len = (uint16_t)(ov_s - pstart);
                    }
                    break;
                }
            }
        }
        khush_os_unlock(&g_tid_lock, f);

        if (!found) break;
        (void)khush_os_binder_copy_to(alloc, buffer, apply_off, apply_data, (size_t)apply_len);
    }
}

static inline int is_pkg_end(uint8_t c)
{
    return c == '\0' || c == '/' || c == '-' || c == ':' || c == '=' || c == '.';
}

struct reply_hit {
    uint32_t off;
    uint16_t count;
    uint8_t  kind;
};

static int match_win_u8(const uint8_t *win, uint32_t i, uint32_t chunk, int has_more,
                        const char *ascii, uint16_t len)
{
    if (i + len > chunk || (has_more && i + len == chunk)) return 0;
    if (khush_memcmp(win + i, ascii, len) != 0) return 0;
    uint8_t after = (i + len < chunk) ? win[i + len] : 0;
    return is_pkg_end(after);
}

static int match_win_u16_ascii(const uint8_t *win, uint32_t i, uint32_t chunk, int has_more,
                               const char *ascii, uint16_t len)
{
    uint32_t blen = (uint32_t)len * 2U;
    if (i + blen > chunk || (has_more && i + blen + 2U > chunk)) return 0;
    for (uint16_t k = 0; k < len; k++) {
        if (win[i + (uint32_t)k * 2U] != (uint8_t)ascii[k] ||
            win[i + (uint32_t)k * 2U + 1U] != 0)
            return 0;
    }
    uint8_t after_lo = (i + blen < chunk) ? win[i + blen] : 0;
    uint8_t after_hi = (i + blen + 1U < chunk) ? win[i + blen + 1U] : 0;
    return after_hi == 0 && is_pkg_end(after_lo);
}

static uint16_t scan_win_match_pkg(const struct khush_policy_bank *bk, const uint8_t *win,
                                   uint32_t i, uint32_t chunk, int has_more, uint8_t b,
                                   int is_u16, int scan_iso, uint64_t self_key)
{
    int seen = 0, total_h = bk->hidden_count;
    for (int h = 0; h < KHUSH_MAX_HIDDEN_PKGS && seen < total_h; h++) {
        const struct khush_hidden_pkg *e = &bk->hidden[h];
        if (!e->used) continue;
        seen++;
        if (self_key != 0ULL && e->pkg_key == self_key) continue;
        if ((uint8_t)e->ascii[0] != b) continue;
        if (is_u16 ? match_win_u16_ascii(win, i, chunk, has_more, e->ascii, e->len)
                   : match_win_u8(win, i, chunk, has_more, e->ascii, e->len))
            return e->len;
    }
    if (!scan_iso) return 0;
    uint32_t ip = 0;
    while (ip + 2U <= bk->iso_pool_used) {
        uint8_t n = (uint8_t)bk->iso_pool[ip];
        if (n == 0U || ip + 2U + n > bk->iso_pool_used) break;
        const char *s = bk->iso_pool + ip + 1U;
        if ((uint8_t)s[0] == b &&
            (is_u16 ? match_win_u16_ascii(win, i, chunk, has_more, s, n)
                    : match_win_u8(win, i, chunk, has_more, s, n))) {
            uint64_t ikey = khush_pkg_key_u8((const uint8_t *)s, n);
            if ((self_key == 0ULL || ikey != self_key) && !khush_allow_contains_key(bk, ikey))
                return n;
        }
        ip += (uint32_t)n + 2U;
    }
    return 0;
}

__attribute__((__noinline__))
static void apply_reply_hit(uint64_t base_uaddr, const uint8_t *win, const struct reply_hit *hit)
{
    void *pa = (void *)(uintptr_t)(base_uaddr + hit->off);
    if (hit->kind == 0) {
        uint8_t rep[KHUSH_MAX_PKG_LEN];
        khush_fill_dummy_utf8(rep, hit->count);
        if (khush_os_write_ro_user(pa, win + hit->off, rep, hit->count) == 0)
            __sync_fetch_and_add(&g_khush.stats.reply_hushed, 1);
    } else {
        uint16_t rep[KHUSH_MAX_PKG_LEN];
        khush_fill_dummy_utf16(rep, hit->count);
        if (khush_os_write_ro_user(pa, win + hit->off, rep, (size_t)hit->count * 2U) == 0)
            __sync_fetch_and_add(&g_khush.stats.reply_hushed, 1);
    }
}

__attribute__((__noinline__))
static void sanitize_reply_payload(uint64_t data_uaddr, uint64_t data_size,
                                   uint32_t wflags, uint64_t self_key)
{
    int is_iso = (wflags & KHUSH_FLAG_ALLOWLIST) != 0U;
    if (!data_uaddr || data_size < 16ULL) return;
    int hcnt = __atomic_load_n(&g_khush.hidden_count, __ATOMIC_RELAXED);
    uint32_t icnt = __atomic_load_n(&g_khush.iso_pkg_count, __ATOMIC_RELAXED);
    if (!is_iso && hcnt == 0) return;
    if (is_iso && hcnt == 0 && icnt == 0U) return;

    uint32_t total = (data_size > KHUSH_REPLY_SCAN_MAX) ? KHUSH_REPLY_SCAN_MAX : (uint32_t)data_size;
    uint8_t win[KHUSH_REPLY_WIN_SIZE];
    uint32_t pos = 0;

    while (pos < total) {
        uint32_t chunk = total - pos;
        if (chunk > KHUSH_REPLY_WIN_SIZE) chunk = KHUSH_REPLY_WIN_SIZE;
        if (khush_os_copy_from_user(win, (const void *)(uintptr_t)(data_uaddr + pos), chunk) != 0)
            break;

        int has_more = (pos + chunk < total);
        struct reply_hit hits[8];
        int nhits = 0;

        uint32_t bidx = khush_policy_bank_acquire();
        const struct khush_policy_bank *bk = &g_khush.banks[bidx];
        int scan_iso = is_iso && (bk->iso_pool_used > 0U);

        for (uint32_t i = 0; i + 4U <= chunk && nhits < 8 && (bk->hidden_count > 0 || scan_iso); i++) {
            uint8_t b = win[i];
            if (!((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z'))) continue;

            if (i == 0 || !slice_is_pkg_char(win[i - 1])) {
                uint16_t mlen = scan_win_match_pkg(bk, win, i, chunk, has_more, b, 0, scan_iso, self_key);
                if (mlen) {
                    hits[nhits++] = (struct reply_hit){ i, mlen, 0 };
                    i += (uint32_t)mlen - 1U;
                    continue;
                }
            }
            if (i + 1U < chunk && win[i + 1U] == 0 &&
                (i < 2U || win[i - 1U] != 0 || !slice_is_pkg_char(win[i - 2U]))) {
                uint16_t mlen = scan_win_match_pkg(bk, win, i, chunk, has_more, b, 1, scan_iso, self_key);
                if (mlen) {
                    hits[nhits++] = (struct reply_hit){ i, mlen, 1 };
                    i += (uint32_t)mlen * 2U - 1U;
                }
            }
        }
        khush_policy_bank_release(bidx);

        for (int k = 0; k < nhits; k++) {
            apply_reply_hit(data_uaddr + pos, win, &hits[k]);
        }

        if (!has_more && nhits < 8) break;
        uint32_t step = KHUSH_REPLY_WIN_SIZE - (KHUSH_MAX_PKG_LEN * 2U);
        if (nhits == 8 && hits[7].off + 1U < step) step = hits[7].off + 1U;
        if (!has_more) {
            if (hits[7].off + 1U >= chunk) break;
            step = hits[7].off + 1U;
        }
        pos += step;
    }
}

__attribute__((__noinline__))
static int handle_slice_init_reply(uint32_t uid, uint32_t wflags, uint64_t self_key,
                                   const struct khush_binder_tx_data *tr, uint8_t rmode,
                                   int is_compat)
{
    if (!tr->data_buffer || tr->data_size < 48ULL || tr->data_size > KHUSH_REPLY_SCAN_MAX)
        return -1;

    uint32_t base_off = 0;
    if (khush_skip_reply_headers(tr->data_buffer, (uint32_t)tr->data_size, &base_off) != 0)
        return -1;
    uint32_t rem = (uint32_t)tr->data_size - base_off;
    if (rem < 48U) return -1;

    uint8_t hdr[160];
    uint32_t hlen = (rem < sizeof(hdr)) ? rem : (uint32_t)sizeof(hdr);
    if (khush_os_copy_from_user(hdr, (const void *)(uintptr_t)(tr->data_buffer + base_off), hlen) != 0)
        return -1;

    if (khush_read_u32(hdr, 0) != 0U || khush_read_u32(hdr, 4) != 1U) return -1;
    uint32_t orig_N = khush_read_u32(hdr, 8);
    if (orig_N == 0) return 0;

    struct khush_str_ref creator;
    if (khush_parcel_read_str16(hdr, hlen, 12U, &creator) != 0) return -1;

    static const struct { const char *cls; uint32_t len; int kind; } slice_types[4] = {
        { "android.content.pm.ApplicationInfo",              34U, KHUSH_SLICE_APPINFO },
        { "android.content.pm.PackageInfo",                  30U, KHUSH_SLICE_PKGINFO },
        { "android.content.pm.ResolveInfo",                  30U, KHUSH_SLICE_RESOLVEINFO },
        { "android.content.pm.LauncherActivityInfoInternal", 47U, KHUSH_SLICE_LAUNCHER_ACT },
    };
    int slice_kind = 0;
    for (int i = 0; i < 4; i++) {
        if (khush_str16_equals_ascii(hdr, &creator, slice_types[i].cls, slice_types[i].len)) {
            slice_kind = slice_types[i].kind;
            break;
        }
    }
    if (slice_kind == 0) return -1;

    uint32_t items_start = base_off + creator.next_offset;
    uint64_t off_sz = is_compat ? 4ULL : 8ULL;
    uint32_t fbo_sz = is_compat ? 16U : (uint32_t)sizeof(struct khush_flat_binder_obj);
    int has_retriever = (tr->offsets_size >= off_sz && tr->data_offsets != 0ULL);
    uint32_t items_end = (uint32_t)tr->data_size;
    uint64_t ret_off = 0;
    uint32_t trailer_len = 0;
    uint8_t trailer[64];
    uint32_t retriever_handle = 0;

    if (has_retriever) {
        if (is_compat) {
            uint32_t off32 = 0U;
            if (khush_os_copy_from_user(&off32, (const void *)(uintptr_t)tr->data_offsets, 4U) != 0)
                return -1;
            ret_off = (uint64_t)off32;
        } else {
            if (khush_os_copy_from_user(&ret_off, (const void *)(uintptr_t)tr->data_offsets, 8U) != 0)
                return -1;
        }
        if (ret_off < (uint64_t)items_start + 4ULL || ret_off > tr->data_size ||
            tr->data_size - ret_off < (uint64_t)fbo_sz)
            return -1;
        trailer_len = (uint32_t)(tr->data_size - ret_off);
        if (trailer_len > sizeof(trailer)) return -1;
        uint32_t zero_mark = 1;
        if (khush_os_copy_from_user(&zero_mark, (const void *)(uintptr_t)(tr->data_buffer + ret_off - 4ULL), 4U) != 0 ||
            zero_mark != 0U)
            return -1;
        if (khush_os_copy_from_user(trailer, (const void *)(uintptr_t)(tr->data_buffer + ret_off), trailer_len) != 0)
            return -1;
        /* flat_binder_object.handle sits at byte offset 8 in both 32-bit and 64-bit ABIs. */
        retriever_handle = khush_read_u32(trailer, 8U);
        items_end = (uint32_t)(ret_off - 4ULL);
    }

    uint32_t new_end = items_end;
    uint32_t survived = 0;
    uint32_t removed = 0;
    if (khush_excise_slice_range(tr->data_buffer, items_start, items_end, slice_kind,
                                 wflags, self_key, 0xFFFFFFFFU, NULL,
                                 &new_end, &survived, &removed) != 0)
        return -1;

    if (removed > 0) {
        __sync_fetch_and_add(&g_khush.stats.slice_excised, removed);
        KHUSH_TRACE(KHUSH_TEV_BINDER, KHUSH_TACT_EXC, uid, (uint32_t)removed, (uint32_t)rmode, NULL, 0U);
    }

    if (!has_retriever) {
        if (removed > 0) {
            uint32_t new_N = (orig_N > removed) ? (orig_N - removed) : 0U;
            (void)khush_ro_write_u32(tr->data_buffer + base_off + 8ULL, new_N);
        }
        return 0;
    }

    if (removed > 0) {
        uint64_t new_ret_off = (uint64_t)new_end + 4ULL;
        int off_rc = is_compat
                   ? khush_ro_write_u32(tr->data_offsets, (uint32_t)new_ret_off)
                   : khush_ro_write_u64(tr->data_offsets, new_ret_off);
        if (khush_ro_write_u32(tr->data_buffer + new_end, 0U) != 0 ||
            khush_ro_write_bytes(tr->data_buffer + new_ret_off, trailer, trailer_len) != 0 ||
            off_rc != 0)
            return -1;
    }

    uint32_t expected_hidden = 0U;
    if (uid < KHUSH_PER_USER_RANGE) {
        uint32_t bidx = khush_policy_bank_acquire();
        const struct khush_policy_bank *bk = &g_khush.banks[bidx];
        int is_iso = (wflags & KHUSH_FLAG_ALLOWLIST) != 0U;
        if (rmode == KHUSH_RMODE_SLICE_ALL && orig_N >= 64U &&
            (slice_kind == KHUSH_SLICE_APPINFO || slice_kind == KHUSH_SLICE_PKGINFO)) {
            if (is_iso) {
                expected_hidden = bk->iso_apps_hidden;
                if (expected_hidden > 0U && self_key != 0ULL &&
                    khush_iso_pool_contains_key(bk, self_key))
                    expected_hidden--;
            } else {
                expected_hidden = bk->apps_hidden ? bk->apps_hidden : bk->installed_hidden_count;
            }
        } else if (rmode == KHUSH_RMODE_SLICE_LAUNCHER &&
                   (slice_kind == KHUSH_SLICE_RESOLVEINFO || slice_kind == KHUSH_SLICE_LAUNCHER_ACT)) {
            if (is_iso) {
                expected_hidden = bk->iso_launcher_hidden;
                if (expected_hidden > 0U && self_key != 0ULL &&
                    khush_iso_pool_contains_key(bk, self_key))
                    expected_hidden--;
            } else {
                expected_hidden = bk->launcher_hidden;
            }
        } else if (rmode == KHUSH_RMODE_SLICE_BOOT && slice_kind == KHUSH_SLICE_RESOLVEINFO) {
            expected_hidden = is_iso ? bk->iso_boot_hidden : bk->boot_hidden;
        }
        khush_policy_bank_release(bidx);
    }
    if (removed > expected_hidden) expected_hidden = removed;
    uint32_t client_N = (orig_N > expected_hidden)
                      ? (orig_N - expected_hidden)
                      : ((orig_N > removed) ? (orig_N - removed) : 0U);
    if (client_N != orig_N) {
        (void)khush_ro_write_u32(tr->data_buffer + base_off + 8ULL, client_N);
    }
    if (survived < client_N) {
        (void)slice_sess_alloc(uid, retriever_handle, (uint8_t)slice_kind, orig_N, client_N, removed);
    }
    return 0;
}

__attribute__((__noinline__))
static void handle_slice_retriever_reply(uint32_t uid, uint32_t wflags, uint64_t self_key,
                                         int sidx, uint32_t req_idx,
                                         const struct khush_binder_tx_data *tr)
{
    if (sidx < 0 || sidx >= KHUSH_MAX_SLICE_SESS || !tr->data_buffer ||
        tr->data_size < 4ULL || tr->data_size > KHUSH_REPLY_SCAN_MAX)
        return;

    struct khush_slice_sess ss;
    unsigned long f = khush_os_lock(&g_slice_lock);
    ss = g_slice_sess[sidx];
    khush_os_unlock(&g_slice_lock, f);
    if (!ss.in_use || ss.uid != uid) return;

    uint32_t dsize = (uint32_t)tr->data_size;
    uint32_t base_off = 0;
    if (khush_skip_reply_headers(tr->data_buffer, dsize, &base_off) != 0) {
        sanitize_reply_payload(tr->data_buffer, tr->data_size, wflags, self_key);
        return;
    }
    if (dsize <= base_off + 4U) {
        slice_sess_free(sidx);
        return;
    }

    uint32_t w0 = 0;
    if (khush_u_read_u32(tr->data_buffer, dsize, base_off, &w0) != 0) {
        sanitize_reply_payload(tr->data_buffer, tr->data_size, wflags, self_key);
        return;
    }

    uint32_t start_off = base_off;
    if (w0 == 0U) {
        /* Android 14+ BaseParceledListSlice retriever starts with reply.writeNoException() (0). */
        if (dsize <= base_off + 8U) {
            slice_sess_free(sidx);
            return;
        }
        uint32_t w1 = 0;
        if (khush_u_read_u32(tr->data_buffer, dsize, base_off + 4U, &w1) != 0) {
            sanitize_reply_payload(tr->data_buffer, tr->data_size, wflags, self_key);
            return;
        }
        if (w1 == 0U) {
            slice_sess_free(sidx);
            return;
        }
        if (w1 != 1U) {
            sanitize_reply_payload(tr->data_buffer, tr->data_size, wflags, self_key);
            return;
        }
        start_off = base_off + 4U;
    } else if (w0 != 1U) {
        /* RemoteException / unexpected reply header: leave untouched and end session. */
        slice_sess_free(sidx);
        return;
    }

    uint32_t max_excise = 0xFFFFFFFFU;
    khush_slice_sanitize_fn san_fn = NULL;
    if (__atomic_load_n(&g_khush.sdk_int, __ATOMIC_RELAXED) >= 34U) {
        /* Keep total excised <= (orig_N - client_N) so server_i < orig_N always holds
         * and BaseParceledListSlice never hits BadParcelableException on Android 14-17. */
        uint32_t total_budget = (ss.orig_N > ss.client_N) ? (ss.orig_N - ss.client_N) : 0U;
        max_excise = (total_budget > ss.excised) ? (total_budget - ss.excised) : 0U;
        san_fn = sanitize_reply_payload;
    }

    uint32_t end_off = dsize;
    uint32_t new_end = end_off;
    uint32_t survived = 0;
    uint32_t removed = 0;

    if (khush_excise_slice_range(tr->data_buffer, start_off, end_off, ss.slice_kind,
                                 wflags, self_key, max_excise, san_fn,
                                 &new_end, &survived, &removed) != 0) {
        sanitize_reply_payload(tr->data_buffer, tr->data_size, wflags, self_key);
        return;
    }

    if (removed > 0) {
        if (new_end + 4U <= dsize)
            (void)khush_ro_write_u32(tr->data_buffer + new_end, 0U);
        __sync_fetch_and_add(&g_khush.stats.slice_excised, removed);
        KHUSH_TRACE(KHUSH_TEV_BINDER, KHUSH_TACT_EXC, uid, removed,
                    KHUSH_RMODE_SLICE_RETRIEVER, NULL, 0U);
        f = khush_os_lock(&g_slice_lock);
        if (g_slice_sess[sidx].in_use && g_slice_sess[sidx].uid == uid) {
            g_slice_sess[sidx].excised += removed;
            ss.excised = g_slice_sess[sidx].excised;
        }
        khush_os_unlock(&g_slice_lock, f);
    }

    if (survived >= ss.client_N || req_idx >= ss.client_N - survived) {
        slice_sess_free(sidx);
    }
}

static int tid_has_pending_reply(uint32_t tid)
{
    int pending = 0;
    unsigned long f = khush_os_lock(&g_tid_lock);
    int idx = tid_slot_find_locked(tid);
    if (idx >= 0) {
        const struct khush_tid_slot *s = &g_tid_slots[idx];
        pending = (s->reply_depth > 0U || s->bulk_budget > 0U);
    }
    khush_os_unlock(&g_tid_lock, f);
    return pending;
}

static void tid_arm_fallback_budget(uint32_t tid, uint32_t budget)
{
    unsigned long f = khush_os_lock(&g_tid_lock);
    int idx = tid_slot_find_locked(tid);
    if (idx >= 0 && g_tid_slots[idx].bulk_budget < budget) g_tid_slots[idx].bulk_budget = budget;
    khush_os_unlock(&g_tid_lock, f);
}

static void tid_take_reply_state(uint32_t tid, uint8_t *rmode_out, int8_t *sidx_out,
                                 uint32_t *req_idx_out, struct khush_exc_fix *ef_out)
{
    *rmode_out = KHUSH_RMODE_NONE;
    *sidx_out = -1;
    *req_idx_out = 0;
    khush_bzero(ef_out, sizeof(*ef_out));

    unsigned long f = khush_os_lock(&g_tid_lock);
    int idx = tid_slot_find_locked(tid);
    if (idx >= 0) {
        struct khush_tid_slot *s = &g_tid_slots[idx];
        if (s->reply_depth > 0U) {
            if (s->reply_depth > KHUSH_REPLY_STACK_DEPTH) s->reply_depth = KHUSH_REPLY_STACK_DEPTH;
            struct khush_pending_reply *top = &s->replies[--s->reply_depth];
            *rmode_out = top->rmode;
            *sidx_out = top->sidx;
            *req_idx_out = top->req_idx;
            int8_t es = top->exc_slot;
            if (es >= 0 && es < KHUSH_EXC_POOL_SLOTS && g_exc_pool[es].active) {
                khush_memcpy(ef_out, &g_exc_pool[es], sizeof(*ef_out));
            }
            exc_idx_release_locked(es);
            top->rmode = KHUSH_RMODE_NONE;
            top->sidx = -1;
            top->req_idx = 0U;
            top->exc_slot = -1;
        }
        if (*rmode_out == KHUSH_RMODE_NONE && !ef_out->active && s->bulk_budget > 0U) {
            s->bulk_budget--;
            *rmode_out = KHUSH_RMODE_GENERIC;
        }
    }
    khush_os_unlock(&g_tid_lock, f);
}

static int read_bwr_common(const void *bwr_uaddr, int is_compat, struct khush_binder_write_read *out)
{
    if (!is_compat) return khush_os_copy_from_user(out, bwr_uaddr, sizeof(*out));
    struct khush_binder_write_read32 b32;
    if (khush_os_copy_from_user(&b32, bwr_uaddr, sizeof(b32)) != 0) return -1;
    out->write_size     = b32.write_size;
    out->write_consumed = b32.write_consumed;
    out->write_buffer   = b32.write_buffer;
    out->read_size      = b32.read_size;
    out->read_consumed  = b32.read_consumed;
    out->read_buffer    = b32.read_buffer;
    return 0;
}

__attribute__((__noinline__))
static void dispatch_single_br_reply(uint32_t uid, uint32_t wflags, uint64_t self_key,
                                     uint32_t tid, int is_compat,
                                     const struct khush_binder_tx_data *tr)
{
    uint8_t rmode = KHUSH_RMODE_NONE;
    int8_t sidx = -1;
    uint32_t req_idx = 0;
    struct khush_exc_fix ef;
    tid_take_reply_state(tid, &rmode, &sidx, &req_idx, &ef);
    if (rmode == KHUSH_RMODE_NONE && !ef.active) return;

    if (rmode == KHUSH_RMODE_STR16_RESTORE && ef.active) {
        (void)khush_restore_str16_array_reply(tr->data_buffer, (uint32_t)tr->data_size, &ef);
    } else if (ef.active) {
        (void)khush_restore_exception_reply(tr->data_buffer, (uint32_t)tr->data_size, &ef);
    }

    if (rmode == KHUSH_RMODE_SINGLE_RESOLVE) {
        (void)khush_null_single_resolveinfo(tr->data_buffer, (uint32_t)tr->data_size,
                                            wflags, self_key);
    } else if (rmode == KHUSH_RMODE_SLICE_RETRIEVER) {
        handle_slice_retriever_reply(uid, wflags, self_key, (int)sidx, req_idx, tr);
    } else if (rmode == KHUSH_RMODE_SLICE_ALL ||
               rmode == KHUSH_RMODE_SLICE_PARTIAL ||
               rmode == KHUSH_RMODE_SLICE_LAUNCHER ||
               rmode == KHUSH_RMODE_SLICE_BOOT) {
        if (handle_slice_init_reply(uid, wflags, self_key, tr, rmode, is_compat) != 0) {
            tid_arm_fallback_budget(tid, 64U);
            if (tr->data_size >= 24ULL)
                sanitize_reply_payload(tr->data_buffer, tr->data_size, wflags, self_key);
        }
    } else if (rmode == KHUSH_RMODE_CHANGED_PKGS || rmode == KHUSH_RMODE_STR16_LIST) {
        if (khush_excise_str16_list(tr->data_buffer, (uint32_t)tr->data_size,
                                    wflags, self_key,
                                    rmode == KHUSH_RMODE_CHANGED_PKGS) != 0) {
            if (tr->data_size >= 24ULL)
                sanitize_reply_payload(tr->data_buffer, tr->data_size, wflags, self_key);
        }
    } else if (rmode == KHUSH_RMODE_GENERIC && tr->data_size >= 24ULL) {
        sanitize_reply_payload(tr->data_buffer, tr->data_size, wflags, self_key);
    }
}

__attribute__((__noinline__))
static uint32_t bcast_try_restore_token(uint32_t uid, uint64_t data_uaddr, const uint8_t *win,
                                        uint32_t pos, uint32_t i, uint32_t chunk, int is_u16)
{
    uint32_t tag_off = is_u16 ? (i + 6U) : (i + 3U);
    if (tag_off + (is_u16 ? 2U : 1U) > chunk) return 0U;
    uint16_t tag = is_u16 ? khush_read_u16(win, tag_off) : (uint16_t)win[tag_off];
    if (tag < (uint16_t)'a' || tag >= (uint16_t)('a' + KHUSH_BCAST_RING_SLOTS)) return 0U;
    uint32_t slot = (uint32_t)(tag - (uint16_t)'a');

    char orig[KHUSH_MAX_PKG_LEN];
    uint32_t len = 0U;
    unsigned long f = khush_os_lock(&g_tid_lock);
    if (g_bcast_ring[slot].used && g_bcast_ring[slot].uid == uid &&
        g_bcast_ring[slot].len >= 4U && g_bcast_ring[slot].len < KHUSH_MAX_PKG_LEN) {
        len = g_bcast_ring[slot].len;
        khush_memcpy(orig, g_bcast_ring[slot].orig, len);
    }
    khush_os_unlock(&g_tid_lock, f);
    if (len == 0U) return 0U;

    uint32_t step = is_u16 ? 2U : 1U;
    if (i + (len + 1U) * step > chunk) return 0U;
    for (uint32_t k = 4U; k < len; k++) {
        uint16_t c = is_u16 ? khush_read_u16(win, i + k * 2U) : (uint16_t)win[i + k];
        if (c != (uint16_t)khush_dummy_char(k)) return 0U;
    }
    uint16_t term = is_u16 ? khush_read_u16(win, i + len * 2U) : (uint16_t)win[i + len];
    if (term != 0U) return 0U;

    if (is_u16) {
        uint16_t u16[KHUSH_MAX_PKG_LEN];
        khush_ascii_to_u16(u16, orig, len);
        if (khush_ro_write_bytes(data_uaddr + pos + i, u16, len * 2U) == 0) {
            __sync_fetch_and_add(&g_khush.stats.exc_restored, 1);
            return len * 2U;
        }
    } else {
        if (khush_ro_write_bytes(data_uaddr + pos + i, orig, len) == 0) {
            __sync_fetch_and_add(&g_khush.stats.exc_restored, 1);
            return len;
        }
    }
    return 0U;
}

__attribute__((__noinline__))
static void restore_bcast_callback_tx(uint32_t uid, const struct khush_binder_tx_data *tr)
{
    if (!tr->data_buffer || tr->data_size < 40ULL || tr->data_size > 65536ULL) return;
    uint32_t dsize = (uint32_t)tr->data_size;
    uint8_t win[256];
    uint32_t hlen = (dsize < 128U) ? dsize : 128U;
    if (khush_os_copy_from_user(win, (const void *)(uintptr_t)tr->data_buffer, hlen) != 0)
        return;

    struct khush_str_ref desc;
    uint32_t arg0_off = 0U;
    static const uint32_t toffs[2] = { 12U, 8U };
    for (int t = 0; t < 2 && arg0_off == 0U; t++) {
        if (khush_parcel_read_str16(win, hlen, toffs[t], &desc) == 0 &&
            (khush_str16_equals_ascii(win, &desc, "android.app.IApplicationThread", 30U) ||
             khush_str16_equals_ascii(win, &desc, "android.content.IIntentReceiver", 31U))) {
            arg0_off = desc.next_offset;
        }
    }
    if (arg0_off == 0U || arg0_off + 8U > dsize) return;

    uint32_t total = (dsize > 1024U) ? 1024U : dsize;
    uint32_t pos = arg0_off;
    while (pos + 8U <= total) {
        uint32_t chunk = total - pos;
        if (chunk > sizeof(win)) chunk = sizeof(win);
        if (khush_os_copy_from_user(win, (const void *)(uintptr_t)(tr->data_buffer + pos), chunk) != 0)
            break;

        for (uint32_t i = 0; i + 4U <= chunk; i++) {
            if (win[i] != (uint8_t)'z') continue;
            if (win[i + 1U] == (uint8_t)'.' && win[i + 2U] == (uint8_t)'k') {
                uint32_t adv = bcast_try_restore_token(uid, tr->data_buffer, win, pos, i, chunk, 0);
                if (adv > 0U) {
                    i += adv - 1U;
                    continue;
                }
            }
            if (i + 8U <= chunk && win[i + 1U] == 0U &&
                win[i + 2U] == (uint8_t)'.' && win[i + 3U] == 0U &&
                win[i + 4U] == (uint8_t)'k' && win[i + 5U] == 0U) {
                uint32_t adv = bcast_try_restore_token(uid, tr->data_buffer, win, pos, i, chunk, 1);
                if (adv > 0U) i += adv - 1U;
            }
        }
        if (pos + chunk >= total) break;
        pos += 64U;
    }
}

__attribute__((__noinline__))
static void inspect_br_replies(uint32_t uid, const struct khush_ioctl_ctx *ctx)
{
    int check_bcast_cb = bcast_ring_has_uid(uid);
    if (!tid_has_pending_reply(ctx->tid) && !check_bcast_cb) return;

    struct khush_binder_write_read bwr;
    if (read_bwr_common(ctx->bwr_uaddr, (int)ctx->is_compat, &bwr) != 0) return;
    if (!bwr.read_buffer || bwr.read_consumed <= ctx->orig_read_consumed) return;

    uint64_t avail = bwr.read_consumed - ctx->orig_read_consumed;
    uint32_t min_tx = ctx->is_compat
                    ? (uint32_t)sizeof(struct khush_binder_tx_data32)
                    : (uint32_t)sizeof(struct khush_binder_tx_data);
    if (avail < 4ULL + (uint64_t)min_tx) return;

    uint32_t total = (avail > KHUSH_READ_BUF_SCAN_MAX) ? KHUSH_READ_BUF_SCAN_MAX : (uint32_t)avail;
    uint64_t urbase = bwr.read_buffer + ctx->orig_read_consumed;

    uint64_t self_key = 0ULL;
    uint32_t wflags = khush_get_watch_info(uid, &self_key);

    uint8_t rbuf[KHUSH_READ_BUF_CHUNK];
    uint32_t buf_base = 0U, buf_len = 0U;
    uint32_t pos = 0U;
    int guard = 0;

    while (pos + 4U <= total && guard++ < KHUSH_MAX_CMDS_PER_IOCTL) {
        if (pos < buf_base || pos + 4U > buf_base + buf_len) {
            uint32_t chunk = total - pos;
            if (chunk > KHUSH_READ_BUF_CHUNK) chunk = KHUSH_READ_BUF_CHUNK;
            if (khush_os_copy_from_user(rbuf, (const void *)(uintptr_t)(urbase + pos), chunk) != 0)
                break;
            buf_base = pos;
            buf_len = chunk;
        }
        uint32_t br_cmd = khush_read_u32(rbuf, pos - buf_base);
        pos += 4U;

        if (KHUSH_IOC_TYPE(br_cmd) != (uint32_t)'r') break;
        uint32_t payload_sz = KHUSH_IOC_SIZE(br_cmd);
        if (payload_sz > total - pos) break;

        struct khush_binder_tx_data tr;
        int is_reply = (!ctx->is_compat && br_cmd == KHUSH_BR_REPLY &&
                        payload_sz == sizeof(struct khush_binder_tx_data)) ||
                       (ctx->is_compat && br_cmd == KHUSH_BR_REPLY32 &&
                        payload_sz == sizeof(struct khush_binder_tx_data32));
        int is_tx_cb = check_bcast_cb &&
                       ((!ctx->is_compat &&
                         ((br_cmd == KHUSH_BR_TRANSACTION &&
                           payload_sz == sizeof(struct khush_binder_tx_data)) ||
                          (br_cmd == KHUSH_BR_TRANSACTION_SEC_CTX &&
                           payload_sz == sizeof(struct khush_binder_tx_data) + 8U))) ||
                        (ctx->is_compat &&
                         ((br_cmd == KHUSH_BR_TRANSACTION32 &&
                           payload_sz == sizeof(struct khush_binder_tx_data32)) ||
                          (br_cmd == KHUSH_BR_TRANSACTION_SEC_CTX32 &&
                           payload_sz == sizeof(struct khush_binder_tx_data32) + 4U))));
        if (is_reply || is_tx_cb) {
            uint32_t need_sz = ctx->is_compat ? (uint32_t)sizeof(struct khush_binder_tx_data32)
                                              : (uint32_t)sizeof(struct khush_binder_tx_data);
            if (pos + need_sz > buf_base + buf_len) {
                uint32_t chunk = total - pos;
                if (chunk > KHUSH_READ_BUF_CHUNK) chunk = KHUSH_READ_BUF_CHUNK;
                if (chunk < need_sz ||
                    khush_os_copy_from_user(rbuf, (const void *)(uintptr_t)(urbase + pos), chunk) != 0)
                    break;
                buf_base = pos;
                buf_len = chunk;
            }
            if (!ctx->is_compat) {
                khush_memcpy(&tr, rbuf + (pos - buf_base), sizeof(tr));
            } else {
                struct khush_binder_tx_data32 t32;
                khush_memcpy(&t32, rbuf + (pos - buf_base), sizeof(t32));
                khush_bzero(&tr, sizeof(tr));
                tr.target       = t32.target;
                tr.cookie       = t32.cookie;
                tr.code         = t32.code;
                tr.flags        = t32.flags;
                tr.sender_pid   = t32.sender_pid;
                tr.sender_euid  = t32.sender_euid;
                tr.data_size    = t32.data_size;
                tr.offsets_size = t32.offsets_size;
                tr.data_buffer  = t32.data_buffer;
                tr.data_offsets = t32.data_offsets;
            }
            if (is_reply && tr.data_buffer && tr.data_size >= 4ULL) {
                dispatch_single_br_reply(uid, wflags, self_key, ctx->tid, (int)ctx->is_compat, &tr);
            } else if (is_tx_cb && tr.data_buffer && tr.data_size >= 40ULL) {
                restore_bcast_callback_tx(uid, &tr);
            }
        }
        pos += payload_sz;
    }
}

static int rust_restore_reserve_locked(uint32_t uid, uint32_t tid, struct khush_patch_slot **slot_out)
{
    int idx = tid_slot_get_or_alloc_locked(tid, uid);
    struct khush_tid_slot *s = &g_tid_slots[idx];
    int ps = (int)s->patch_slot;
    if (ps >= 0 && ps < KHUSH_PATCH_POOL_SLOTS && g_patch_pool[ps].in_use &&
        g_patch_pool[ps].tid == tid && g_patch_pool[ps].user_restore) {
        if (g_patch_pool[ps].patch_count >= KHUSH_MAX_KBUF_PATCHES) return -1;
        g_patch_pool[ps].gen = ++g_pool_gen;
        *slot_out = &g_patch_pool[ps];
        return ps;
    }
    ps = patch_slot_alloc_locked(s, tid);
    if (ps < 0) return -1;
    g_patch_pool[ps].user_restore = 1;
    g_patch_pool[ps].user_buf = 0ULL;
    g_patch_pool[ps].patch_count = 0;
    *slot_out = &g_patch_pool[ps];
    return ps;
}

__attribute__((__noinline__))
static int rust_binder_patch_uaddr(uint32_t uid, uint32_t tid, uint64_t uaddr,
                                   const void *patch_data, uint16_t len)
{
    if (!uaddr || len == 0U || len > KHUSH_KBUF_PATCH_MAX_LEN) return 0;

    /* Verify slot capacity before mutating userspace memory so we always restore cleanly. */
    int has_room = 0;
    unsigned long f = khush_os_lock(&g_tid_lock);
    int idx = tid_slot_find_locked(tid);
    if (idx >= 0) {
        int ps = (int)g_tid_slots[idx].patch_slot;
        if (ps >= 0 && ps < KHUSH_PATCH_POOL_SLOTS && g_patch_pool[ps].in_use &&
            g_patch_pool[ps].tid == tid && g_patch_pool[ps].user_restore) {
            has_room = (g_patch_pool[ps].patch_count < KHUSH_MAX_KBUF_PATCHES);
        } else {
            has_room = 1;
        }
    } else {
        has_room = 1;
    }
    khush_os_unlock(&g_tid_lock, f);
    if (!has_room) return 0;

    uint8_t orig[KHUSH_KBUF_PATCH_MAX_LEN];
    if (khush_os_copy_from_user(orig, (const void *)(uintptr_t)uaddr, len) != 0)
        return 0;
    if (khush_os_copy_to_user((void *)(uintptr_t)uaddr, patch_data, len) != 0)
        return 0;

    int saved = 0;
    f = khush_os_lock(&g_tid_lock);
    struct khush_patch_slot *slot = NULL;
    if (rust_restore_reserve_locked(uid, tid, &slot) >= 0 && slot) {
        uint8_t k = slot->patch_count++;
        slot->restore_uaddrs[k] = uaddr;
        slot->patches[k].off = 0U;
        slot->patches[k].len = len;
        khush_memcpy(slot->patches[k].data, orig, len);
        saved = 1;
    }
    khush_os_unlock(&g_tid_lock, f);
    if (!saved) {
        (void)khush_os_copy_to_user((void *)(uintptr_t)uaddr, orig, len);
        return 0;
    }
    return 1;
}

__attribute__((__noinline__))
static int rust_binder_apply_edit(uint32_t uid, uint32_t tid, uint64_t data_uaddr,
                                  const struct tx_plan_edit *ed)
{
    uint32_t poff = 0U;
    uint8_t pdata[KHUSH_KBUF_PATCH_MAX_LEN];
    uint16_t plen = materialize_plan_edit(ed, pdata, &poff);
    if (plen == 0U) return 0;
    return rust_binder_patch_uaddr(uid, tid, data_uaddr + poff, pdata, plen);
}

__attribute__((__noinline__))
static int rust_binder_handle_tx(uint32_t uid, uint32_t tid, uint32_t wflags, uint64_t self_key,
                                 const struct khush_binder_tx_data *tr, uint64_t tr_uaddr,
                                 int is_compat)
{
    struct tx_plan pl;
    plan_single_tx(uid, tr, wflags, self_key, &pl);

    if (pl.dead_target) {
        KHUSH_TRACE(KHUSH_TEV_BINDER, KHUSH_TACT_HIDE, uid, tr->code, 1U, "dead_target", 11U);
        uint64_t dead = 0x7FFFFFFFULL;
        return rust_binder_patch_uaddr(uid, tid, tr_uaddr, &dead, is_compat ? 4U : 8U);
    }

    int is_oneway = (tr->flags & 0x01U) != 0U;
    if (pl.patch_count == 0 && (is_oneway || (pl.reply_mode == KHUSH_RMODE_NONE && !pl.exc_fix.active)))
        return 0;

    KHUSH_TRACE(KHUSH_TEV_BINDER, KHUSH_TACT_HIDE, uid, tr->code,
                ((uint32_t)pl.patch_count << 8) | (uint32_t)pl.reply_mode, NULL, 0U);

    int mutated = 0;
    if (pl.patch_count > 0 && tr->data_buffer) {
        for (uint8_t k = 0; k < pl.patch_count && k < KHUSH_MAX_KBUF_PATCHES; k++) {
            if (rust_binder_apply_edit(uid, tid, tr->data_buffer, &pl.edits[k]))
                mutated = 1;
        }
    }

    if (!is_oneway) {
        unsigned long f = khush_os_lock(&g_tid_lock);
        int idx = tid_slot_get_or_alloc_locked(tid, uid);
        struct khush_tid_slot *s = &g_tid_slots[idx];
        tid_reply_push_locked(s, pl.reply_mode, pl.slice_sess, pl.req_idx, &pl.exc_fix);
        if (pl.bulk_budget > 0U && s->bulk_budget < pl.bulk_budget) s->bulk_budget = pl.bulk_budget;
        khush_os_unlock(&g_tid_lock, f);
    }
    return mutated;
}

__attribute__((__noinline__))
static void rust_binder_restore_writes(uint32_t tid)
{
    if (tid == 0U || !khush_has_armed_patches()) return;
    for (uint8_t step = 0; step < KHUSH_MAX_KBUF_PATCHES; step++) {
        uint64_t uaddr = 0ULL;
        uint16_t plen = 0U;
        uint8_t orig[KHUSH_KBUF_PATCH_MAX_LEN];
        int found = 0;

        unsigned long f = khush_os_lock(&g_tid_lock);
        int idx = tid_slot_find_locked(tid);
        if (idx >= 0) {
            int ps = (int)g_tid_slots[idx].patch_slot;
            if (ps >= 0 && ps < KHUSH_PATCH_POOL_SLOTS && g_patch_pool[ps].in_use &&
                g_patch_pool[ps].user_restore && g_patch_pool[ps].patch_count > 0) {
                struct khush_patch_slot *slot = &g_patch_pool[ps];
                uint8_t last = (uint8_t)(slot->patch_count - 1U);
                const struct khush_kbuf_patch *p = &slot->patches[last];
                uint64_t dst = slot->restore_uaddrs[last];
                if (dst && p->len > 0U && p->len <= KHUSH_KBUF_PATCH_MAX_LEN) {
                    uaddr = dst;
                    plen = p->len;
                    khush_memcpy(orig, p->data, plen);
                    found = 1;
                }
                slot->patch_count = last;
                if (slot->patch_count == 0) patch_slot_release_locked(&g_tid_slots[idx]);
            }
        }
        khush_os_unlock(&g_tid_lock, f);

        if (!found) break;
        (void)khush_os_copy_to_user((void *)(uintptr_t)uaddr, orig, plen);
    }
}

__attribute__((__noinline__))
static int rust_binder_process_writes(uint32_t uid, uint32_t tid, uint32_t wflags, uint64_t self_key,
                                      const struct khush_binder_write_read *bwr, int is_compat)
{
    if (!bwr->write_buffer || bwr->write_size <= bwr->write_consumed) return 0;
    uint64_t avail = bwr->write_size - bwr->write_consumed;
    uint32_t total = (avail > KHUSH_READ_BUF_SCAN_MAX) ? KHUSH_READ_BUF_SCAN_MAX : (uint32_t)avail;
    if (total < 4U) return 0;

    uint64_t uwbase = bwr->write_buffer + bwr->write_consumed;
    uint8_t wbuf[KHUSH_READ_BUF_CHUNK];
    uint32_t buf_base = 0U, buf_len = 0U;
    int mutated = 0;
    uint32_t pos = 0U;
    int guard = 0;

    while (pos + 4U <= total && guard++ < KHUSH_MAX_CMDS_PER_IOCTL) {
        if (pos < buf_base || pos + 4U > buf_base + buf_len) {
            uint32_t chunk = total - pos;
            if (chunk > KHUSH_READ_BUF_CHUNK) chunk = KHUSH_READ_BUF_CHUNK;
            if (khush_os_copy_from_user(wbuf, (const void *)(uintptr_t)(uwbase + pos), chunk) != 0)
                break;
            buf_base = pos;
            buf_len = chunk;
        }
        uint32_t bc_cmd = khush_read_u32(wbuf, pos - buf_base);
        pos += 4U;
        if (KHUSH_IOC_TYPE(bc_cmd) != (uint32_t)'c') break;
        uint32_t payload_sz = KHUSH_IOC_SIZE(bc_cmd);
        if (payload_sz > total - pos) break;

        struct khush_binder_tx_data tr;
        int is_tx = 0;
        uint32_t need_sz = is_compat ? (uint32_t)sizeof(struct khush_binder_tx_data32)
                                     : (uint32_t)sizeof(struct khush_binder_tx_data);
        if ((!is_compat &&
             ((bc_cmd == KHUSH_BC_TRANSACTION && payload_sz == sizeof(struct khush_binder_tx_data)) ||
              (bc_cmd == KHUSH_BC_TRANSACTION_SG && payload_sz >= sizeof(struct khush_binder_tx_data)))) ||
            (is_compat &&
             ((bc_cmd == KHUSH_BC_TRANSACTION32 && payload_sz == sizeof(struct khush_binder_tx_data32)) ||
              (bc_cmd == KHUSH_BC_TRANSACTION_SG32 && payload_sz >= sizeof(struct khush_binder_tx_data32))))) {
            if (pos + need_sz > buf_base + buf_len) {
                uint32_t chunk = total - pos;
                if (chunk > KHUSH_READ_BUF_CHUNK) chunk = KHUSH_READ_BUF_CHUNK;
                if (chunk < need_sz ||
                    khush_os_copy_from_user(wbuf, (const void *)(uintptr_t)(uwbase + pos), chunk) != 0)
                    break;
                buf_base = pos;
                buf_len = chunk;
            }
            if (!is_compat) {
                khush_memcpy(&tr, wbuf + (pos - buf_base), sizeof(tr));
            } else {
                struct khush_binder_tx_data32 t32;
                khush_memcpy(&t32, wbuf + (pos - buf_base), sizeof(t32));
                khush_bzero(&tr, sizeof(tr));
                tr.target       = t32.target;
                tr.cookie       = t32.cookie;
                tr.code         = t32.code;
                tr.flags        = t32.flags;
                tr.sender_pid   = t32.sender_pid;
                tr.sender_euid  = t32.sender_euid;
                tr.data_size    = t32.data_size;
                tr.offsets_size = t32.offsets_size;
                tr.data_buffer  = t32.data_buffer;
                tr.data_offsets = t32.data_offsets;
            }
            is_tx = 1;
        }

        if (is_tx) {
            if (rust_binder_handle_tx(uid, tid, wflags, self_key, &tr, uwbase + pos, is_compat))
                mutated = 1;
        }
        pos += payload_sz;
    }
    return mutated;
}

int khush_binder_on_ioctl_enter_ex(uint32_t uid, uint32_t tid, const void *bwr_uaddr,
                                   int is_compat, int is_rust, struct khush_ioctl_ctx *ctx)
{
    khush_bzero(ctx, sizeof(*ctx));
    ctx->tid = tid;
    ctx->is_compat = is_compat ? 1U : 0U;
    ctx->is_rust = is_rust ? 1U : 0U;
    if (__builtin_expect(!khush_gate_open(KHUSH_GATE_BINDER), 1)) return 0;

    uint64_t self_key = 0ULL;
    uint32_t wflags = khush_get_watch_info(uid, &self_key);
    if ((wflags & KHUSH_FLAG_BINDER) == 0 || !bwr_uaddr || tid == 0U) return 0;

    struct khush_binder_write_read bwr;
    if (read_bwr_common(bwr_uaddr, is_compat, &bwr) != 0) return 0;

    int rust_mut = 0;
    if (is_rust && bwr.write_size > bwr.write_consumed)
        rust_mut = rust_binder_process_writes(uid, tid, wflags, self_key, &bwr, is_compat);

    int need_read = (bwr.read_buffer != 0ULL && bwr.read_size > bwr.read_consumed) &&
                    ((!is_rust && bwr.write_size > bwr.write_consumed) ||
                     tid_has_pending_reply(tid) || bcast_ring_has_uid(uid));
    if (!rust_mut && !need_read) return 0;

    ctx->bwr_uaddr = bwr_uaddr;
    ctx->orig_read_consumed = bwr.read_consumed;
    return 1;
}

int khush_binder_on_ioctl_enter(uint32_t uid, uint32_t tid, const void *bwr_uaddr,
                                int is_compat, struct khush_ioctl_ctx *ctx)
{
    return khush_binder_on_ioctl_enter_ex(uid, tid, bwr_uaddr, is_compat, 0, ctx);
}

void khush_binder_on_ioctl_exit(uint32_t uid, const struct khush_ioctl_ctx *ctx)
{
    if (!ctx || ctx->tid == 0U) return;
    if (ctx->is_rust) rust_binder_restore_writes(ctx->tid);
    if (!ctx->bwr_uaddr) return;
    inspect_br_replies(uid, ctx);
}
