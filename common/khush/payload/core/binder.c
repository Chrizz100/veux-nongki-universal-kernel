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

#define KHUSH_READ_BUF_MAX       512U
#define KHUSH_MAX_CMDS_PER_IOCTL 32
#define KHUSH_REPLY_SCAN_MAX     (256U * 1024U)
#define KHUSH_REPLY_WIN_SIZE     512U

struct tx_plan {
    uint8_t  patch_count;
    uint8_t  reply_mode;
    int8_t   slice_sess;
    uint8_t  dead_target;
    uint32_t req_idx;
    uint32_t bulk_budget;
    struct khush_exc_fix    exc_fix;
    struct khush_kbuf_patch patches[KHUSH_MAX_KBUF_PATCHES];
};

void khush_binder_state_init(void)
{
    khush_bzero(&g_tid_lock, sizeof(g_tid_lock));
    khush_bzero(g_tid_slots, sizeof(g_tid_slots));
    khush_bzero(g_patch_pool, sizeof(g_patch_pool));
    khush_bzero(g_exc_pool, sizeof(g_exc_pool));
    for (int i = 0; i < KHUSH_TID_SLOTS; i++) {
        g_tid_slots[i].patch_slot = -1;
        g_tid_slots[i].exc_slot = -1;
        g_tid_slots[i].pending_sidx = -1;
    }
    g_tid_gen = 0;
    khush_bzero(&g_slice_lock, sizeof(g_slice_lock));
    khush_bzero(g_slice_sess, sizeof(g_slice_sess));
    g_slice_gen = 0;
    __atomic_store_n(&g_khush.armed_patch_count, 0, __ATOMIC_RELEASE);
}

static int plan_add_patch(struct tx_plan *pl, uint32_t off, const void *data, uint32_t len)
{
    if (!pl || !data || len == 0 || (off & 3U) != 0 || (len & 3U) != 0) return -1;
    if (len > KHUSH_KBUF_PATCH_MAX_LEN || pl->patch_count >= KHUSH_MAX_KBUF_PATCHES) return -1;
    struct khush_kbuf_patch *p = &pl->patches[pl->patch_count++];
    p->off = off;
    p->len = (uint16_t)len;
    khush_memcpy(p->data, data, len);
    return 0;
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

static void plan_emit_str_patch(struct tx_plan *pl, uint32_t data_off, const void *orig,
                                uint32_t count, int is_u16, uint64_t *stat_counter)
{
    uint32_t aligned = is_u16 ? khush_align4((count + 1U) * 2U) : khush_align4(count + 1U);
    if (aligned > KHUSH_KBUF_PATCH_MAX_LEN) return;

    uint8_t buf[KHUSH_KBUF_PATCH_MAX_LEN];
    khush_bzero(buf, aligned);
    if (is_u16) khush_fill_dummy_utf16((uint16_t *)buf, count);
    else        khush_fill_dummy_utf8(buf, count);
    if (plan_add_patch(pl, data_off, buf, aligned) == 0) {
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

static void plan_patch_uid(struct tx_plan *pl, uint32_t caller_uid, uint32_t wflags,
                           const uint8_t *pbuf, uint32_t uid_off, uint32_t scan_len)
{
    if (uid_off + 4U > scan_len) return;
    uint32_t uid = khush_read_u32(pbuf, uid_off);
    if (!khush_is_uid_hidden_for(caller_uid, wflags, uid)) return;

    uint32_t dummy = khush_same_user_dummy_uid(uid);
    if (plan_add_patch(pl, uid_off, &dummy, 4U) == 0) {
        plan_record_exc_uid(pl, uid, dummy);
        if (pl->reply_mode == KHUSH_RMODE_NONE) pl->reply_mode = KHUSH_RMODE_EXC_RESTORE;
        __sync_fetch_and_add(&g_khush.stats.uid_rewritten, 1);
    }
}

/* Broadcast/ContentProvider raw parcel match: check only hidden[] + iso_pool[] (never default-deny actions). */
static int broadcast_matches_known_u8(uint32_t wflags, uint64_t self_key,
                                      const uint8_t *u8, uint32_t len)
{
    if (khush_is_hidden_utf8(u8, len)) return 1;
    if ((wflags & KHUSH_FLAG_ALLOWLIST) == 0U) return 0;
    uint64_t key = khush_pkg_key_u8(u8, len);
    if (key == 0ULL || (self_key != 0ULL && key == self_key)) return 0;
    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_policy_bank *b = &g_khush.banks[bidx];
    int hit = (!khush_allow_contains_key(b, key) && khush_iso_pool_contains_key(b, key));
    khush_policy_bank_release(bidx);
    return hit;
}

static void plan_patch_broadcast(struct tx_plan *pl, uint32_t wflags, uint64_t self_key,
                                 const uint8_t *pbuf, uint32_t start_off, uint32_t scan_len)
{
    for (uint32_t off = start_off; off + 8U <= scan_len && pl->patch_count < KHUSH_MAX_KBUF_PATCHES; off += 4U) {
        uint32_t len = khush_read_u32(pbuf, off);
        if (len < 3U || len >= KHUSH_MAX_PKG_LEN) continue;

        uint32_t u8_end = off + 4U + khush_align4(len + 1U);
        if (u8_end <= scan_len && pbuf[off + 4U + len] == 0 &&
            broadcast_matches_known_u8(wflags, self_key, pbuf + off + 4U, len)) {
            plan_emit_str_patch(pl, off + 4U, pbuf + off + 4U, len, 0, &g_khush.stats.intent_rewritten);
            off = u8_end - 4U;
            continue;
        }

        uint32_t u16_end = off + 4U + khush_align4((len + 1U) * 2U);
        if (u16_end <= scan_len && khush_read_u16(pbuf, off + 4U + len * 2U) == 0 &&
            khush_is_authority_hidden_for_u16(wflags, self_key, (const uint16_t *)(pbuf + off + 4U), len)) {
            plan_emit_str_patch(pl, off + 4U, pbuf + off + 4U, len, 1, &g_khush.stats.intent_rewritten);
            off = u16_end - 4U;
        }
    }
}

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
        if (batch > 48U) batch = 48U;
        uint32_t uids[48];
        uint32_t byte_off = arg0_off + 4U + pos * 4U;
        if (khush_os_copy_from_user(uids, (const void *)(uintptr_t)(data_base + byte_off),
                                    batch * 4U) != 0)
            break;
        int changed = 0;
        for (uint32_t i = 0; i < batch; i++) {
            if (khush_is_uid_hidden_for(caller_uid, wflags, uids[i])) {
                uint32_t orig = uids[i];
                uids[i] = khush_same_user_dummy_uid(orig);
                plan_record_exc_uid(pl, orig, uids[i]);
                changed = 1;
            }
        }
        if (changed && plan_add_patch(pl, byte_off, uids, batch * 4U) == 0) {
            __sync_fetch_and_add(&g_khush.stats.uid_rewritten, 1);
        }
        pos += batch;
    }
}

static void plan_patch_str16_array(struct tx_plan *pl, uint32_t wflags, uint64_t self_key,
                                   uint64_t data_base, uint32_t data_size, uint32_t arg0_off)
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
                if (i <= 0xFFFFU && pl->exc_fix.arr_count < KHUSH_MAX_STR16_FIXES &&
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
static void plan_handle_intent(uint32_t uid, uint32_t wflags, uint64_t self_key,
                               uint8_t kind, uint64_t data_base,
                               uint32_t dsize, uint32_t arg0_off, struct tx_plan *pl)
{
    struct khush_intent_targets tgt;
    if (khush_parcel_parse_intent_user_ex(data_base, dsize, arg0_off,
                                          g_khush.intent_ext_flags,
                                          g_khush.intent_uri_flat, &tgt) != 0)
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
static void plan_single_tx(uint32_t uid, const struct khush_binder_tx_data *tr,
                           uint32_t wflags, uint64_t self_key, struct tx_plan *pl)
{
    khush_bzero(pl, sizeof(*pl));
    pl->slice_sess = -1;

    if (tr->code == 1U && tr->data_size == 4ULL && tr->data_buffer) {
        struct khush_slice_sess ss;
        int sidx = slice_sess_find(uid, (uint32_t)tr->target, &ss);
        if (sidx >= 0) {
            uint32_t client_i = 0;
            if (khush_os_copy_from_user(&client_i, (const void *)(uintptr_t)tr->data_buffer, 4U) == 0) {
                if (client_i >= ss.orig_N || ss.excised >= ss.orig_N - client_i) {
                    pl->dead_target = 1;
                    khush_arm_log_suppress(uid);
                    slice_sess_free(sidx);
                    return;
                }
                uint32_t server_i = client_i + ss.excised;
                if (ss.excised > 0) (void)plan_add_patch(pl, 0U, &server_i, 4U);
                pl->reply_mode = KHUSH_RMODE_SLICE_RETRIEVER;
                pl->slice_sess = (int8_t)sidx;
                pl->req_idx = client_i;
            }
            return;
        }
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
        plan_patch_pbuf_str16(pl, wflags, self_key, pbuf, scan_len, a0.next_offset, 0);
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
        } else if (rc == 1) {
            pl->reply_mode = KHUSH_RMODE_GENERIC;
            pl->bulk_budget = 64U;
        }
        return;
    }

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
        plan_patch_pbuf_str16(pl, wflags, self_key, pbuf, scan_len, a0.next_offset, 0);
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
        plan_patch_broadcast(pl, wflags, self_key, pbuf, arg0_off, scan_len);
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
        plan_patch_uid(pl, uid, wflags, pbuf, arg0_off, scan_len);
        plan_patch_uid(pl, uid, wflags, pbuf, arg0_off + 4U, scan_len);
        if (!plan_patch_pbuf_str16(pl, wflags, self_key, pbuf, scan_len, arg0_off + 4U, 0))
            (void)plan_patch_pbuf_str16(pl, wflags, self_key, pbuf, scan_len, arg0_off + 8U, 0);
        return;

    case KHUSH_TX_KIND_UID_ARRAY:
        plan_patch_uid_array(pl, uid, wflags, tr->data_buffer, dsize, arg0_off);
        return;

    case KHUSH_TX_KIND_STR16_ARRAY:
        plan_patch_str16_array(pl, wflags, self_key, tr->data_buffer, dsize, arg0_off);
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
            if (clean_f != flags_val && plan_add_patch(pl, arg0_off, &clean_f, 8U) == 0)
                __sync_fetch_and_add(&g_khush.stats.bulk_stripped, 1);
        } else if (rem >= 8U && arg0_off + 4U <= scan_len) {
            uint32_t orig_f = (uint32_t)flags_val;
            uint32_t clean_f = orig_f & ~(uint32_t)PM_STRIP_MASK;
            if (clean_f != orig_f && plan_add_patch(pl, arg0_off, &clean_f, 4U) == 0)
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
            p->patch_count = pl.patch_count;
            p->tx_data_size = (tr->data_size > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (uint32_t)tr->data_size;
            p->user_buf = 0ULL;
            p->user_restore = 0;
            for (uint8_t i = 0; i < pl.patch_count; i++) {
                khush_memcpy(&p->patches[i], &pl.patches[i], sizeof(pl.patches[i]));
            }
        }
    } else {
        patch_slot_release_locked(s);
    }

    if (!is_oneway) {
        if (pl.reply_mode != KHUSH_RMODE_NONE) {
            s->pending_rmode = pl.reply_mode;
            s->pending_sidx = pl.slice_sess;
            s->pending_req_idx = pl.req_idx;
        }
        if (pl.bulk_budget > 0) s->bulk_budget = pl.bulk_budget;
        if (pl.exc_fix.active) exc_slot_store_locked(s, &pl.exc_fix);
        else                   exc_slot_release_locked(s);
    }
    khush_os_unlock(&g_tid_lock, f);
    return 1;
}

int khush_binder_tid_has_patches(uint32_t tid)
{
    if (__builtin_expect(!khush_has_armed_patches(), 1)) return 0;
    if (tid == 0U || !g_khush.enabled) return 0;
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
                g_patch_pool[ps].patch_count > 0 &&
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
static void sanitize_reply_payload(uint64_t data_uaddr, uint64_t data_size,
                                   uint32_t wflags, uint64_t self_key)
{
    int is_iso = (wflags & KHUSH_FLAG_ALLOWLIST) != 0U;
    if (!data_uaddr || data_size < 16ULL) return;
    if (!is_iso && g_khush.hidden_count == 0) return;
    if (is_iso && g_khush.hidden_count == 0 && g_khush.iso_pkg_count == 0) return;

    uint32_t total = (data_size > KHUSH_REPLY_SCAN_MAX) ? KHUSH_REPLY_SCAN_MAX : (uint32_t)data_size;
    uint8_t win[KHUSH_REPLY_WIN_SIZE];
    uint32_t pos = 0;

    while (pos < total) {
        uint32_t chunk = total - pos;
        if (chunk > KHUSH_REPLY_WIN_SIZE) chunk = KHUSH_REPLY_WIN_SIZE;
        if (khush_os_copy_from_user(win, (const void *)(uintptr_t)(data_uaddr + pos), chunk) != 0)
            break;

        int has_more = (pos + chunk < total);
        struct reply_hit hits[24];
        int nhits = 0;

        uint32_t bidx = khush_policy_bank_acquire();
        const struct khush_policy_bank *bk = &g_khush.banks[bidx];
        int scan_iso = is_iso && (bk->iso_pool_used > 0U);

        for (uint32_t i = 0; i + 4U <= chunk && nhits < 24 && (bk->hidden_count > 0 || scan_iso); i++) {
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
            void *pa = (void *)(uintptr_t)(data_uaddr + pos + hits[k].off);
            if (hits[k].kind == 0) {
                uint8_t rep[KHUSH_MAX_PKG_LEN];
                khush_fill_dummy_utf8(rep, hits[k].count);
                if (khush_os_write_ro_user(pa, win + hits[k].off, rep, hits[k].count) == 0)
                    __sync_fetch_and_add(&g_khush.stats.reply_hushed, 1);
            } else {
                uint16_t rep[KHUSH_MAX_PKG_LEN];
                khush_fill_dummy_utf16(rep, hits[k].count);
                if (khush_os_write_ro_user(pa, win + hits[k].off, rep,
                                           (size_t)hits[k].count * 2U) == 0)
                    __sync_fetch_and_add(&g_khush.stats.reply_hushed, 1);
            }
        }

        if (!has_more) break;
        pos += (KHUSH_REPLY_WIN_SIZE - (KHUSH_MAX_PKG_LEN * 2U));
    }
}

__attribute__((__noinline__))
static int handle_slice_init_reply(uint32_t uid, uint32_t wflags, uint64_t self_key,
                                   const struct khush_binder_tx_data *tr, uint8_t rmode)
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

    static const struct { const char *cls; uint32_t len; int kind; } slice_types[3] = {
        { "android.content.pm.ApplicationInfo", 34U, KHUSH_SLICE_APPINFO },
        { "android.content.pm.PackageInfo",     30U, KHUSH_SLICE_PKGINFO },
        { "android.content.pm.ResolveInfo",     30U, KHUSH_SLICE_RESOLVEINFO },
    };
    int slice_kind = 0;
    for (int i = 0; i < 3; i++) {
        if (khush_str16_equals_ascii(hdr, &creator, slice_types[i].cls, slice_types[i].len)) {
            slice_kind = slice_types[i].kind;
            break;
        }
    }
    if (slice_kind == 0) return -1;

    uint32_t items_start = base_off + creator.next_offset;
    int has_retriever = (tr->offsets_size >= 8ULL && tr->data_offsets != 0ULL);
    uint32_t items_end = (uint32_t)tr->data_size;
    uint64_t ret_off = 0;
    uint32_t trailer_len = 0;
    uint8_t trailer[64];
    uint32_t retriever_handle = 0;

    if (has_retriever) {
        if (khush_os_copy_from_user(&ret_off, (const void *)(uintptr_t)tr->data_offsets, 8U) != 0)
            return -1;
        if (ret_off < (uint64_t)items_start + 4ULL || ret_off > tr->data_size ||
            tr->data_size - ret_off < sizeof(struct khush_flat_binder_obj))
            return -1;
        trailer_len = (uint32_t)(tr->data_size - ret_off);
        if (trailer_len > sizeof(trailer)) return -1;
        uint32_t zero_mark = 1;
        if (khush_os_copy_from_user(&zero_mark, (const void *)(uintptr_t)(tr->data_buffer + ret_off - 4ULL), 4U) != 0 ||
            zero_mark != 0U)
            return -1;
        if (khush_os_copy_from_user(trailer, (const void *)(uintptr_t)(tr->data_buffer + ret_off), trailer_len) != 0)
            return -1;
        struct khush_flat_binder_obj fbo;
        khush_memcpy(&fbo, trailer, sizeof(fbo));
        retriever_handle = fbo.handle;
        items_end = (uint32_t)(ret_off - 4ULL);
    }

    uint32_t new_end = items_end;
    uint32_t survived = 0;
    uint32_t removed = 0;
    if (khush_excise_slice_range(tr->data_buffer, items_start, items_end, slice_kind,
                                 wflags, self_key, &new_end, &survived, &removed) != 0)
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
        if (khush_ro_write_u32(tr->data_buffer + new_end, 0U) != 0 ||
            khush_ro_write_bytes(tr->data_buffer + new_ret_off, trailer, trailer_len) != 0 ||
            khush_ro_write_u64(tr->data_offsets, new_ret_off) != 0)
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
        } else if (rmode == KHUSH_RMODE_SLICE_LAUNCHER && slice_kind == KHUSH_SLICE_RESOLVEINFO) {
            expected_hidden = is_iso ? bk->iso_launcher_hidden : bk->launcher_hidden;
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

    uint32_t end_off = dsize;
    uint32_t new_end = end_off;
    uint32_t survived = 0;
    uint32_t removed = 0;

    if (khush_excise_slice_range(tr->data_buffer, start_off, end_off, ss.slice_kind,
                                 wflags, self_key, &new_end, &survived, &removed) != 0) {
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

    if (survived >= ss.client_N || req_idx >= ss.client_N - survived ||
        (ss.excised <= ss.orig_N && survived <= ss.orig_N - ss.excised &&
         req_idx >= (ss.orig_N - ss.excised) - survived)) {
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
        int has_exc = (s->exc_slot >= 0 && s->exc_slot < KHUSH_EXC_POOL_SLOTS &&
                       g_exc_pool[s->exc_slot].active);
        pending = (s->pending_rmode != KHUSH_RMODE_NONE || has_exc || s->bulk_budget > 0);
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
        *rmode_out = s->pending_rmode;
        *sidx_out = s->pending_sidx;
        *req_idx_out = s->pending_req_idx;
        int es = (int)s->exc_slot;
        if (es >= 0 && es < KHUSH_EXC_POOL_SLOTS && g_exc_pool[es].active) {
            khush_memcpy(ef_out, &g_exc_pool[es], sizeof(*ef_out));
        }
        exc_slot_release_locked(s);
        s->pending_rmode = KHUSH_RMODE_NONE;
        s->pending_sidx = -1;
        s->pending_req_idx = 0;
        if (*rmode_out == KHUSH_RMODE_NONE && s->bulk_budget > 0) {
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

static void inspect_br_replies(uint32_t uid, const struct khush_ioctl_ctx *ctx)
{
    struct khush_binder_write_read bwr;
    if (read_bwr_common(ctx->bwr_uaddr, (int)ctx->is_compat, &bwr) != 0) return;
    if (!bwr.read_buffer || bwr.read_consumed <= ctx->orig_read_consumed) return;

    uint64_t avail = bwr.read_consumed - ctx->orig_read_consumed;
    uint32_t min_tx = ctx->is_compat
                    ? (uint32_t)sizeof(struct khush_binder_tx_data32)
                    : (uint32_t)sizeof(struct khush_binder_tx_data);
    if (avail < 4ULL + (uint64_t)min_tx) return;

    uint32_t copy_len = (avail > KHUSH_READ_BUF_MAX) ? KHUSH_READ_BUF_MAX : (uint32_t)avail;
    uint8_t rbuf[KHUSH_READ_BUF_MAX];
    const void *urbuf = (const void *)(uintptr_t)(bwr.read_buffer + ctx->orig_read_consumed);
    if (khush_os_copy_from_user(rbuf, urbuf, copy_len) != 0) return;

    uint64_t self_key = 0ULL;
    uint32_t wflags = khush_get_watch_info(uid, &self_key);

    uint32_t pos = 0;
    int guard = 0;
    while (pos + 4U <= copy_len && guard++ < KHUSH_MAX_CMDS_PER_IOCTL) {
        uint32_t br_cmd = khush_read_u32(rbuf, pos);
        pos += 4U;

        if (KHUSH_IOC_TYPE(br_cmd) != (uint32_t)'r') break;
        uint32_t payload_sz = KHUSH_IOC_SIZE(br_cmd);
        if (pos + payload_sz > copy_len) break;

        struct khush_binder_tx_data tr;
        int is_reply = 0;
        if (!ctx->is_compat && br_cmd == KHUSH_BR_REPLY && payload_sz == sizeof(struct khush_binder_tx_data)) {
            khush_memcpy(&tr, rbuf + pos, sizeof(tr));
            is_reply = 1;
        } else if (ctx->is_compat && br_cmd == KHUSH_BR_REPLY32 && payload_sz == sizeof(struct khush_binder_tx_data32)) {
            struct khush_binder_tx_data32 t32;
            khush_memcpy(&t32, rbuf + pos, sizeof(t32));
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
            is_reply = 1;
        }

        if (is_reply && tr.data_buffer && tr.data_size >= 4ULL) {
            uint8_t rmode = KHUSH_RMODE_NONE;
            int8_t sidx = -1;
            uint32_t req_idx = 0;
            struct khush_exc_fix ef;
            tid_take_reply_state(ctx->tid, &rmode, &sidx, &req_idx, &ef);
            if (rmode == KHUSH_RMODE_NONE && !ef.active) {
                pos += payload_sz;
                continue;
            }

            if (rmode == KHUSH_RMODE_STR16_RESTORE && ef.active) {
                (void)khush_restore_str16_array_reply(tr.data_buffer, (uint32_t)tr.data_size, &ef);
            } else if (ef.active) {
                (void)khush_restore_exception_reply(tr.data_buffer, (uint32_t)tr.data_size, &ef);
            }

            if (rmode == KHUSH_RMODE_SINGLE_RESOLVE) {
                (void)khush_null_single_resolveinfo(tr.data_buffer, (uint32_t)tr.data_size,
                                                    wflags, self_key);
            } else if (rmode == KHUSH_RMODE_SLICE_RETRIEVER) {
                handle_slice_retriever_reply(uid, wflags, self_key, (int)sidx, req_idx, &tr);
            } else if (rmode == KHUSH_RMODE_SLICE_ALL ||
                       rmode == KHUSH_RMODE_SLICE_PARTIAL ||
                       rmode == KHUSH_RMODE_SLICE_LAUNCHER ||
                       rmode == KHUSH_RMODE_SLICE_BOOT) {
                if (handle_slice_init_reply(uid, wflags, self_key, &tr, rmode) != 0) {
                    tid_arm_fallback_budget(ctx->tid, 64U);
                    if (tr.data_size >= 24ULL)
                        sanitize_reply_payload(tr.data_buffer, tr.data_size, wflags, self_key);
                }
            } else if (rmode == KHUSH_RMODE_CHANGED_PKGS || rmode == KHUSH_RMODE_STR16_LIST) {
                if (khush_excise_str16_list(tr.data_buffer, (uint32_t)tr.data_size,
                                            wflags, self_key,
                                            rmode == KHUSH_RMODE_CHANGED_PKGS) != 0) {
                    if (tr.data_size >= 24ULL)
                        sanitize_reply_payload(tr.data_buffer, tr.data_size, wflags, self_key);
                }
            } else if (rmode == KHUSH_RMODE_GENERIC && tr.data_size >= 24ULL) {
                sanitize_reply_payload(tr.data_buffer, tr.data_size, wflags, self_key);
            }
        }
        pos += payload_sz;
    }
}

__attribute__((__noinline__))
static int rust_binder_arm_dead_target(uint32_t uid, uint32_t tid,
                                       uint64_t target_uaddr, int is_compat)
{
    uint16_t sz = is_compat ? 4U : 8U;
    uint8_t orig[8];
    if (khush_os_copy_from_user(orig, (const void *)(uintptr_t)target_uaddr, sz) != 0)
        return 0;
    uint64_t dead = 0x7FFFFFFFULL;
    if (khush_os_copy_to_user((void *)(uintptr_t)target_uaddr, &dead, sz) != 0)
        return 0;

    unsigned long f = khush_os_lock(&g_tid_lock);
    int idx = tid_slot_get_or_alloc_locked(tid, uid);
    int ps = patch_slot_alloc_locked(&g_tid_slots[idx], tid);
    if (ps >= 0) {
        struct khush_patch_slot *p = &g_patch_pool[ps];
        p->user_buf = target_uaddr;
        p->user_restore = 1;
        p->patch_count = 1;
        p->patches[0].off = 0U;
        p->patches[0].len = sz;
        khush_memcpy(p->patches[0].data, orig, sz);
    }
    khush_os_unlock(&g_tid_lock, f);
    if (ps < 0) {
        (void)khush_os_copy_to_user((void *)(uintptr_t)target_uaddr, orig, sz);
        return 0;
    }
    return 1;
}

__attribute__((__noinline__))
static int rust_binder_apply_user_patches(uint32_t tid, uint64_t ubuf)
{
    if (!ubuf) return 0;
    uint8_t total = 0;
    unsigned long f = khush_os_lock(&g_tid_lock);
    int idx = tid_slot_find_locked(tid);
    if (idx >= 0) {
        int ps = (int)g_tid_slots[idx].patch_slot;
        if (ps >= 0 && ps < KHUSH_PATCH_POOL_SLOTS && g_patch_pool[ps].in_use &&
            !g_patch_pool[ps].user_restore && g_patch_pool[ps].patch_count > 0) {
            total = g_patch_pool[ps].patch_count;
            if (total > KHUSH_MAX_KBUF_PATCHES) total = KHUSH_MAX_KBUF_PATCHES;
        }
    }
    khush_os_unlock(&g_tid_lock, f);
    if (total == 0) return 0;

    uint32_t applied_mask = 0U;
    for (uint8_t k = 0; k < total; k++) {
        uint32_t poff = 0U;
        uint16_t plen = 0U;
        uint8_t pdata[KHUSH_KBUF_PATCH_MAX_LEN];
        int valid = 0;

        f = khush_os_lock(&g_tid_lock);
        idx = tid_slot_find_locked(tid);
        if (idx >= 0) {
            int ps = (int)g_tid_slots[idx].patch_slot;
            if (ps >= 0 && ps < KHUSH_PATCH_POOL_SLOTS && g_patch_pool[ps].in_use &&
                k < g_patch_pool[ps].patch_count) {
                const struct khush_kbuf_patch *p = &g_patch_pool[ps].patches[k];
                if (p->len > 0U && p->len <= KHUSH_KBUF_PATCH_MAX_LEN) {
                    poff = p->off;
                    plen = p->len;
                    khush_memcpy(pdata, p->data, plen);
                    valid = 1;
                }
            }
        }
        khush_os_unlock(&g_tid_lock, f);
        if (!valid) continue;

        uint8_t orig[KHUSH_KBUF_PATCH_MAX_LEN];
        if (khush_os_copy_from_user(orig, (const void *)(uintptr_t)(ubuf + poff), plen) != 0)
            continue;
        if (khush_os_copy_to_user((void *)(uintptr_t)(ubuf + poff), pdata, plen) != 0)
            continue;

        f = khush_os_lock(&g_tid_lock);
        idx = tid_slot_find_locked(tid);
        if (idx >= 0) {
            int ps = (int)g_tid_slots[idx].patch_slot;
            if (ps >= 0 && ps < KHUSH_PATCH_POOL_SLOTS && g_patch_pool[ps].in_use &&
                k < g_patch_pool[ps].patch_count) {
                khush_memcpy(g_patch_pool[ps].patches[k].data, orig, plen);
                applied_mask |= (1U << k);
            }
        }
        khush_os_unlock(&g_tid_lock, f);
    }

    int armed = 0;
    f = khush_os_lock(&g_tid_lock);
    idx = tid_slot_find_locked(tid);
    if (idx >= 0) {
        int ps = (int)g_tid_slots[idx].patch_slot;
        if (ps >= 0 && ps < KHUSH_PATCH_POOL_SLOTS && g_patch_pool[ps].in_use) {
            struct khush_patch_slot *slot = &g_patch_pool[ps];
            uint8_t w = 0;
            for (uint8_t k = 0; k < total && k < slot->patch_count; k++) {
                if ((applied_mask & (1U << k)) == 0U) continue;
                if (w != k) khush_memcpy(&slot->patches[w], &slot->patches[k], sizeof(slot->patches[0]));
                w++;
            }
            if (w > 0) {
                slot->patch_count = w;
                slot->user_buf = ubuf;
                slot->user_restore = 1;
                armed = 1;
            } else {
                patch_slot_release_locked(&g_tid_slots[idx]);
            }
        }
    }
    khush_os_unlock(&g_tid_lock, f);
    return armed;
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
                if (slot->user_buf && p->len > 0U && p->len <= KHUSH_KBUF_PATCH_MAX_LEN) {
                    uaddr = slot->user_buf + p->off;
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
static int rust_binder_process_writes(uint32_t uid, uint32_t tid,
                                      const struct khush_binder_write_read *bwr, int is_compat)
{
    if (!bwr->write_buffer || bwr->write_size <= bwr->write_consumed) return 0;
    uint64_t avail = bwr->write_size - bwr->write_consumed;
    uint32_t copy_len = (avail > KHUSH_READ_BUF_MAX) ? KHUSH_READ_BUF_MAX : (uint32_t)avail;
    if (copy_len < 4U) return 0;

    uint8_t wbuf[KHUSH_READ_BUF_MAX];
    uint64_t uwbase = bwr->write_buffer + bwr->write_consumed;
    if (khush_os_copy_from_user(wbuf, (const void *)(uintptr_t)uwbase, copy_len) != 0)
        return 0;

    int mutated = 0;
    uint32_t pos = 0;
    int guard = 0;
    while (pos + 4U <= copy_len && guard++ < KHUSH_MAX_CMDS_PER_IOCTL) {
        uint32_t bc_cmd = khush_read_u32(wbuf, pos);
        pos += 4U;
        if (KHUSH_IOC_TYPE(bc_cmd) != (uint32_t)'c') break;
        uint32_t payload_sz = KHUSH_IOC_SIZE(bc_cmd);
        if (pos + payload_sz > copy_len) break;

        struct khush_binder_tx_data tr;
        int is_tx = 0;
        if (!is_compat &&
            ((bc_cmd == KHUSH_BC_TRANSACTION && payload_sz == sizeof(struct khush_binder_tx_data)) ||
             (bc_cmd == KHUSH_BC_TRANSACTION_SG && payload_sz >= sizeof(struct khush_binder_tx_data)))) {
            khush_memcpy(&tr, wbuf + pos, sizeof(tr));
            is_tx = 1;
        } else if (is_compat &&
            ((bc_cmd == KHUSH_BC_TRANSACTION32 && payload_sz == sizeof(struct khush_binder_tx_data32)) ||
             (bc_cmd == KHUSH_BC_TRANSACTION_SG32 && payload_sz >= sizeof(struct khush_binder_tx_data32)))) {
            struct khush_binder_tx_data32 t32;
            khush_memcpy(&t32, wbuf + pos, sizeof(t32));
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
            is_tx = 1;
        }

        if (is_tx) {
            int dead_target = 0;
            if (khush_binder_plan_tx(uid, tid, &tr, &dead_target)) {
                if (!mutated) {
                    if (dead_target) {
                        mutated = rust_binder_arm_dead_target(uid, tid, uwbase + pos, is_compat);
                    } else if (khush_binder_tid_has_patches(tid)) {
                        mutated = rust_binder_apply_user_patches(tid, tr.data_buffer);
                    }
                } else {
                    khush_binder_clear_kbuf_patches(tid);
                }
            }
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

    uint32_t wflags = khush_get_watch_flags(uid);
    if ((wflags & KHUSH_FLAG_BINDER) == 0 || !bwr_uaddr || tid == 0U) return 0;

    struct khush_binder_write_read bwr;
    if (read_bwr_common(bwr_uaddr, is_compat, &bwr) != 0) return 0;

    int rust_mut = 0;
    if (is_rust && bwr.write_size > bwr.write_consumed)
        rust_mut = rust_binder_process_writes(uid, tid, &bwr, is_compat);

    int need_read = (bwr.read_buffer != 0ULL && bwr.read_size > bwr.read_consumed) &&
                    ((!is_rust && bwr.write_size > bwr.write_consumed) || tid_has_pending_reply(tid));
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
