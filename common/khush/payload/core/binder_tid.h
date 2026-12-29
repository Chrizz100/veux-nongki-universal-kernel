/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KHUSH_BINDER_TID_H
#define KHUSH_BINDER_TID_H

#include "core.h"
#include "parcel.h"

#define KHUSH_MAX_SLICE_SESS 16

struct khush_slice_sess {
    uint32_t uid;
    uint32_t retriever_handle;
    uint32_t orig_N;
    uint32_t client_N;
    uint32_t excised;
    uint32_t gen;
    uint8_t  slice_kind;
    uint8_t  in_use;
};

static khush_lock_t            g_tid_lock;
static struct khush_tid_slot   g_tid_slots[KHUSH_TID_SLOTS];
static struct khush_patch_slot g_patch_pool[KHUSH_PATCH_POOL_SLOTS];
static struct khush_exc_fix    g_exc_pool[KHUSH_EXC_POOL_SLOTS];
static uint32_t                g_tid_gen;
static uint32_t                g_pool_gen;

static khush_lock_t            g_slice_lock;
static struct khush_slice_sess g_slice_sess[KHUSH_MAX_SLICE_SESS];
static uint32_t                g_slice_gen;

static inline uint32_t btid_hash(uint32_t tid)
{
    return khush_hash32(tid) & (KHUSH_TID_SLOTS - 1U);
}

static void patch_slot_release_locked(struct khush_tid_slot *s)
{
    int ps = (int)s->patch_slot;
    if (ps >= 0 && ps < KHUSH_PATCH_POOL_SLOTS) {
        if (g_patch_pool[ps].in_use) {
            g_patch_pool[ps].in_use = 0;
            g_patch_pool[ps].patch_count = 0;
            g_patch_pool[ps].user_buf = 0ULL;
            g_patch_pool[ps].user_restore = 0;
            __atomic_sub_fetch(&g_khush.armed_patch_count, 1, __ATOMIC_RELEASE);
        }
    }
    s->patch_slot = -1;
}

static int patch_slot_alloc_locked(struct khush_tid_slot *s, uint32_t tid)
{
    int ps = (int)s->patch_slot;
    if (ps >= 0 && ps < KHUSH_PATCH_POOL_SLOTS && g_patch_pool[ps].in_use &&
        g_patch_pool[ps].tid == tid) {
        g_patch_pool[ps].gen = ++g_pool_gen;
        g_patch_pool[ps].user_buf = 0ULL;
        g_patch_pool[ps].user_restore = 0;
        return ps;
    }
    patch_slot_release_locked(s);
    int free_i = -1;
    int oldest_i = 0;
    uint32_t oldest_gen = 0xFFFFFFFFU;
    for (int i = 0; i < KHUSH_PATCH_POOL_SLOTS; i++) {
        if (!g_patch_pool[i].in_use) {
            free_i = i;
            break;
        }
        if (g_patch_pool[i].gen < oldest_gen) {
            oldest_gen = g_patch_pool[i].gen;
            oldest_i = i;
        }
    }
    int chosen = (free_i >= 0) ? free_i : oldest_i;
    if (g_patch_pool[chosen].in_use) {
        /* Reclaim stale slot and detach any tid_slot referencing it. */
        for (int t = 0; t < KHUSH_TID_SLOTS; t++) {
            if (g_tid_slots[t].in_use && g_tid_slots[t].patch_slot == (int8_t)chosen)
                g_tid_slots[t].patch_slot = -1;
        }
        __atomic_sub_fetch(&g_khush.armed_patch_count, 1, __ATOMIC_RELEASE);
    }
    g_patch_pool[chosen].in_use = 1;
    g_patch_pool[chosen].tid = tid;
    g_patch_pool[chosen].gen = ++g_pool_gen;
    g_patch_pool[chosen].patch_count = 0;
    g_patch_pool[chosen].user_buf = 0ULL;
    g_patch_pool[chosen].user_restore = 0;
    s->patch_slot = (int8_t)chosen;
    __atomic_add_fetch(&g_khush.armed_patch_count, 1, __ATOMIC_RELEASE);
    return chosen;
}

static void exc_idx_release_locked(int8_t es)
{
    if (es >= 0 && es < KHUSH_EXC_POOL_SLOTS) g_exc_pool[es].active = 0;
}

static int8_t exc_pool_store_locked(const struct khush_exc_fix *ef)
{
    int free_i = -1;
    int oldest_i = 0;
    uint32_t oldest_gen = 0xFFFFFFFFU;
    for (int i = 0; i < KHUSH_EXC_POOL_SLOTS; i++) {
        if (!g_exc_pool[i].active) {
            free_i = i;
            break;
        }
        if (g_exc_pool[i].gen < oldest_gen) {
            oldest_gen = g_exc_pool[i].gen;
            oldest_i = i;
        }
    }
    int chosen = (free_i >= 0) ? free_i : oldest_i;
    if (g_exc_pool[chosen].active) {
        /* Detach reclaimed exc_slot from any pending reply entry referencing it. */
        for (int t = 0; t < KHUSH_TID_SLOTS; t++) {
            if (!g_tid_slots[t].in_use) continue;
            uint8_t d = g_tid_slots[t].reply_depth;
            if (d > KHUSH_REPLY_STACK_DEPTH) d = KHUSH_REPLY_STACK_DEPTH;
            for (uint8_t r = 0; r < d; r++) {
                if (g_tid_slots[t].replies[r].exc_slot == (int8_t)chosen)
                    g_tid_slots[t].replies[r].exc_slot = -1;
            }
        }
    }
    khush_memcpy(&g_exc_pool[chosen], ef, sizeof(*ef));
    g_exc_pool[chosen].gen = ++g_pool_gen;
    g_exc_pool[chosen].active = 1;
    return (int8_t)chosen;
}

static void tid_replies_release_locked(struct khush_tid_slot *s)
{
    uint8_t d = s->reply_depth;
    if (d > KHUSH_REPLY_STACK_DEPTH) d = KHUSH_REPLY_STACK_DEPTH;
    for (uint8_t r = 0; r < d; r++) {
        exc_idx_release_locked(s->replies[r].exc_slot);
        s->replies[r].exc_slot = -1;
        s->replies[r].rmode = KHUSH_RMODE_NONE;
        s->replies[r].sidx = -1;
        s->replies[r].req_idx = 0U;
    }
    s->reply_depth = 0;
}

static void tid_reply_push_locked(struct khush_tid_slot *s, uint8_t rmode, int8_t sidx,
                                  uint32_t req_idx, const struct khush_exc_fix *ef)
{
    int has_ef = (ef && ef->active);
    if (rmode == KHUSH_RMODE_NONE && !has_ef) return;
    if (s->reply_depth >= KHUSH_REPLY_STACK_DEPTH) {
        exc_idx_release_locked(s->replies[0].exc_slot);
        for (uint8_t i = 1; i < KHUSH_REPLY_STACK_DEPTH; i++)
            s->replies[i - 1] = s->replies[i];
        s->reply_depth = KHUSH_REPLY_STACK_DEPTH - 1;
    }
    struct khush_pending_reply *dst = &s->replies[s->reply_depth++];
    dst->rmode = rmode;
    dst->sidx = sidx;
    dst->req_idx = req_idx;
    dst->exc_slot = has_ef ? exc_pool_store_locked(ef) : -1;
    dst->pad = 0;
}

static int tid_slot_find_locked(uint32_t tid)
{
    uint32_t base = btid_hash(tid);
    for (uint32_t k = 0; k < 16U; k++) {
        uint32_t idx = (base + k) & (KHUSH_TID_SLOTS - 1U);
        if (g_tid_slots[idx].in_use && g_tid_slots[idx].tid == tid) {
            return (int)idx;
        }
    }
    return -1;
}

static int tid_slot_get_or_alloc_locked(uint32_t tid, uint32_t uid)
{
    uint32_t base = btid_hash(tid);
    int free_idx = -1;
    int oldest = (int)base;
    uint32_t oldest_gen = 0xFFFFFFFFU;
    for (uint32_t k = 0; k < 16U; k++) {
        uint32_t idx = (base + k) & (KHUSH_TID_SLOTS - 1U);
        if (g_tid_slots[idx].in_use && g_tid_slots[idx].tid == tid) {
            g_tid_slots[idx].uid = uid;
            g_tid_slots[idx].gen = ++g_tid_gen;
            return (int)idx;
        }
        if (!g_tid_slots[idx].in_use) {
            if (free_idx < 0) free_idx = (int)idx;
        } else if (g_tid_slots[idx].gen < oldest_gen) {
            oldest_gen = g_tid_slots[idx].gen;
            oldest = (int)idx;
        }
    }
    int slot = (free_idx >= 0) ? free_idx : oldest;
    if (g_tid_slots[slot].in_use) {
        patch_slot_release_locked(&g_tid_slots[slot]);
        tid_replies_release_locked(&g_tid_slots[slot]);
    }
    khush_bzero(&g_tid_slots[slot], sizeof(g_tid_slots[slot]));
    g_tid_slots[slot].tid = tid;
    g_tid_slots[slot].uid = uid;
    g_tid_slots[slot].gen = ++g_tid_gen;
    g_tid_slots[slot].in_use = 1;
    g_tid_slots[slot].patch_slot = -1;
    g_tid_slots[slot].reply_depth = 0;
    for (uint8_t r = 0; r < KHUSH_REPLY_STACK_DEPTH; r++) {
        g_tid_slots[slot].replies[r].sidx = -1;
        g_tid_slots[slot].replies[r].exc_slot = -1;
    }
    return slot;
}

static int slice_sess_alloc(uint32_t uid, uint32_t handle, uint8_t kind,
                            uint32_t orig_N, uint32_t client_N, uint32_t excised)
{
    unsigned long f = khush_os_lock(&g_slice_lock);
    int slot = -1;
    int oldest = 0;
    uint32_t oldest_gen = 0xFFFFFFFFU;
    for (int i = 0; i < KHUSH_MAX_SLICE_SESS; i++) {
        if (g_slice_sess[i].in_use && g_slice_sess[i].uid == uid &&
            g_slice_sess[i].retriever_handle == handle) {
            slot = i;
            break;
        }
        if (!g_slice_sess[i].in_use) {
            if (slot < 0) slot = i;
        } else if (g_slice_sess[i].gen < oldest_gen) {
            oldest_gen = g_slice_sess[i].gen;
            oldest = i;
        }
    }
    if (slot < 0) slot = oldest;
    g_slice_sess[slot].uid = uid;
    g_slice_sess[slot].retriever_handle = handle;
    g_slice_sess[slot].orig_N = orig_N;
    g_slice_sess[slot].client_N = client_N;
    g_slice_sess[slot].excised = excised;
    g_slice_sess[slot].gen = ++g_slice_gen;
    g_slice_sess[slot].slice_kind = kind;
    g_slice_sess[slot].in_use = 1;
    khush_os_unlock(&g_slice_lock, f);
    return slot;
}

static int slice_sess_find(uint32_t uid, uint32_t handle, struct khush_slice_sess *out)
{
    int idx = -1;
    unsigned long f = khush_os_lock(&g_slice_lock);
    for (int i = 0; i < KHUSH_MAX_SLICE_SESS; i++) {
        if (g_slice_sess[i].in_use && g_slice_sess[i].uid == uid &&
            g_slice_sess[i].retriever_handle == handle) {
            if (out) *out = g_slice_sess[i];
            idx = i;
            break;
        }
    }
    khush_os_unlock(&g_slice_lock, f);
    return idx;
}

static void slice_sess_free(int idx)
{
    if (idx < 0 || idx >= KHUSH_MAX_SLICE_SESS) return;
    unsigned long f = khush_os_lock(&g_slice_lock);
    g_slice_sess[idx].in_use = 0;
    khush_os_unlock(&g_slice_lock, f);
}

static void slice_sess_clear_all(void)
{
    unsigned long f = khush_os_lock(&g_slice_lock);
    khush_bzero(g_slice_sess, sizeof(g_slice_sess));
    khush_os_unlock(&g_slice_lock, f);
}

#endif
