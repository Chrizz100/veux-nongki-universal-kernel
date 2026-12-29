/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "core.h"
#include "path.h"
#include "uapi.h"

struct khush_state g_khush;

void khush_bzero(void *p, size_t n)
{
    uint8_t *b = (uint8_t *)p;
    while (n && (((uintptr_t)b & 7U) != 0U)) {
        *b++ = 0;
        n--;
    }
    uint64_t *w = (uint64_t *)b;
    while (n >= 64U) {
        w[0] = 0ULL; w[1] = 0ULL; w[2] = 0ULL; w[3] = 0ULL;
        w[4] = 0ULL; w[5] = 0ULL; w[6] = 0ULL; w[7] = 0ULL;
        w += 8;
        n -= 64U;
        __asm__ volatile("" ::: "memory");
    }
    while (n >= 8U) {
        *w++ = 0ULL;
        n -= 8U;
        __asm__ volatile("" ::: "memory");
    }
    b = (uint8_t *)w;
    while (n--) {
        *b++ = 0;
        __asm__ volatile("" ::: "memory");
    }
}

void khush_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if ((((uintptr_t)d ^ (uintptr_t)s) & 7U) == 0U) {
        while (n && (((uintptr_t)d & 7U) != 0U)) {
            *d++ = *s++;
            n--;
        }
        uint64_t *dw = (uint64_t *)d;
        const uint64_t *sw = (const uint64_t *)s;
        while (n >= 64U) {
            dw[0] = sw[0]; dw[1] = sw[1]; dw[2] = sw[2]; dw[3] = sw[3];
            dw[4] = sw[4]; dw[5] = sw[5]; dw[6] = sw[6]; dw[7] = sw[7];
            dw += 8; sw += 8;
            n -= 64U;
            __asm__ volatile("" ::: "memory");
        }
        while (n >= 8U) {
            *dw++ = *sw++;
            n -= 8U;
            __asm__ volatile("" ::: "memory");
        }
        d = (uint8_t *)dw;
        s = (const uint8_t *)sw;
    }
    while (n--) {
        *d++ = *s++;
        __asm__ volatile("" ::: "memory");
    }
}

struct khush_dir_ctx_slot {
    uint32_t tid;
    uint32_t gen;
    uint32_t dir_dev;
    uint8_t  used;
    uint8_t  depth;
    uint8_t  scope;
    uint8_t  is_sdcard;
    uint16_t path_len;
    char     dir_path[KHUSH_MAX_PATH_LEN];
};

static khush_lock_t              g_dir_lock;
static struct khush_dir_ctx_slot g_dir_slots[KHUSH_DIR_SLOTS];
static uint32_t                  g_dir_gen;

__attribute__((weak)) void khush_os_on_gate_change(uint32_t new_gate)
{
    (void)new_gate;
}

__attribute__((weak)) int khush_os_probes_synced(void)
{
    return 1;
}

static inline void khush_cpu_relax(void)
{
#if defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#else
    __asm__ volatile("" ::: "memory");
#endif
}

__attribute__((weak)) void khush_os_relax(void)
{
    for (uint32_t i = 0; i < 64U; i++) khush_cpu_relax();
}

__attribute__((weak)) void khush_binder_clear_sessions(void)
{
}

static inline uint32_t dir_tid_hash(uint32_t tid)
{
    return khush_hash32(tid) & (KHUSH_DIR_SLOTS - 1U);
}

static inline void appid_bit_set(uint64_t *bits, uint32_t app_id)
{
    if (app_id < KHUSH_APPID_BASE || app_id >= KHUSH_APPID_BASE + KHUSH_APPID_RANGE) return;
    uint32_t idx = app_id - KHUSH_APPID_BASE;
    bits[idx >> 6] |= (1ULL << (idx & 63U));
}

static inline int appid_bit_test(const uint64_t *bits, uint32_t app_id)
{
    if (app_id < KHUSH_APPID_BASE || app_id >= KHUSH_APPID_BASE + KHUSH_APPID_RANGE) return 0;
    uint32_t idx = app_id - KHUSH_APPID_BASE;
    return (bits[idx >> 6] & (1ULL << (idx & 63U))) != 0ULL;
}

static inline uint32_t pkg_ht_idx(uint64_t key, uint32_t mask)
{
    return (uint32_t)(key ^ (key >> 16) ^ (key >> 32)) & mask;
}

static int allow_hash_insert(struct khush_policy_bank *b, uint64_t key)
{
    if (key == 0ULL) return -1;
    uint32_t mask = KHUSH_ALLOW_HASH_SIZE - 1U;
    uint32_t slot = pkg_ht_idx(key, mask);
    for (uint32_t p = 0; p < KHUSH_ALLOW_HASH_SIZE; p++) {
        uint32_t i = (slot + p) & mask;
        if (b->allow_hashes[i] == key) return 0;
        if (b->allow_hashes[i] == 0ULL) {
            b->allow_hashes[i] = key;
            b->allow_count++;
            return 0;
        }
    }
    return -2;
}

static inline int allow_hash_contains(const struct khush_policy_bank *b, uint64_t key)
{
    if (key == 0ULL || b->allow_count == 0U) return 0;
    uint32_t mask = KHUSH_ALLOW_HASH_SIZE - 1U;
    uint32_t slot = pkg_ht_idx(key, mask);
    for (uint32_t p = 0; p < KHUSH_ALLOW_HASH_SIZE; p++) {
        uint64_t v = b->allow_hashes[(slot + p) & mask];
        if (v == 0ULL) return 0;
        if (v == key) return 1;
    }
    return 0;
}

int khush_allow_contains_key(const struct khush_policy_bank *b, uint64_t key)
{
    return allow_hash_contains(b, key);
}

int khush_iso_pool_contains_key(const struct khush_policy_bank *b, uint64_t key)
{
    if (key == 0ULL || b->iso_pool_used == 0U) return 0;
    uint32_t pos = 0;
    while (pos + 2U <= b->iso_pool_used) {
        uint8_t n = (uint8_t)b->iso_pool[pos];
        if (n == 0U || pos + 2U + n > b->iso_pool_used) break;
        if (khush_pkg_key_u8((const uint8_t *)(b->iso_pool + pos + 1U), n) == key) return 1;
        pos += (uint32_t)n + 2U;
    }
    return 0;
}

uint32_t khush_policy_bank_acquire(void)
{
    for (;;) {
        uint32_t idx = __atomic_load_n(&g_khush.pol_active, __ATOMIC_SEQ_CST) & 1U;
        __atomic_add_fetch(&g_khush.bank_readers[idx], 1, __ATOMIC_SEQ_CST);
        if ((__atomic_load_n(&g_khush.pol_active, __ATOMIC_SEQ_CST) & 1U) == idx)
            return idx;
        __atomic_sub_fetch(&g_khush.bank_readers[idx], 1, __ATOMIC_SEQ_CST);
    }
}

void khush_policy_bank_release(uint32_t idx)
{
    __atomic_sub_fetch(&g_khush.bank_readers[idx & 1U], 1, __ATOMIC_SEQ_CST);
}

/*
 * Wait until bank `dst` has zero active readers.
 * Returns:
 *   0  -> bank `dst` is idle and g_khush.lock is held.
 *   1  -> pol_active flipped to `dst` while lock was dropped; caller must retry.
 *  -1  -> timed out waiting for stuck readers; caller must NOT touch bank `dst`.
 */
static int wait_bank_idle_locked(uint32_t dst, unsigned long *flags_io)
{
    uint32_t idx = dst & 1U;
    for (uint32_t spins = 0; spins < 1024U; spins++) {
        if (__atomic_load_n(&g_khush.bank_readers[idx], __ATOMIC_SEQ_CST) <= 0)
            return 0;
        khush_cpu_relax();
    }
    if (!flags_io) return -1;

#if defined(__aarch64__)
    uint64_t freq = 0ULL, start = 0ULL;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(start));
    uint64_t budget = (freq >= 20ULL) ? (freq / 20ULL) : 0ULL; /* ~50 ms */
    for (uint32_t round = 0; round < 500000U; round++) {
        khush_os_unlock(&g_khush.lock, *flags_io);
        khush_os_relax();
        *flags_io = khush_os_lock(&g_khush.lock);
        if ((__atomic_load_n(&g_khush.pol_active, __ATOMIC_SEQ_CST) & 1U) == idx)
            return 1;
        if (__atomic_load_n(&g_khush.bank_readers[idx], __ATOMIC_SEQ_CST) <= 0)
            return 0;
        if (budget != 0ULL) {
            uint64_t now = 0ULL;
            __asm__ volatile("mrs %0, cntvct_el0" : "=r"(now));
            if (now - start >= budget) break;
        }
    }
#else
    for (uint32_t round = 0; round < 200000U; round++) {
        khush_os_unlock(&g_khush.lock, *flags_io);
        khush_os_relax();
        *flags_io = khush_os_lock(&g_khush.lock);
        if ((__atomic_load_n(&g_khush.pol_active, __ATOMIC_SEQ_CST) & 1U) == idx)
            return 1;
        if (__atomic_load_n(&g_khush.bank_readers[idx], __ATOMIC_SEQ_CST) <= 0)
            return 0;
    }
#endif
    return -1;
}

static uint32_t compute_fast_gate(const struct khush_policy_bank *b, int enabled)
{
    if (!enabled || b->watched_count == 0) return 0U;
    uint32_t uf = b->union_watch_flags;
    int has_iso = (uf & KHUSH_FLAG_ALLOWLIST) != 0U;
    int has_pkg = (b->hidden_count > 0) || has_iso;
    int has_path = has_pkg || (b->hidden_path_count > 0);
    int has_uid = (b->uid_bloom64 != 0ULL) || has_iso;

    uint32_t gate = 0U;
    if ((uf & KHUSH_FLAG_BINDER) && has_pkg)                            gate |= KHUSH_GATE_BINDER;
    if ((uf & KHUSH_FLAG_VFS_STAT) && has_path)                         gate |= KHUSH_GATE_VFS_PATH;
    if ((uf & KHUSH_FLAG_VFS_STAT) && b->hidden_ino_count > 0)          gate |= KHUSH_GATE_VFS_INO;
    if ((uf & KHUSH_FLAG_VFS_DENTS) && (has_path || b->hidden_ino_count > 0))
                                                                        gate |= KHUSH_GATE_VFS_DENTS;
    if ((uf & KHUSH_FLAG_VFS_PRIO) && has_uid)                          gate |= KHUSH_GATE_VFS_PRIO;
    if ((uf & KHUSH_FLAG_VFS_LOGV) && has_pkg)                          gate |= KHUSH_GATE_VFS_LOGV;
    if (has_iso)                                                        gate |= KHUSH_GATE_ALLOWLIST;
    return gate;
}

static void bank_rebuild_indices(struct khush_policy_bank *b)
{
    uint64_t wbm = 0ULL;
    uint32_t uflags = 0U;
    int wcnt = 0;
    khush_bzero(b->watch_ht, sizeof(b->watch_ht));
    for (int i = 0; i < KHUSH_MAX_WATCHED_UIDS; i++) {
        if (!b->watched[i].used) continue;
        wcnt++;
        uflags |= b->watched[i].flags;
        uint32_t app_id = khush_uid_to_appid(b->watched[i].uid);
        wbm |= khush_bloom_bit32(app_id);
        uint32_t slot = khush_hash32(app_id) & (KHUSH_WATCH_HT_SIZE - 1U);
        for (uint32_t p = 0; p < KHUSH_WATCH_HT_SIZE; p++) {
            uint32_t k = (slot + p) & (KHUSH_WATCH_HT_SIZE - 1U);
            if (b->watch_ht[k] == 0U) {
                b->watch_ht[k] = (uint8_t)(i + 1);
                break;
            }
        }
    }
    b->watched_count = wcnt;
    b->watch_bloom64 = wbm;
    b->union_watch_flags = uflags;

    uint64_t ubm = 0ULL;
    int hcnt = 0;
    uint32_t inst_hcnt = 0U;
    khush_bzero(b->hidden_ht, sizeof(b->hidden_ht));
    khush_bzero(b->hidden_appid_bits, sizeof(b->hidden_appid_bits));
    for (int i = 0; i < KHUSH_MAX_HIDDEN_PKGS; i++) {
        if (!b->hidden[i].used) continue;
        hcnt++;
        if (b->hidden[i].app_id != 0U) {
            inst_hcnt++;
            ubm |= khush_bloom_bit32(b->hidden[i].app_id);
            appid_bit_set(b->hidden_appid_bits, b->hidden[i].app_id);
        }
        uint32_t slot = pkg_ht_idx(b->hidden[i].pkg_key, KHUSH_HIDDEN_HT_SIZE - 1U);
        for (uint32_t p = 0; p < KHUSH_HIDDEN_HT_SIZE; p++) {
            uint32_t k = (slot + p) & (KHUSH_HIDDEN_HT_SIZE - 1U);
            if (b->hidden_ht[k] == 0U) {
                b->hidden_ht[k] = (uint8_t)(i + 1);
                break;
            }
        }
    }
    b->hidden_count = hcnt;
    b->installed_hidden_count = inst_hcnt;
    b->uid_bloom64 = ubm;

    int pcnt = 0;
    for (int i = 0; i < KHUSH_MAX_HIDDEN_PATHS; i++) {
        if (b->hidden_paths[i].used) pcnt++;
    }
    b->hidden_path_count = pcnt;
}

static uint32_t publish_bank_locked(uint32_t new_idx)
{
    struct khush_policy_bank *b = &g_khush.banks[new_idx & 1U];
    bank_rebuild_indices(b);
    __atomic_store_n(&g_khush.pol_active, new_idx & 1U, __ATOMIC_SEQ_CST);
    int en = __atomic_load_n(&g_khush.enabled, __ATOMIC_RELAXED);
    uint64_t wbm = en ? b->watch_bloom64 : 0ULL;
    uint32_t gate = compute_fast_gate(b, en);
    __atomic_store_n(&g_khush.watch_bloom64, wbm, __ATOMIC_RELEASE);
    __atomic_store_n(&g_khush.fast_gate, gate, __ATOMIC_RELEASE);
    __atomic_store_n(&g_khush.watched_count,     b->watched_count,     __ATOMIC_RELAXED);
    __atomic_store_n(&g_khush.hidden_count,      b->hidden_count,      __ATOMIC_RELAXED);
    __atomic_store_n(&g_khush.hidden_path_count, b->hidden_path_count, __ATOMIC_RELAXED);
    __atomic_store_n(&g_khush.hidden_ino_count,  b->hidden_ino_count,  __ATOMIC_RELAXED);
    __atomic_store_n(&g_khush.allow_count,       b->allow_count,       __ATOMIC_RELAXED);
    __atomic_store_n(&g_khush.iso_pkg_count,     b->iso_pkg_count,     __ATOMIC_RELAXED);
    __atomic_store_n(&g_khush.launcher_hidden,   b->launcher_hidden,   __ATOMIC_RELAXED);
    __atomic_store_n(&g_khush.boot_hidden,       b->boot_hidden,       __ATOMIC_RELAXED);
    return gate;
}

static struct khush_policy_bank *edit_bank_begin_locked(uint32_t *dst_idx_out,
                                                        unsigned long *flags_io)
{
    for (int tries = 0; tries < 8; tries++) {
        uint32_t cur = __atomic_load_n(&g_khush.pol_active, __ATOMIC_SEQ_CST) & 1U;
        uint32_t dst = cur ^ 1U;
        if (!g_khush.tx_staging) {
            int wrc = wait_bank_idle_locked(dst, flags_io);
            if (wrc > 0) continue;
            if (wrc < 0) {
                __sync_fetch_and_add(&g_khush.stats.policy_drops, 1);
                return NULL;
            }
            cur = __atomic_load_n(&g_khush.pol_active, __ATOMIC_SEQ_CST) & 1U;
            if ((cur ^ 1U) != dst) continue;
            if (!g_khush.tx_staging) {
                khush_memcpy(&g_khush.banks[dst], &g_khush.banks[cur],
                             sizeof(struct khush_policy_bank));
            }
        }
        *dst_idx_out = dst;
        return &g_khush.banks[dst];
    }
    __sync_fetch_and_add(&g_khush.stats.policy_drops, 1);
    return NULL;
}

static int edit_bank_finish(uint32_t dst_idx, unsigned long flags, int rc)
{
    uint32_t gate = 0;
    int pub = (rc == 0 && !g_khush.tx_staging) ? (gate = publish_bank_locked(dst_idx), 1) : 0;
    if (rc == -2) __sync_fetch_and_add(&g_khush.stats.policy_drops, 1);
    khush_os_unlock(&g_khush.lock, flags);
    if (pub) khush_os_on_gate_change(gate);
    return rc;
}

void khush_policy_init(void)
{
    khush_bzero(&g_khush, sizeof(g_khush));
    khush_bzero(&g_dir_lock, sizeof(g_dir_lock));
    khush_bzero(g_dir_slots, sizeof(g_dir_slots));
    g_dir_gen = 0;
    __atomic_store_n(&g_khush.enabled, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&g_khush.intent_ext_flags, 1, __ATOMIC_RELAXED);
    khush_trace_init();
}

void khush_policy_set_enabled(int on)
{
    unsigned long f = khush_os_lock(&g_khush.lock);
    int en = on ? 1 : 0;
    __atomic_store_n(&g_khush.enabled, en, __ATOMIC_RELEASE);
    uint32_t cur = __atomic_load_n(&g_khush.pol_active, __ATOMIC_SEQ_CST) & 1U;
    const struct khush_policy_bank *b = &g_khush.banks[cur];
    uint64_t wbm = en ? b->watch_bloom64 : 0ULL;
    uint32_t gate = compute_fast_gate(b, en);
    __atomic_store_n(&g_khush.watch_bloom64, wbm, __ATOMIC_RELEASE);
    __atomic_store_n(&g_khush.fast_gate, gate, __ATOMIC_RELEASE);
    khush_os_unlock(&g_khush.lock, f);
    khush_os_on_gate_change(gate);
}

void khush_policy_set_sdk(uint32_t sdk)
{
    __atomic_store_n(&g_khush.sdk_int, sdk, __ATOMIC_RELEASE);
}

void khush_policy_set_counts_ex(uint32_t apps_hidden, uint32_t launcher_hidden,
                                uint32_t boot_hidden, uint32_t iso_apps_hidden,
                                uint32_t iso_launcher_hidden, uint32_t iso_boot_hidden)
{
    unsigned long f = khush_os_lock(&g_khush.lock);
    uint32_t dst = 0;
    struct khush_policy_bank *b = edit_bank_begin_locked(&dst, &f);
    if (!b) {
        khush_os_unlock(&g_khush.lock, f);
        return;
    }
    b->apps_hidden         = apps_hidden;
    b->launcher_hidden     = launcher_hidden;
    b->boot_hidden         = boot_hidden;
    b->iso_apps_hidden     = iso_apps_hidden;
    b->iso_launcher_hidden = iso_launcher_hidden;
    b->iso_boot_hidden     = iso_boot_hidden;
    (void)edit_bank_finish(dst, f, 0);
}

void khush_policy_set_counts(uint32_t launcher_hidden, uint32_t boot_hidden)
{
    khush_policy_set_counts_ex(0U, launcher_hidden, boot_hidden, 0U, 0U, 0U);
}

void khush_policy_tx_begin(void)
{
    unsigned long f = khush_os_lock(&g_khush.lock);
    for (int tries = 0; tries < 8; tries++) {
        uint32_t staging = (__atomic_load_n(&g_khush.pol_active, __ATOMIC_SEQ_CST) & 1U) ^ 1U;
        int wrc = wait_bank_idle_locked(staging, &f);
        if (wrc > 0) continue;
        if (wrc < 0) {
            g_khush.tx_staging = 0;
            __sync_fetch_and_add(&g_khush.stats.policy_drops, 1);
            khush_os_unlock(&g_khush.lock, f);
            KHUSH_TRACE(KHUSH_TEV_ERR, KHUSH_TACT_FAIL, 0U, staging, 0U, "tx_begin_busy", 13U);
            return;
        }
        khush_bzero(&g_khush.banks[staging], sizeof(struct khush_policy_bank));
        g_khush.tx_staging = 1;
        khush_os_unlock(&g_khush.lock, f);
        return;
    }
    g_khush.tx_staging = 0;
    __sync_fetch_and_add(&g_khush.stats.policy_drops, 1);
    khush_os_unlock(&g_khush.lock, f);
}

void khush_policy_tx_commit(void)
{
    uint32_t gate = 0;
    int pub = 0;
    unsigned long f = khush_os_lock(&g_khush.lock);
    if (g_khush.tx_staging) {
        uint32_t staging = (__atomic_load_n(&g_khush.pol_active, __ATOMIC_SEQ_CST) & 1U) ^ 1U;
        g_khush.tx_staging = 0;
        gate = publish_bank_locked(staging);
        pub = 1;
    }
    khush_os_unlock(&g_khush.lock, f);
    if (pub) khush_os_on_gate_change(gate);
}

void khush_policy_tx_abort(void)
{
    unsigned long f = khush_os_lock(&g_khush.lock);
    g_khush.tx_staging = 0;
    khush_os_unlock(&g_khush.lock, f);
}

void khush_policy_clear(void)
{
    uint32_t gate = 0;
    int pub = 0;
    unsigned long f = khush_os_lock(&g_khush.lock);
    g_khush.tx_staging = 0;
    for (int tries = 0; tries < 8; tries++) {
        uint32_t dst = (__atomic_load_n(&g_khush.pol_active, __ATOMIC_SEQ_CST) & 1U) ^ 1U;
        int wrc = wait_bank_idle_locked(dst, &f);
        if (wrc > 0) continue;
        if (wrc < 0) {
            __sync_fetch_and_add(&g_khush.stats.policy_drops, 1);
            break;
        }
        khush_bzero(&g_khush.banks[dst], sizeof(struct khush_policy_bank));
        gate = publish_bank_locked(dst);
        pub = 1;
        break;
    }
    khush_os_unlock(&g_khush.lock, f);

    unsigned long lf = khush_os_lock(&g_khush.log_lock);
    khush_bzero(g_khush.log_suppress, sizeof(g_khush.log_suppress));
    __atomic_store_n(&g_khush.log_suppress_total, 0, __ATOMIC_RELEASE);
    khush_os_unlock(&g_khush.log_lock, lf);
    khush_binder_clear_sessions();
    if (pub) khush_os_on_gate_change(gate);
}

static void zero_code_lut_bank(uint32_t dst)
{
    for (uint32_t i = 0; i <= KHUSH_IFACE_MAX; i++) {
        for (uint32_t c = 0; c < 256U; c++)
            __atomic_store_n(&g_khush.tx_code_lut[dst][i][c], 0U, __ATOMIC_RELAXED);
    }
}

void khush_policy_codes_begin(void)
{
    unsigned long f = khush_os_lock(&g_khush.lock);
    uint32_t dst = (__atomic_load_n(&g_khush.codes_active, __ATOMIC_ACQUIRE) & 1U) ^ 1U;
    khush_bzero(g_khush.tx_rules[dst], sizeof(g_khush.tx_rules[dst]));
    zero_code_lut_bank(dst);
    g_khush.tx_rule_counts[dst] = 0;
    g_khush.codes_staging = 1;
    khush_os_unlock(&g_khush.lock, f);
}

void khush_policy_codes_commit(void)
{
    unsigned long f = khush_os_lock(&g_khush.lock);
    if (g_khush.codes_staging) {
        uint32_t dst = (__atomic_load_n(&g_khush.codes_active, __ATOMIC_ACQUIRE) & 1U) ^ 1U;
        g_khush.codes_staging = 0;
        __atomic_store_n(&g_khush.codes_active, dst, __ATOMIC_RELEASE);
        __atomic_store_n(&g_khush.tx_rule_count, g_khush.tx_rule_counts[dst], __ATOMIC_RELEASE);
    }
    khush_os_unlock(&g_khush.lock, f);
}

void khush_policy_codes_abort(void)
{
    unsigned long f = khush_os_lock(&g_khush.lock);
    g_khush.codes_staging = 0;
    khush_os_unlock(&g_khush.lock, f);
}

void khush_policy_reset_codes(void)
{
    unsigned long f = khush_os_lock(&g_khush.lock);
    g_khush.codes_staging = 0;
    uint32_t dst = (__atomic_load_n(&g_khush.codes_active, __ATOMIC_ACQUIRE) & 1U) ^ 1U;
    khush_bzero(g_khush.tx_rules[dst], sizeof(g_khush.tx_rules[dst]));
    zero_code_lut_bank(dst);
    g_khush.tx_rule_counts[dst] = 0;
    __atomic_store_n(&g_khush.codes_active, dst, __ATOMIC_RELEASE);
    __atomic_store_n(&g_khush.tx_rule_count, 0, __ATOMIC_RELEASE);
    khush_os_unlock(&g_khush.lock, f);
}

int khush_policy_watch_add_ex(uint32_t uid, uint32_t wflags, const char *pkg)
{
    if (uid < 10000U || uid >= 0x80000000U) return -1;
    wflags &= KHUSH_FLAG_VALID_MASK;
    if ((wflags & KHUSH_FLAG_LAYERS_MASK) == 0U) wflags |= KHUSH_FLAG_DEFAULT;

    uint64_t pkg_key = 0ULL;
    if (pkg && pkg[0]) {
        size_t plen = khush_strlen(pkg);
        if (plen > 0 && plen < KHUSH_MAX_PKG_LEN)
            pkg_key = khush_pkg_key_u8((const uint8_t *)pkg, (uint32_t)plen);
    }

    unsigned long f = khush_os_lock(&g_khush.lock);
    uint32_t dst = 0;
    struct khush_policy_bank *b = edit_bank_begin_locked(&dst, &f);
    if (!b) return edit_bank_finish(dst, f, -3);
    int free_idx = -1;
    for (int i = 0; i < KHUSH_MAX_WATCHED_UIDS; i++) {
        if (b->watched[i].used) {
            if (b->watched[i].uid == uid) {
                b->watched[i].flags = wflags;
                if (pkg_key != 0ULL) b->watched[i].pkg_key = pkg_key;
                return edit_bank_finish(dst, f, 0);
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    if (free_idx < 0) return edit_bank_finish(dst, f, -2);
    b->watched[free_idx].uid = uid;
    b->watched[free_idx].flags = wflags;
    b->watched[free_idx].pkg_key = pkg_key;
    b->watched[free_idx].used = 1;
    b->watched_count++;
    return edit_bank_finish(dst, f, 0);
}

int khush_policy_watch_add(uint32_t uid, uint32_t wflags)
{
    return khush_policy_watch_add_ex(uid, wflags, NULL);
}

int khush_policy_watch_del(uint32_t uid)
{
    unsigned long f = khush_os_lock(&g_khush.lock);
    uint32_t dst = 0;
    struct khush_policy_bank *b = edit_bank_begin_locked(&dst, &f);
    if (!b) return edit_bank_finish(dst, f, -3);
    for (int i = 0; i < KHUSH_MAX_WATCHED_UIDS; i++) {
        if (b->watched[i].used && b->watched[i].uid == uid) {
            khush_bzero(&b->watched[i], sizeof(b->watched[i]));
            if (b->watched_count > 0) b->watched_count--;
            return edit_bank_finish(dst, f, 0);
        }
    }
    return edit_bank_finish(dst, f, -1);
}

int khush_policy_hide_add(uint32_t app_id, const char *pkg)
{
    if (!pkg || !pkg[0]) return -1;
    size_t len = khush_strlen(pkg);
    if (len == 0 || len >= KHUSH_MAX_PKG_LEN) return -1;

    uint32_t norm = app_id ? khush_uid_to_appid(app_id) : 0U;
    uint64_t key = khush_pkg_key_u8((const uint8_t *)pkg, (uint32_t)len);

    unsigned long f = khush_os_lock(&g_khush.lock);
    uint32_t dst = 0;
    struct khush_policy_bank *b = edit_bank_begin_locked(&dst, &f);
    if (!b) return edit_bank_finish(dst, f, -3);
    int free_idx = -1;
    for (int i = 0; i < KHUSH_MAX_HIDDEN_PKGS; i++) {
        if (b->hidden[i].used) {
            if (b->hidden[i].len == (uint16_t)len &&
                khush_memcmp(b->hidden[i].ascii, pkg, len) == 0) {
                if (norm) b->hidden[i].app_id = norm;
                return edit_bank_finish(dst, f, 0);
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    if (free_idx < 0) return edit_bank_finish(dst, f, -2);

    struct khush_hidden_pkg *e = &b->hidden[free_idx];
    khush_bzero(e, sizeof(*e));
    e->pkg_key = key;
    e->app_id = norm;
    e->len = (uint16_t)len;
    khush_memcpy(e->ascii, pkg, len);
    e->ascii[len] = '\0';
    e->used = 1;
    b->hidden_count++;
    return edit_bank_finish(dst, f, 0);
}

int khush_policy_hide_del(const char *pkg)
{
    if (!pkg || !pkg[0]) return -1;
    size_t len = khush_strlen(pkg);
    unsigned long f = khush_os_lock(&g_khush.lock);
    uint32_t dst = 0;
    struct khush_policy_bank *b = edit_bank_begin_locked(&dst, &f);
    if (!b) return edit_bank_finish(dst, f, -3);
    for (int i = 0; i < KHUSH_MAX_HIDDEN_PKGS; i++) {
        if (b->hidden[i].used && b->hidden[i].len == (uint16_t)len &&
            khush_memcmp(b->hidden[i].ascii, pkg, len) == 0) {
            khush_bzero(&b->hidden[i], sizeof(b->hidden[i]));
            if (b->hidden_count > 0) b->hidden_count--;
            return edit_bank_finish(dst, f, 0);
        }
    }
    return edit_bank_finish(dst, f, -1);
}

int khush_policy_allow_add(const char *pkg, uint32_t app_id)
{
    if (!pkg || !pkg[0]) return -1;
    size_t len = khush_strlen(pkg);
    if (len == 0 || len >= KHUSH_MAX_PKG_LEN) return -1;
    uint64_t key = khush_pkg_key_u8((const uint8_t *)pkg, (uint32_t)len);
    uint32_t norm = app_id ? khush_uid_to_appid(app_id) : 0U;

    unsigned long f = khush_os_lock(&g_khush.lock);
    uint32_t dst = 0;
    struct khush_policy_bank *b = edit_bank_begin_locked(&dst, &f);
    if (!b) return edit_bank_finish(dst, f, -3);
    int rc = allow_hash_insert(b, key);
    if (rc == 0 && norm >= KHUSH_APPID_BASE && norm < KHUSH_APPID_BASE + KHUSH_APPID_RANGE)
        appid_bit_set(b->allow_appid_bits, norm);
    return edit_bank_finish(dst, f, rc);
}

int khush_policy_iso_add(const char *pkg)
{
    if (!pkg || !pkg[0]) return -1;
    size_t len = khush_strlen(pkg);
    if (len == 0 || len >= KHUSH_MAX_PKG_LEN) return -1;
    uint64_t key = khush_pkg_key_u8((const uint8_t *)pkg, (uint32_t)len);

    unsigned long f = khush_os_lock(&g_khush.lock);
    uint32_t dst = 0;
    struct khush_policy_bank *b = edit_bank_begin_locked(&dst, &f);
    if (!b) return edit_bank_finish(dst, f, -3);
    if (khush_iso_pool_contains_key(b, key)) return edit_bank_finish(dst, f, 0);
    if ((uint32_t)b->iso_pool_used + (uint32_t)len + 2U > KHUSH_ISO_POOL_SIZE)
        return edit_bank_finish(dst, f, -2);
    uint16_t pos = b->iso_pool_used;
    b->iso_pool[pos] = (char)(uint8_t)len;
    khush_memcpy(b->iso_pool + pos + 1U, pkg, len);
    b->iso_pool[pos + 1U + len] = '\0';
    b->iso_pool_used = (uint16_t)(pos + (uint16_t)len + 2U);
    b->iso_pkg_count++;
    return edit_bank_finish(dst, f, 0);
}

static int normalize_hidepath(const char *raw_path, char *out_store, size_t cap,
                              uint8_t *is_sd_out, size_t *slen_out)
{
    if (!raw_path || raw_path[0] != '/') return -1;
    char canon[KHUSH_MAX_PATH_LEN];
    size_t clen = khush_canonicalize_path(raw_path, canon, sizeof(canon));
    if (clen < 2) return -1;
    const char *rel = khush_sdcard_rel(canon);
    const char *store = rel ? rel : canon;
    size_t slen = khush_strlen(store);
    if (slen == 0 || slen >= cap) return -1;
    khush_memcpy(out_store, store, slen);
    out_store[slen] = '\0';
    *is_sd_out = rel ? 1 : 0;
    *slen_out = slen;
    return 0;
}

int khush_policy_hidepath_add(const char *raw_path)
{
    char store[KHUSH_MAX_PATH_LEN];
    uint8_t is_sd = 0;
    size_t slen = 0;
    if (normalize_hidepath(raw_path, store, sizeof(store), &is_sd, &slen) != 0) return -1;

    size_t last_slash = 0;
    int has_slash = 0;
    for (size_t i = 0; i < slen; i++) {
        if (store[i] == '/') { last_slash = i; has_slash = 1; }
    }
    uint16_t plen = has_slash ? (uint16_t)((last_slash == 0) ? 1U : last_slash) : 0U;
    uint16_t loff = has_slash ? (uint16_t)(last_slash + 1U) : 0U;
    uint16_t llen = (uint16_t)(slen - loff);

    unsigned long f = khush_os_lock(&g_khush.lock);
    uint32_t dst = 0;
    struct khush_policy_bank *b = edit_bank_begin_locked(&dst, &f);
    if (!b) return edit_bank_finish(dst, f, -3);
    int free_idx = -1;
    for (int i = 0; i < KHUSH_MAX_HIDDEN_PATHS; i++) {
        if (b->hidden_paths[i].used) {
            if (b->hidden_paths[i].is_sdcard == is_sd &&
                b->hidden_paths[i].len == (uint16_t)slen &&
                khush_prefix_ieq(b->hidden_paths[i].path, store, slen))
                return edit_bank_finish(dst, f, 0);
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    if (free_idx < 0) return edit_bank_finish(dst, f, -2);

    struct khush_hidden_path *e = &b->hidden_paths[free_idx];
    khush_bzero(e, sizeof(*e));
    e->is_sdcard = is_sd;
    e->len = (uint16_t)slen;
    e->parent_len = plen;
    e->leaf_off = loff;
    e->leaf_len = llen;
    khush_memcpy(e->path, store, slen);
    e->path[slen] = '\0';
    e->used = 1;
    b->hidden_path_count++;
    return edit_bank_finish(dst, f, 0);
}

int khush_policy_hidepath_del(const char *raw_path)
{
    char store[KHUSH_MAX_PATH_LEN];
    uint8_t is_sd = 0;
    size_t slen = 0;
    if (normalize_hidepath(raw_path, store, sizeof(store), &is_sd, &slen) != 0) return -1;

    unsigned long f = khush_os_lock(&g_khush.lock);
    uint32_t dst = 0;
    struct khush_policy_bank *b = edit_bank_begin_locked(&dst, &f);
    if (!b) return edit_bank_finish(dst, f, -3);
    for (int i = 0; i < KHUSH_MAX_HIDDEN_PATHS; i++) {
        if (b->hidden_paths[i].used &&
            b->hidden_paths[i].is_sdcard == is_sd &&
            b->hidden_paths[i].len == (uint16_t)slen &&
            khush_prefix_ieq(b->hidden_paths[i].path, store, slen)) {
            khush_bzero(&b->hidden_paths[i], sizeof(b->hidden_paths[i]));
            if (b->hidden_path_count > 0) b->hidden_path_count--;
            return edit_bank_finish(dst, f, 0);
        }
    }
    return edit_bank_finish(dst, f, -1);
}

int khush_policy_ino_add_gen(uint32_t dev, uint64_t ino, uint32_t gen,
                             uint32_t owner_appid, int iso_only)
{
    if (dev == 0U || ino == 0ULL) return -1;
    uint32_t owner = owner_appid ? (khush_uid_to_appid(owner_appid) & KHUSH_INO_OWNER_MASK) : 0U;
    uint32_t meta = KHUSH_INO_USED_BIT | (iso_only ? KHUSH_INO_ISO_ONLY_BIT : 0U) | owner;

    unsigned long f = khush_os_lock(&g_khush.lock);
    uint32_t dst = 0;
    struct khush_policy_bank *b = edit_bank_begin_locked(&dst, &f);
    if (!b) return edit_bank_finish(dst, f, -3);
    uint32_t mask = KHUSH_MAX_HIDDEN_INOS - 1U;
    uint32_t slot = (uint32_t)khush_ino_hash(dev, ino) & mask;
    int rc = -2;
    for (uint32_t p = 0; p < KHUSH_MAX_HIDDEN_INOS; p++) {
        struct khush_hidden_ino *e = &b->hidden_inos[(slot + p) & mask];
        if ((e->meta & KHUSH_INO_USED_BIT) == 0U) {
            e->dev = dev;
            e->ino = ino;
            e->gen = gen;
            e->meta = meta;
            b->hidden_ino_count++;
            b->ino_dev_bloom64 |= khush_bloom_bit32(dev);
            rc = 0;
            break;
        }
        if (e->dev == dev && e->ino == ino) {
            /* Explicit hide (iso_only=0) overrides an earlier iso_only entry, preserving owner. */
            if (!iso_only) {
                uint32_t keep_owner = owner ? owner : (e->meta & KHUSH_INO_OWNER_MASK);
                e->meta = KHUSH_INO_USED_BIT | keep_owner;
            }
            if (gen != 0U) e->gen = gen;
            rc = 0;
            break;
        }
    }
    return edit_bank_finish(dst, f, rc);
}

int khush_policy_ino_add_ex(uint32_t dev, uint64_t ino, uint32_t owner_appid, int iso_only)
{
    return khush_policy_ino_add_gen(dev, ino, 0U, owner_appid, iso_only);
}

int khush_policy_ino_add(uint32_t dev, uint64_t ino)
{
    return khush_policy_ino_add_gen(dev, ino, 0U, 0U, 0);
}

void khush_policy_ino_clear(void)
{
    unsigned long f = khush_os_lock(&g_khush.lock);
    uint32_t dst = 0;
    struct khush_policy_bank *b = edit_bank_begin_locked(&dst, &f);
    if (!b) {
        khush_os_unlock(&g_khush.lock, f);
        return;
    }
    khush_bzero(b->hidden_inos, sizeof(b->hidden_inos));
    b->hidden_ino_count = 0;
    b->ino_dev_bloom64 = 0ULL;
    (void)edit_bank_finish(dst, f, 0);
}

int khush_is_hidden_ino_gen_for(uint32_t caller_uid, uint32_t wflags,
                                uint32_t dev, uint64_t ino, uint32_t gen)
{
    if (__builtin_expect(dev == 0U || ino == 0ULL, 0)) return 0;
    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_policy_bank *b = &g_khush.banks[bidx];
    int hit = 0;
    if (b->hidden_ino_count > 0 && (b->ino_dev_bloom64 & khush_bloom_bit32(dev)) != 0ULL) {
        uint32_t mask = KHUSH_MAX_HIDDEN_INOS - 1U;
        uint32_t slot = (uint32_t)khush_ino_hash(dev, ino) & mask;
        for (uint32_t p = 0; p < KHUSH_MAX_HIDDEN_INOS; p++) {
            const struct khush_hidden_ino *e = &b->hidden_inos[(slot + p) & mask];
            if ((e->meta & KHUSH_INO_USED_BIT) == 0U) break;
            if (e->dev == dev && e->ino == ino) {
                if (e->gen != 0U && gen != 0U && e->gen != gen) break;
                uint32_t owner = e->meta & KHUSH_INO_OWNER_MASK;
                uint32_t caller_app = caller_uid ? khush_uid_to_appid(caller_uid) : 0U;
                if (owner != 0U && caller_app != 0U && owner == caller_app) {
                    hit = 0;
                } else if ((e->meta & KHUSH_INO_ISO_ONLY_BIT) == 0U) {
                    hit = 1;
                } else if (wflags & KHUSH_FLAG_ALLOWLIST) {
                    if (owner == 0U || !appid_bit_test(b->allow_appid_bits, owner))
                        hit = 1;
                }
                break;
            }
        }
    }
    khush_policy_bank_release(bidx);
    return hit;
}

int khush_is_hidden_ino_for(uint32_t caller_uid, uint32_t wflags, uint32_t dev, uint64_t ino)
{
    return khush_is_hidden_ino_gen_for(caller_uid, wflags, dev, ino, 0U);
}

int khush_is_hidden_ino(uint32_t dev, uint64_t ino)
{
    return khush_is_hidden_ino_for(0U, 0U, dev, ino);
}

int khush_policy_code_add(uint8_t iface, uint8_t kind, uint32_t code)
{
    if (code == 0 || iface > KHUSH_IFACE_MAX || kind == KHUSH_TX_KIND_NONE || kind > KHUSH_TX_KIND_MAX)
        return -1;
    unsigned long f = khush_os_lock(&g_khush.lock);
    uint32_t cur = __atomic_load_n(&g_khush.codes_active, __ATOMIC_ACQUIRE) & 1U;
    uint32_t dst = g_khush.codes_staging ? (cur ^ 1U) : cur;
    int free_idx = -1;
    for (int i = 0; i < KHUSH_MAX_TX_RULES; i++) {
        if (g_khush.tx_rules[dst][i].used) {
            if (g_khush.tx_rules[dst][i].iface == iface && g_khush.tx_rules[dst][i].code == code) {
                g_khush.tx_rules[dst][i].kind = kind;
                if (code < 256U)
                    __atomic_store_n(&g_khush.tx_code_lut[dst][iface][code], kind, __ATOMIC_RELEASE);
                khush_os_unlock(&g_khush.lock, f);
                return 0;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    if (free_idx < 0) {
        __sync_fetch_and_add(&g_khush.stats.policy_drops, 1);
        khush_os_unlock(&g_khush.lock, f);
        return -2;
    }
    g_khush.tx_rules[dst][free_idx].iface = iface;
    g_khush.tx_rules[dst][free_idx].kind = kind;
    g_khush.tx_rules[dst][free_idx].code = code;
    g_khush.tx_rules[dst][free_idx].used = 1;
    g_khush.tx_rule_counts[dst]++;
    if (code < 256U)
        __atomic_store_n(&g_khush.tx_code_lut[dst][iface][code], kind, __ATOMIC_RELEASE);
    if (!g_khush.codes_staging)
        __atomic_store_n(&g_khush.tx_rule_count, g_khush.tx_rule_counts[dst], __ATOMIC_RELEASE);
    khush_os_unlock(&g_khush.lock, f);
    return 0;
}

uint32_t khush_get_watch_info(uint32_t uid, uint64_t *self_key_out)
{
    if (self_key_out) *self_key_out = 0ULL;
    if (!khush_fast_watch_possible(uid)) return 0U;
    uint32_t app_id = khush_uid_to_appid(uid);
    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_policy_bank *b = &g_khush.banks[bidx];
    uint32_t flags = 0U;
    uint64_t skey = 0ULL;
    uint32_t slot = khush_hash32(app_id) & (KHUSH_WATCH_HT_SIZE - 1U);
    for (uint32_t p = 0; p < KHUSH_WATCH_HT_SIZE; p++) {
        uint8_t raw = b->watch_ht[(slot + p) & (KHUSH_WATCH_HT_SIZE - 1U)];
        if (raw == 0U) break;
        const struct khush_watched_entry *w = &b->watched[raw - 1U];
        if (w->uid == uid) {
            flags = w->flags;
            skey = w->pkg_key;
            break;
        }
        if (w->uid == app_id && flags == 0U) {
            flags = w->flags;
            skey = w->pkg_key;
        }
    }
    khush_policy_bank_release(bidx);
    if (self_key_out) *self_key_out = skey;
    return flags;
}

uint32_t khush_get_watch_flags(uint32_t uid)
{
    return khush_get_watch_info(uid, NULL);
}

int khush_is_uid_hidden_for(uint32_t caller_uid, uint32_t wflags, uint32_t target_uid)
{
    if (target_uid < 10000U || target_uid >= 0x80000000U) return 0;
    uint32_t target_app = khush_uid_to_appid(target_uid);
    if (target_app < 10000U) return 0;
    if (caller_uid != 0U && target_app == khush_uid_to_appid(caller_uid)) return 0;

    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_policy_bank *b = &g_khush.banks[bidx];
    int hit = 0;
    if (target_app < KHUSH_APPID_BASE + KHUSH_APPID_RANGE) {
        if (appid_bit_test(b->hidden_appid_bits, target_app)) {
            hit = 1;
        } else if (wflags & KHUSH_FLAG_ALLOWLIST) {
            hit = !appid_bit_test(b->allow_appid_bits, target_app);
        }
    } else if (b->hidden_count > 0 &&
               (b->uid_bloom64 & khush_bloom_bit32(target_app)) != 0ULL) {
        int seen = 0, total = b->hidden_count;
        for (int i = 0; i < KHUSH_MAX_HIDDEN_PKGS && seen < total; i++) {
            if (!b->hidden[i].used) continue;
            seen++;
            if (b->hidden[i].app_id == target_app) { hit = 1; break; }
        }
    }
    khush_policy_bank_release(bidx);
    return hit;
}

int khush_is_hidden_uid(uint32_t uid)
{
    return khush_is_uid_hidden_for(0U, 0U, uid);
}

int khush_should_hide_prio(uint32_t uid, int which, int who, int expect_which)
{
    if (__builtin_expect(!khush_gate_open(KHUSH_GATE_VFS_PRIO), 1)) return 0;
    if (which != expect_which || who <= 0) return 0;
    if ((uint32_t)who == uid) return 0;
    uint32_t wflags = khush_get_watch_flags(uid);
    if ((wflags & KHUSH_FLAG_VFS_PRIO) == 0U) return 0;
    if (khush_is_uid_hidden_for(uid, wflags, (uint32_t)who)) {
        __sync_fetch_and_add(&g_khush.stats.prio_filtered, 1);
        KHUSH_TRACE(KHUSH_TEV_PRIO, KHUSH_TACT_HIDE, uid, (uint32_t)who, (uint32_t)which, NULL, 0);
        return 1;
    }
    return 0;
}

static int bank_find_hidden_u16(const struct khush_policy_bank *b, const uint16_t *u16,
                                uint32_t len, uint64_t key)
{
    if (b->hidden_count == 0 || key == 0ULL) return -1;
    uint32_t slot = pkg_ht_idx(key, KHUSH_HIDDEN_HT_SIZE - 1U);
    for (uint32_t p = 0; p < KHUSH_HIDDEN_HT_SIZE; p++) {
        uint8_t raw = b->hidden_ht[(slot + p) & (KHUSH_HIDDEN_HT_SIZE - 1U)];
        if (raw == 0U) break;
        const struct khush_hidden_pkg *e = &b->hidden[raw - 1U];
        if (e->pkg_key == key && e->len == (uint16_t)len && khush_u16_eq_ascii(u16, e->ascii, len))
            return (int)(raw - 1U);
    }
    return -1;
}

static int bank_find_hidden_u8(const struct khush_policy_bank *b, const uint8_t *u8,
                               uint32_t len, uint64_t key, int case_insens)
{
    if (b->hidden_count == 0 || key == 0ULL) return -1;
    uint32_t slot = pkg_ht_idx(key, KHUSH_HIDDEN_HT_SIZE - 1U);
    for (uint32_t p = 0; p < KHUSH_HIDDEN_HT_SIZE; p++) {
        uint8_t raw = b->hidden_ht[(slot + p) & (KHUSH_HIDDEN_HT_SIZE - 1U)];
        if (raw == 0U) break;
        const struct khush_hidden_pkg *e = &b->hidden[raw - 1U];
        if (e->pkg_key != key || e->len != (uint16_t)len) continue;
        if (case_insens ? khush_prefix_ieq(e->ascii, (const char *)u8, len)
                        : (khush_memcmp(e->ascii, u8, len) == 0))
            return (int)(raw - 1U);
    }
    return -1;
}

static int is_core_android_name_u8(const uint8_t *s, uint32_t len)
{
    if (len == 7U && khush_memcmp(s, "android", 7U) == 0) return 1;
    if (len > 12U && khush_memcmp(s, "android.uid.", 12U) == 0) return 1;
    return 0;
}

static int is_core_android_name_u16(const uint16_t *s, uint32_t len)
{
    if (len == 7U) return khush_u16_eq_ascii(s, "android", 7U);
    if (len > 12U) return khush_u16_eq_ascii(s, "android.uid.", 12U);
    return 0;
}

static int bank_find_iso_pool_u16(const struct khush_policy_bank *b, const uint16_t *u16, uint32_t len)
{
    if (b->iso_pool_used == 0U || len == 0U || len >= KHUSH_MAX_PKG_LEN) return -1;
    uint32_t pos = 0;
    while (pos + 2U <= b->iso_pool_used) {
        uint8_t n = (uint8_t)b->iso_pool[pos];
        if (n == 0U || pos + 2U + n > b->iso_pool_used) break;
        if (n == len && khush_u16_eq_ascii(u16, b->iso_pool + pos + 1U, len)) return (int)pos;
        pos += (uint32_t)n + 2U;
    }
    return -1;
}

int khush_find_hidden_utf16_idx(const uint16_t *u16, uint32_t len)
{
    if (!u16 || len == 0 || len >= KHUSH_MAX_PKG_LEN) return -1;
    uint64_t key = khush_pkg_key_u16(u16, len);
    uint32_t bidx = khush_policy_bank_acquire();
    int found = bank_find_hidden_u16(&g_khush.banks[bidx], u16, len, key);
    khush_policy_bank_release(bidx);
    return found;
}

int khush_find_hidden_for_u16(uint32_t wflags, uint64_t self_key,
                              const uint16_t *u16, uint32_t len,
                              uint8_t *pkg_idx_out, uint16_t *iso_off_out)
{
    if (pkg_idx_out) *pkg_idx_out = 0xFFU;
    if (iso_off_out) *iso_off_out = 0xFFFFU;
    if (!u16 || len == 0 || len >= KHUSH_MAX_PKG_LEN) return 0;
    uint64_t key = khush_pkg_key_u16(u16, len);
    if (self_key != 0ULL && key == self_key) return 0;
    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_policy_bank *b = &g_khush.banks[bidx];
    int hidx = bank_find_hidden_u16(b, u16, len, key);
    if (hidx >= 0) {
        if (pkg_idx_out) *pkg_idx_out = (uint8_t)hidx;
        khush_policy_bank_release(bidx);
        return 1;
    }
    if ((wflags & KHUSH_FLAG_ALLOWLIST) == 0U) {
        khush_policy_bank_release(bidx);
        return 0;
    }
    int hid = 0;
    if (key != 0ULL && !is_core_android_name_u16(u16, len) &&
        !allow_hash_contains(b, key)) {
        hid = 1;
        int ioff = bank_find_iso_pool_u16(b, u16, len);
        if (ioff >= 0 && iso_off_out) *iso_off_out = (uint16_t)ioff;
    }
    khush_policy_bank_release(bidx);
    return hid;
}

int khush_get_hidden_pkg_by_idx(uint8_t idx, uint32_t expected_len, uint16_t *out_u16)
{
    if (!out_u16 || expected_len == 0 || expected_len >= KHUSH_MAX_PKG_LEN) return -1;
    if ((int)idx >= KHUSH_MAX_HIDDEN_PKGS) return -1;
    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_hidden_pkg *e = &g_khush.banks[bidx].hidden[idx];
    int rc = -1;
    if (e->used && e->len == (uint16_t)expected_len) {
        khush_ascii_to_u16(out_u16, e->ascii, expected_len);
        rc = 0;
    }
    khush_policy_bank_release(bidx);
    return rc;
}

int khush_get_hidden_or_iso_u16(uint8_t pkg_idx, uint16_t iso_off,
                                uint32_t expected_len, uint16_t *out_u16)
{
    if (pkg_idx < KHUSH_MAX_HIDDEN_PKGS)
        return khush_get_hidden_pkg_by_idx(pkg_idx, expected_len, out_u16);
    if (!out_u16 || expected_len == 0 || expected_len >= KHUSH_MAX_PKG_LEN) return -1;
    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_policy_bank *b = &g_khush.banks[bidx];
    int rc = -1;
    if ((uint32_t)iso_off + 2U <= b->iso_pool_used) {
        uint8_t n = (uint8_t)b->iso_pool[iso_off];
        if (n == expected_len && (uint32_t)iso_off + 2U + n <= b->iso_pool_used) {
            khush_ascii_to_u16(out_u16, b->iso_pool + iso_off + 1U, expected_len);
            rc = 0;
        }
    }
    khush_policy_bank_release(bidx);
    return rc;
}

int khush_is_pkg_hidden_for_u16(uint32_t wflags, uint64_t self_key,
                                const uint16_t *u16, uint32_t len)
{
    if (!u16 || len == 0 || len >= KHUSH_MAX_PKG_LEN) return 0;
    uint64_t key = khush_pkg_key_u16(u16, len);
    if (self_key != 0ULL && key == self_key) return 0;
    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_policy_bank *b = &g_khush.banks[bidx];
    int hit = (bank_find_hidden_u16(b, u16, len, key) >= 0);
    if (!hit && (wflags & KHUSH_FLAG_ALLOWLIST) && key != 0ULL &&
        !is_core_android_name_u16(u16, len) &&
        !allow_hash_contains(b, key)) {
        hit = 1;
    }
    khush_policy_bank_release(bidx);
    return hit;
}

int khush_is_pkg_hidden_for_u8(uint32_t wflags, uint64_t self_key,
                               const uint8_t *u8, uint32_t len)
{
    if (!u8 || len == 0 || len >= KHUSH_MAX_PKG_LEN) return 0;
    uint64_t key = khush_pkg_key_u8(u8, len);
    if (self_key != 0ULL && key == self_key) return 0;
    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_policy_bank *b = &g_khush.banks[bidx];
    int hit = (bank_find_hidden_u8(b, u8, len, key, 0) >= 0);
    if (!hit && (wflags & KHUSH_FLAG_ALLOWLIST) && key != 0ULL &&
        !is_core_android_name_u8(u8, len) &&
        !allow_hash_contains(b, key)) {
        hit = 1;
    }
    khush_policy_bank_release(bidx);
    return hit;
}

int khush_is_hidden_utf16(const uint16_t *u16, uint32_t len)
{
    return khush_is_pkg_hidden_for_u16(0U, 0ULL, u16, len);
}

int khush_is_hidden_utf8(const uint8_t *u8, uint32_t len)
{
    return khush_is_pkg_hidden_for_u8(0U, 0ULL, u8, len);
}

int khush_is_authority_hidden_for_u16(uint32_t wflags, uint64_t self_key,
                                      const uint16_t *u16, uint32_t len)
{
    if (!u16 || len == 0) return 0;
    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_policy_bank *b = &g_khush.banks[bidx];
    int hit = 0;
    int seen = 0, total = b->hidden_count;
    for (int i = 0; i < KHUSH_MAX_HIDDEN_PKGS && seen < total; i++) {
        const struct khush_hidden_pkg *e = &b->hidden[i];
        if (!e->used) continue;
        seen++;
        if (self_key != 0ULL && e->pkg_key == self_key) continue;
        if (len < e->len) continue;
        if (khush_u16_eq_ascii(u16, e->ascii, e->len) &&
            (len == e->len || u16[e->len] == (uint16_t)'.')) {
            hit = 1;
            break;
        }
    }
    /* In ALLOWLIST mode, match only installed non-allowed user-app authority prefixes
     * so short/system authorities ("settings", "media", "com.google.android.gsf.*") stay intact. */
    if (!hit && (wflags & KHUSH_FLAG_ALLOWLIST) && b->iso_pool_used > 0U) {
        uint32_t pos = 0;
        while (pos + 2U <= b->iso_pool_used) {
            uint8_t n = (uint8_t)b->iso_pool[pos];
            if (n == 0U || pos + 2U + n > b->iso_pool_used) break;
            if (len >= n && (len == n || u16[n] == (uint16_t)'.') &&
                khush_u16_eq_ascii(u16, b->iso_pool + pos + 1U, n)) {
                uint64_t ikey = khush_pkg_key_u8((const uint8_t *)(b->iso_pool + pos + 1U), n);
                if ((self_key == 0ULL || ikey != self_key) && !allow_hash_contains(b, ikey)) {
                    hit = 1;
                    break;
                }
            }
            pos += (uint32_t)n + 2U;
        }
    }
    khush_policy_bank_release(bidx);
    return hit;
}

int khush_is_hidden_authority_utf16(const uint16_t *u16, uint32_t len)
{
    return khush_is_authority_hidden_for_u16(0U, 0ULL, u16, len);
}

uint8_t khush_lookup_tx_kind(uint8_t iface, uint32_t code)
{
    if (__builtin_expect(code == 0 || iface > KHUSH_IFACE_MAX, 0)) return KHUSH_TX_KIND_NONE;
    uint32_t cidx = __atomic_load_n(&g_khush.codes_active, __ATOMIC_ACQUIRE) & 1U;
    if (__builtin_expect(code < 256U, 1))
        return __atomic_load_n(&g_khush.tx_code_lut[cidx][iface][code], __ATOMIC_RELAXED);
    if (__atomic_load_n(&g_khush.tx_rule_count, __ATOMIC_RELAXED) == 0) return KHUSH_TX_KIND_NONE;
    uint8_t kind = KHUSH_TX_KIND_NONE;
    unsigned long f = khush_os_lock(&g_khush.lock);
    cidx = __atomic_load_n(&g_khush.codes_active, __ATOMIC_ACQUIRE) & 1U;
    for (int i = 0; i < KHUSH_MAX_TX_RULES; i++) {
        if (g_khush.tx_rules[cidx][i].used &&
            g_khush.tx_rules[cidx][i].iface == iface &&
            g_khush.tx_rules[cidx][i].code == code) {
            kind = g_khush.tx_rules[cidx][i].kind;
            break;
        }
    }
    khush_os_unlock(&g_khush.lock, f);
    return kind;
}

static int bank_match_app_token(const struct khush_policy_bank *b, uint32_t wflags,
                                uint64_t self_key, const char *seg, int is_data_app)
{
    int has_dot = 0;
    uint32_t tlen = khush_extract_pkg_token(seg, &has_dot);
    if (tlen == 0U || tlen >= KHUSH_MAX_PKG_LEN) return 0;

    uint64_t key = khush_pkg_key_u8((const uint8_t *)seg, tlen);
    if (self_key != 0ULL && key == self_key) return 0;
    if (bank_find_hidden_u8(b, (const uint8_t *)seg, tlen, key, 1) >= 0)
        return 1;
    if ((wflags & KHUSH_FLAG_ALLOWLIST) == 0U) return 0;

    /* Ignore non-package containers (e.g. /data/app/~~rand==) in ALLOWLIST mode. */
    char c0 = seg[0];
    if (!has_dot || tlen < 3U || !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z')))
        return 0;
    if (is_core_android_name_u8((const uint8_t *)seg, tlen)) return 0;
    if (allow_hash_contains(b, key)) return 0;

    /* Static shared libraries in /data/app append _<versionCode> (e.g. trichromelibrary_677807433). */
    if (is_data_app) {
        uint32_t p = tlen;
        while (p > 0U && seg[p - 1U] >= '0' && seg[p - 1U] <= '9') p--;
        if (p > 3U && p < tlen && seg[p - 1U] == '_') {
            uint32_t slen = p - 1U;
            uint64_t skey = khush_pkg_key_u8((const uint8_t *)seg, slen);
            if (self_key != 0ULL && skey == self_key) return 0;
            if (bank_find_hidden_u8(b, (const uint8_t *)seg, slen, skey, 1) >= 0)
                return 1;
            if (allow_hash_contains(b, skey)) return 0;
        }
    }
    return 1;
}

int khush_match_resolved_path_for(uint32_t uid, uint32_t wflags, const char *abs_path)
{
    if (!abs_path || abs_path[0] != '/') return 0;
    uint64_t self_key = 0ULL;
    int is_iso = (wflags & KHUSH_FLAG_ALLOWLIST) != 0U;
    if (uid != 0U) (void)khush_get_watch_info(uid, &self_key);

    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_policy_bank *b = &g_khush.banks[bidx];
    if (!is_iso && b->hidden_count == 0 && b->hidden_path_count == 0) {
        khush_policy_bank_release(bidx);
        return 0;
    }

    char canon[384];
    int had_ign = 0;
    size_t clen = khush_canonicalize_path_ex(abs_path, canon, sizeof(canon), &had_ign);
    if (clen < 2) {
        khush_policy_bank_release(bidx);
        return 0;
    }

    if (had_ign && (b->hidden_count > 0 || is_iso) && khush_is_android_storage_root(canon)) {
        khush_policy_bank_release(bidx);
        return 1;
    }

    const char *suf = khush_storage_suffix(canon);
    int is_data_app = 0;
    const char *seg = khush_extract_abs_app_segment_ex(canon, suf, &is_data_app);
    if (seg && seg[0] && (b->hidden_count > 0 || is_iso)) {
        if (bank_match_app_token(b, wflags, self_key, seg, is_data_app)) {
            khush_policy_bank_release(bidx);
            return 1;
        }
    }

    if (b->hidden_path_count > 0) {
        const char *sd_rel = khush_sdcard_rel_from_suf(suf);
        int seen = 0, total = b->hidden_path_count;
        for (int i = 0; i < KHUSH_MAX_HIDDEN_PATHS && seen < total; i++) {
            const struct khush_hidden_path *hp = &b->hidden_paths[i];
            if (!hp->used) continue;
            seen++;
            const char *cand = hp->is_sdcard ? sd_rel : canon;
            if (!cand) continue;
            if (khush_prefix_ieq(cand, hp->path, hp->len)) {
                char next = cand[hp->len];
                if (next == '\0' || next == '/') {
                    khush_policy_bank_release(bidx);
                    return 1;
                }
            }
        }
    }

    khush_policy_bank_release(bidx);
    return 0;
}

int khush_match_resolved_path(const char *abs_path)
{
    return khush_match_resolved_path_for(0U, 0U, abs_path);
}

static int dir_slot_find_locked(uint32_t tid)
{
    uint32_t base = dir_tid_hash(tid);
    for (uint32_t k = 0; k < 16U; k++) {
        uint32_t idx = (base + k) & (KHUSH_DIR_SLOTS - 1U);
        if (g_dir_slots[idx].used && g_dir_slots[idx].tid == tid)
            return (int)idx;
    }
    return -1;
}

int khush_tid_set_dir_scope(uint32_t tid, const char *abs_dir_path, uint32_t dir_dev)
{
    if (tid == 0U || !abs_dir_path || abs_dir_path[0] != '/') return 0;

    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_policy_bank *b = &g_khush.banks[bidx];
    int has_iso = (b->union_watch_flags & KHUSH_FLAG_ALLOWLIST) != 0U;
    if (!has_iso && b->hidden_count == 0 && b->hidden_path_count == 0 && b->hidden_ino_count == 0) {
        khush_policy_bank_release(bidx);
        return 0;
    }

    char canon[256];
    size_t clen = khush_canonicalize_path(abs_dir_path, canon, sizeof(canon));
    if (clen == 0) {
        khush_policy_bank_release(bidx);
        return 0;
    }

    uint8_t is_sd = 0;
    uint8_t scope = khush_classify_dir_path(canon, &is_sd);

    if (scope == KHUSH_DIR_SCOPE_NONE && b->hidden_path_count > 0) {
        int seen = 0, total = b->hidden_path_count;
        for (int i = 0; i < KHUSH_MAX_HIDDEN_PATHS && seen < total; i++) {
            const struct khush_hidden_path *hp = &b->hidden_paths[i];
            if (!hp->used) continue;
            seen++;
            if (hp->is_sdcard) continue;
            if (hp->parent_len == (uint16_t)clen &&
                khush_prefix_ieq(hp->path, canon, clen)) {
                scope = KHUSH_DIR_SCOPE_PATH_PARENT;
                break;
            }
        }
    }

    int dev_may_match = (dir_dev != 0U && b->hidden_ino_count > 0 &&
                         (b->ino_dev_bloom64 & khush_bloom_bit32(dir_dev)) != 0ULL);
    khush_policy_bank_release(bidx);
    if (scope == KHUSH_DIR_SCOPE_NONE && !dev_may_match) return 0;

    const char *store_dir = canon;
    if (is_sd) {
        const char *rel = khush_sdcard_rel(canon);
        store_dir = rel ? rel : "";
    }
    size_t slen = khush_strlen(store_dir);
    if (slen >= KHUSH_MAX_PATH_LEN) slen = KHUSH_MAX_PATH_LEN - 1U;

    unsigned long f = khush_os_lock(&g_dir_lock);
    int slot = dir_slot_find_locked(tid);
    if (slot >= 0) {
        if (g_dir_slots[slot].depth < 255U) g_dir_slots[slot].depth++;
        g_dir_slots[slot].gen = ++g_dir_gen;
        khush_os_unlock(&g_dir_lock, f);
        return 1;
    }

    uint32_t base = dir_tid_hash(tid);
    int oldest = (int)base;
    uint32_t oldest_gen = 0xFFFFFFFFU;
    for (uint32_t k = 0; k < 16U; k++) {
        uint32_t idx = (base + k) & (KHUSH_DIR_SLOTS - 1U);
        if (!g_dir_slots[idx].used) {
            slot = (int)idx;
            break;
        }
        if (g_dir_slots[idx].gen < oldest_gen) {
            oldest_gen = g_dir_slots[idx].gen;
            oldest = (int)idx;
        }
    }
    if (slot < 0) slot = oldest;
    int was_used = g_dir_slots[slot].used;
    g_dir_slots[slot].tid = tid;
    g_dir_slots[slot].gen = ++g_dir_gen;
    g_dir_slots[slot].dir_dev = dir_dev;
    g_dir_slots[slot].used = 1;
    g_dir_slots[slot].depth = 1;
    g_dir_slots[slot].scope = scope;
    g_dir_slots[slot].is_sdcard = is_sd;
    g_dir_slots[slot].path_len = (uint16_t)slen;
    if (slen > 0) khush_memcpy(g_dir_slots[slot].dir_path, store_dir, slen);
    g_dir_slots[slot].dir_path[slen] = '\0';
    if (!was_used) __atomic_add_fetch(&g_khush.active_dir_scopes, 1, __ATOMIC_RELAXED);
    khush_os_unlock(&g_dir_lock, f);
    return 1;
}

void khush_tid_clear_dir_scope(uint32_t tid)
{
    if (tid == 0U) return;
    unsigned long f = khush_os_lock(&g_dir_lock);
    int idx = dir_slot_find_locked(tid);
    if (idx >= 0) {
        if (g_dir_slots[idx].depth > 1U) {
            g_dir_slots[idx].depth--;
        } else {
            g_dir_slots[idx].depth = 0;
            g_dir_slots[idx].used = 0;
            __atomic_sub_fetch(&g_khush.active_dir_scopes, 1, __ATOMIC_RELAXED);
        }
    }
    khush_os_unlock(&g_dir_lock, f);
}

static int tid_get_dir_scope(uint32_t tid, uint32_t *dev_out, uint8_t *scope_out,
                             uint8_t *is_sd_out, char *dir_out, size_t dir_cap)
{
    int found = 0;
    unsigned long f = khush_os_lock(&g_dir_lock);
    int idx = dir_slot_find_locked(tid);
    if (idx >= 0) {
        if (dev_out) *dev_out = g_dir_slots[idx].dir_dev;
        *scope_out = g_dir_slots[idx].scope;
        *is_sd_out = g_dir_slots[idx].is_sdcard;
        if (dir_out && dir_cap > 0) {
            size_t n = g_dir_slots[idx].path_len;
            if (n >= dir_cap) n = dir_cap - 1U;
            if (n > 0) khush_memcpy(dir_out, g_dir_slots[idx].dir_path, n);
            dir_out[n] = '\0';
        }
        found = 1;
    }
    khush_os_unlock(&g_dir_lock, f);
    return found;
}

int khush_match_scoped_dirent_for(uint32_t uid, uint32_t wflags, uint64_t self_key,
                                  uint8_t dir_scope, uint8_t dir_is_sdcard,
                                  const char *dir_path, const char *d_name, int namlen)
{
    (void)uid;
    if (dir_scope == KHUSH_DIR_SCOPE_NONE || !d_name || namlen <= 0) return 0;
    if (d_name[0] == '.' && (namlen == 1 || (namlen == 2 && d_name[1] == '.'))) return 0;
    int is_iso = (wflags & KHUSH_FLAG_ALLOWLIST) != 0U;

    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_policy_bank *b = &g_khush.banks[bidx];
    if (!is_iso && b->hidden_count == 0 && b->hidden_path_count == 0) {
        khush_policy_bank_release(bidx);
        return 0;
    }

    char name_buf[256];
    size_t nlen = (size_t)namlen;
    if (nlen >= sizeof(name_buf)) nlen = sizeof(name_buf) - 1U;
    khush_memcpy(name_buf, d_name, nlen);
    name_buf[nlen] = '\0';

    size_t dlen = dir_path ? khush_strlen(dir_path) : 0U;
    int hit = 0;

    if (dir_scope == KHUSH_DIR_SCOPE_PKG_PARENT && (b->hidden_count > 0 || is_iso)) {
        int is_data_app = (dir_path && khush_prefix_eq(dir_path, "/data/app", 9));
        hit = bank_match_app_token(b, wflags, self_key, name_buf, is_data_app);
    }
    if (!hit && b->hidden_path_count > 0 &&
        (dir_scope == KHUSH_DIR_SCOPE_SDCARD || dir_scope == KHUSH_DIR_SCOPE_PATH_PARENT ||
         dir_scope == KHUSH_DIR_SCOPE_PKG_PARENT)) {
        int seen = 0, total = b->hidden_path_count;
        for (int i = 0; i < KHUSH_MAX_HIDDEN_PATHS && seen < total; i++) {
            const struct khush_hidden_path *hp = &b->hidden_paths[i];
            if (!hp->used) continue;
            seen++;
            if (hp->leaf_len == 0 || (size_t)hp->leaf_len != nlen) continue;
            if (hp->is_sdcard != dir_is_sdcard) continue;
            if ((size_t)hp->parent_len != dlen) continue;
            if (dlen > 0 && !khush_prefix_ieq(dir_path, hp->path, dlen)) continue;
            if (khush_prefix_ieq(name_buf, hp->path + hp->leaf_off, hp->leaf_len)) {
                hit = 1;
                break;
            }
        }
    }
    khush_policy_bank_release(bidx);
    return hit;
}

int khush_match_scoped_dirent(uint8_t dir_scope, uint8_t dir_is_sdcard,
                              const char *dir_path, const char *d_name, int namlen)
{
    return khush_match_scoped_dirent_for(0U, 0U, 0ULL, dir_scope, dir_is_sdcard,
                                         dir_path, d_name, namlen);
}

int khush_should_hide_filldir(uint32_t uid, uint32_t tid, uint64_t entry_ino,
                              const char *name, int namlen)
{
    if (__builtin_expect(!khush_gate_open(KHUSH_GATE_VFS_DENTS) || !khush_has_active_dir_scopes(), 1))
        return 0;
    uint64_t self_key = 0ULL;
    uint32_t wflags = khush_get_watch_info(uid, &self_key);
    if ((wflags & KHUSH_FLAG_VFS_DENTS) == 0U) return 0;

    uint32_t dir_dev = 0;
    uint8_t scope = KHUSH_DIR_SCOPE_NONE;
    uint8_t is_sd = 0;
    char dir_path[KHUSH_MAX_PATH_LEN];
    int has_scope = tid_get_dir_scope(tid, &dir_dev, &scope, &is_sd, dir_path, sizeof(dir_path));

    if (dir_dev != 0U && entry_ino != 0ULL &&
        khush_is_hidden_ino_for(uid, wflags, dir_dev, entry_ino)) {
        __sync_fetch_and_add(&g_khush.stats.dents_filtered, 1);
        KHUSH_TRACE(KHUSH_TEV_DENTS, KHUSH_TACT_HIDE, uid, dir_dev, (uint32_t)entry_ino,
                    name, namlen > 0 ? (size_t)namlen : 0U);
        return 1;
    }
    if (!has_scope || scope == KHUSH_DIR_SCOPE_NONE) return 0;

    if (khush_match_scoped_dirent_for(uid, wflags, self_key, scope, is_sd, dir_path, name, namlen)) {
        __sync_fetch_and_add(&g_khush.stats.dents_filtered, 1);
        KHUSH_TRACE(KHUSH_TEV_DENTS, KHUSH_TACT_HIDE, uid, (uint32_t)scope, (uint32_t)is_sd,
                    name, namlen > 0 ? (size_t)namlen : 0U);
        return 1;
    }
    return 0;
}

static __attribute__((__noinline__)) int classify_dirent_dir(
    uint32_t wflags, const char *abs_dir_path, uint32_t dir_dev,
    uint8_t *scope_out, uint8_t *is_sd_out, int *dev_may_match_out,
    char *store_dir_out, size_t store_dir_cap)
{
    char canon[256];
    size_t clen = khush_canonicalize_path(abs_dir_path, canon, sizeof(canon));
    if (clen == 0U) return 0;

    uint8_t is_sd = 0;
    uint8_t scope = khush_classify_dir_path(canon, &is_sd);
    int dev_may_match = 0;

    uint32_t bidx = khush_policy_bank_acquire();
    const struct khush_policy_bank *b = &g_khush.banks[bidx];
    int has_iso = (wflags & KHUSH_FLAG_ALLOWLIST) != 0U;
    if (!has_iso && b->hidden_count == 0 && b->hidden_path_count == 0 && b->hidden_ino_count == 0) {
        khush_policy_bank_release(bidx);
        return 0;
    }
    if (scope == KHUSH_DIR_SCOPE_NONE && b->hidden_path_count > 0) {
        int seen = 0, total = b->hidden_path_count;
        for (int i = 0; i < KHUSH_MAX_HIDDEN_PATHS && seen < total; i++) {
            const struct khush_hidden_path *hp = &b->hidden_paths[i];
            if (!hp->used) continue;
            seen++;
            if (hp->is_sdcard) continue;
            if (hp->parent_len == (uint16_t)clen &&
                khush_prefix_ieq(hp->path, canon, clen)) {
                scope = KHUSH_DIR_SCOPE_PATH_PARENT;
                break;
            }
        }
    }
    dev_may_match = (dir_dev != 0U && b->hidden_ino_count > 0 &&
                     (b->ino_dev_bloom64 & khush_bloom_bit32(dir_dev)) != 0ULL);
    khush_policy_bank_release(bidx);

    if (scope == KHUSH_DIR_SCOPE_NONE && !dev_may_match) return 0;

    const char *store_dir = canon;
    if (is_sd) {
        const char *rel = khush_sdcard_rel(canon);
        store_dir = rel ? rel : "";
    }
    size_t slen = khush_strlen(store_dir);
    if (slen >= store_dir_cap) slen = store_dir_cap - 1U;
    if (slen > 0U) khush_memcpy(store_dir_out, store_dir, slen);
    store_dir_out[slen] = '\0';

    *scope_out = scope;
    *is_sd_out = is_sd;
    *dev_may_match_out = dev_may_match;
    return 1;
}

int khush_filter_dirents_user(uint32_t uid, uint32_t wflags, uint64_t self_key,
                              const char *abs_dir_path, uint32_t dir_dev,
                              void *ubuf, size_t nread, size_t *new_len_out)
{
    if (!ubuf || !new_len_out || nread < 20U || !abs_dir_path || abs_dir_path[0] != '/')
        return 0;

    uint8_t scope = KHUSH_DIR_SCOPE_NONE;
    uint8_t is_sd = 0;
    int dev_may_match = 0;
    char store_dir[KHUSH_MAX_PATH_LEN];
    if (!classify_dirent_dir(wflags, abs_dir_path, dir_dev, &scope, &is_sd,
                             &dev_may_match, store_dir, sizeof(store_dir)))
        return 0;

    uint8_t ent[128];
    size_t rpos = 0U, wpos = 0U;
    uint64_t hidden_cnt = 0ULL;
    const size_t name_off = offsetof(struct khush_linux_dirent64, d_name);
    int copy_err = 0;

    while (rpos + name_off + 1U <= nread) {
        if (khush_os_copy_from_user(ent, (const uint8_t *)ubuf + rpos, 20U) != 0) {
            copy_err = 1;
            break;
        }
        uint64_t d_ino = 0ULL;
        uint16_t reclen = 0U;
        khush_memcpy(&d_ino, ent, 8U);
        khush_memcpy(&reclen, ent + 16U, 2U);
        if (reclen < name_off + 1U || (size_t)reclen > 4096U ||
            (size_t)reclen > nread - rpos) {
            break;
        }
        size_t first = ((size_t)reclen <= sizeof(ent)) ? (size_t)reclen : sizeof(ent);
        if (first > 20U &&
            khush_os_copy_from_user(ent + 20U, (const uint8_t *)ubuf + rpos + 20U, first - 20U) != 0) {
            copy_err = 1;
            break;
        }

        size_t max_n = first - name_off;
        size_t namlen = 0U;
        while (namlen < max_n && ent[name_off + namlen] != '\0') namlen++;
        const char *dname = (const char *)(ent + name_off);

        int hide = 0;
        if (dev_may_match && d_ino != 0ULL &&
            khush_is_hidden_ino_for(uid, wflags, dir_dev, d_ino)) {
            hide = 1;
        } else if (scope != KHUSH_DIR_SCOPE_NONE && namlen > 0U &&
                   khush_match_scoped_dirent_for(uid, wflags, self_key, scope, is_sd,
                                                 store_dir, dname, (int)namlen)) {
            hide = 1;
        }

        if (hide) {
            hidden_cnt++;
            KHUSH_TRACE(KHUSH_TEV_DENTS, KHUSH_TACT_HIDE, uid, dir_dev, (uint32_t)d_ino,
                        dname, namlen);
        } else {
            if (wpos != rpos) {
                if (khush_os_copy_to_user((uint8_t *)ubuf + wpos, ent, first) != 0) {
                    copy_err = 1;
                    break;
                }
                size_t moved = first;
                while (moved < (size_t)reclen) {
                    size_t chunk = (size_t)reclen - moved;
                    if (chunk > sizeof(ent)) chunk = sizeof(ent);
                    if (khush_os_copy_from_user(ent, (const uint8_t *)ubuf + rpos + moved, chunk) != 0 ||
                        khush_os_copy_to_user((uint8_t *)ubuf + wpos + moved, ent, chunk) != 0) {
                        copy_err = 1;
                        break;
                    }
                    moved += chunk;
                }
                if (copy_err) break;
            }
            wpos += reclen;
        }
        rpos += reclen;
    }

    if (hidden_cnt == 0ULL) return 0;
    if (!copy_err && rpos < nread) {
        size_t tail = nread - rpos;
        size_t copied = 0U;
        while (copied < tail) {
            size_t chunk = tail - copied;
            if (chunk > sizeof(ent)) chunk = sizeof(ent);
            if (khush_os_copy_from_user(ent, (const uint8_t *)ubuf + rpos + copied, chunk) != 0 ||
                khush_os_copy_to_user((uint8_t *)ubuf + wpos + copied, ent, chunk) != 0) {
                copy_err = 1;
                break;
            }
            copied += chunk;
        }
        if (!copy_err) wpos += tail;
    }
    /* If a copy failed after partial compaction, return the clean last valid dirent boundary
     * (`wpos`) instead of returning 0 with a half-overwritten user buffer. */
    __sync_fetch_and_add(&g_khush.stats.dents_filtered, hidden_cnt);
    *new_len_out = wpos;
    return 1;
}

void khush_arm_log_suppress(uint32_t uid)
{
    if (uid < 10000U || (khush_get_watch_flags(uid) & KHUSH_FLAG_VFS_LOGV) == 0U) return;
    uint32_t app_id = khush_uid_to_appid(uid);
    unsigned long f = khush_os_lock(&g_khush.log_lock);
    int free_idx = -1;
    for (int i = 0; i < KHUSH_MAX_WATCHED_UIDS; i++) {
        if (g_khush.log_suppress[i].used && g_khush.log_suppress[i].uid == app_id) {
            if (g_khush.log_suppress[i].budget == 0)
                __atomic_add_fetch(&g_khush.log_suppress_total, 1, __ATOMIC_RELEASE);
            g_khush.log_suppress[i].budget = 4;
            khush_os_unlock(&g_khush.log_lock, f);
            return;
        }
        if (!g_khush.log_suppress[i].used && free_idx < 0) free_idx = i;
    }
    if (free_idx >= 0) {
        g_khush.log_suppress[free_idx].uid = app_id;
        g_khush.log_suppress[free_idx].budget = 4;
        g_khush.log_suppress[free_idx].used = 1;
        __atomic_add_fetch(&g_khush.log_suppress_total, 1, __ATOMIC_RELEASE);
    }
    khush_os_unlock(&g_khush.log_lock, f);
}

struct khush_iovec   { uint64_t iov_base; uint64_t iov_len; };
struct khush_iovec32 { uint32_t iov_base; uint32_t iov_len; };

int khush_should_suppress_writev_ex(uint32_t uid, const void *iov_uaddr, int iovcnt,
                                    int is_compat, long *ret_len_out)
{
    if (!iov_uaddr || iovcnt < 3 || iovcnt > 8 || uid < 10000U) return 0;

    uint32_t app_id = khush_uid_to_appid(uid);
    int widx = -1;
    unsigned long f = khush_os_lock(&g_khush.log_lock);
    for (int i = 0; i < KHUSH_MAX_WATCHED_UIDS; i++) {
        if (g_khush.log_suppress[i].used && g_khush.log_suppress[i].uid == app_id &&
            g_khush.log_suppress[i].budget > 0) {
            widx = i;
            break;
        }
    }
    khush_os_unlock(&g_khush.log_lock, f);
    if (widx < 0) return 0;

    struct khush_iovec vecs[8];
    if (is_compat) {
        struct khush_iovec32 v32[8];
        if (khush_os_copy_from_user(v32, iov_uaddr, (size_t)iovcnt * sizeof(struct khush_iovec32)) != 0)
            return 0;
        for (int i = 0; i < iovcnt; i++) {
            vecs[i].iov_base = v32[i].iov_base;
            vecs[i].iov_len  = v32[i].iov_len;
        }
    } else {
        if (khush_os_copy_from_user(vecs, iov_uaddr, (size_t)iovcnt * sizeof(struct khush_iovec)) != 0)
            return 0;
    }

    static const char pls_tag[] = "ParceledListSlice";
    const size_t tlen = sizeof(pls_tag) - 1U;
    int matched = 0;
    long total_bytes = 0;
    for (int i = 0; i < iovcnt; i++) {
        if (vecs[i].iov_len > (1ULL << 20)) return 0;
        total_bytes += (long)vecs[i].iov_len;
        if (!matched && vecs[i].iov_base && vecs[i].iov_len >= tlen && vecs[i].iov_len <= 32U) {
            char tag[32];
            if (khush_os_copy_from_user(tag, (const void *)(uintptr_t)vecs[i].iov_base, tlen) == 0 &&
                khush_memcmp(tag, pls_tag, tlen) == 0) {
                matched = 1;
            }
        }
    }
    if (!matched) return 0;

    f = khush_os_lock(&g_khush.log_lock);
    if (g_khush.log_suppress[widx].used && g_khush.log_suppress[widx].uid == app_id &&
        g_khush.log_suppress[widx].budget > 0) {
        g_khush.log_suppress[widx].budget--;
        if (g_khush.log_suppress[widx].budget == 0) {
            g_khush.log_suppress[widx].used = 0;
            if (__atomic_load_n(&g_khush.log_suppress_total, __ATOMIC_RELAXED) > 0)
                __atomic_sub_fetch(&g_khush.log_suppress_total, 1, __ATOMIC_RELEASE);
        }
    }
    khush_os_unlock(&g_khush.log_lock, f);

    __sync_fetch_and_add(&g_khush.stats.logs_suppressed, 1);
    KHUSH_TRACE(KHUSH_TEV_LOG, KHUSH_TACT_HIDE, uid, (uint32_t)iovcnt, (uint32_t)total_bytes, NULL, 0);
    if (ret_len_out) *ret_len_out = total_bytes;
    return 1;
}
