/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "core.h"

static const char *skip_ws(const char *s)
{
    while (s && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')) s++;
    return s;
}

static const char *parse_u64(const char *s, uint64_t *out)
{
    s = skip_ws(s);
    if (!s || *s < '0' || *s > '9') return NULL;
    uint64_t v = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
        while ((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'f') || (*s >= 'A' && *s <= 'F')) {
            uint64_t d = (*s <= '9') ? (uint64_t)(*s - '0')
                       : (*s <= 'F') ? (uint64_t)(*s - 'A' + 10)
                                     : (uint64_t)(*s - 'a' + 10);
            v = (v << 4) | d;
            s++;
        }
    } else {
        while (*s >= '0' && *s <= '9') {
            v = v * 10ULL + (uint64_t)(*s - '0');
            s++;
        }
    }
    *out = v;
    return s;
}

static const char *parse_u32(const char *s, uint32_t *out)
{
    uint64_t v = 0;
    const char *r = parse_u64(s, &v);
    if (!r) return NULL;
    *out = (uint32_t)v;
    return r;
}

static const char *parse_tok(const char *s, char *dst, size_t cap)
{
    s = skip_ws(s);
    if (!s || !*s) return NULL;
    size_t i = 0;
    while (*s && *s != ' ' && *s != '\t' && *s != '\r' && *s != '\n') {
        if (i + 1 < cap) dst[i++] = *s;
        s++;
    }
    dst[i] = '\0';
    return (i > 0) ? s : NULL;
}

static size_t put_str(char *dst, size_t pos, size_t cap, const char *s)
{
    if (!dst || cap == 0) return 0;
    while (*s && pos + 1 < cap) dst[pos++] = *s++;
    dst[pos] = '\0';
    return pos;
}

static size_t put_u64(char *dst, size_t pos, size_t cap, uint64_t val)
{
    char tmp[24];
    int n = 0;
    if (val == 0) {
        tmp[n++] = '0';
    } else {
        while (val > 0 && n < 23) {
            tmp[n++] = (char)('0' + (val % 10ULL));
            val /= 10ULL;
        }
    }
    while (n > 0 && pos + 1 < cap) dst[pos++] = tmp[--n];
    if (dst && cap > 0) dst[pos] = '\0';
    return pos;
}

static void set_reply(char *out, size_t cap, const char *msg)
{
    if (!out || cap == 0) return;
    put_str(out, 0, cap, msg);
}

#ifdef KHUSH_DEBUG
static struct {
    khush_lock_t          lock;
    uint32_t              next_seq;
    struct khush_trace_ev ring[KHUSH_TRACE_SLOTS];
} g_khush_trace;

void khush_trace_init(void)
{
    khush_bzero(&g_khush_trace, sizeof(g_khush_trace));
}

void khush_trace_clear(void)
{
    unsigned long f = khush_os_lock(&g_khush_trace.lock);
    __atomic_store_n(&g_khush_trace.next_seq, 0U, __ATOMIC_RELAXED);
    khush_bzero(g_khush_trace.ring, sizeof(g_khush_trace.ring));
    khush_os_unlock(&g_khush_trace.lock, f);
}

void khush_trace_push(uint8_t cat, uint8_t act, uint32_t uid,
                      uint32_t a, uint32_t b, const char *tag, size_t tag_len)
{
    struct khush_trace_ev ev;
    khush_bzero(&ev, sizeof(ev));
    ev.uid = uid;
    ev.a   = a;
    ev.b   = b;
    ev.cat = cat;
    ev.act = act;
    if (tag) {
        size_t n = tag_len;
        if (n == 0U) {
            while (n < 256U && tag[n]) n++;
        }
        const char *src = tag;
        if (n >= KHUSH_TRACE_TAG_MAX) {
            src += n - (KHUSH_TRACE_TAG_MAX - 1U);
            n = KHUSH_TRACE_TAG_MAX - 1U;
        }
        for (size_t i = 0; i < n; i++) {
            unsigned char c = (unsigned char)src[i];
            ev.tag[i] = (c >= 0x20U && c <= 0x7EU) ? (char)c : '?';
        }
        ev.tag[n] = '\0';
        ev.tag_len = (uint8_t)n;
    }

    unsigned long f = khush_os_lock(&g_khush_trace.lock);
    uint32_t seq = __atomic_load_n(&g_khush_trace.next_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_khush_trace.next_seq, seq + 1U, __ATOMIC_RELAXED);
    ev.seq = seq;
    khush_memcpy(&g_khush_trace.ring[seq & KHUSH_TRACE_MASK], &ev, sizeof(ev));
    khush_os_unlock(&g_khush_trace.lock, f);
}

static const char *trace_cat_name(uint8_t c)
{
    static const char *const names[] = {
        "?", "init", "calib", "binder", "vfs", "ino", "dents", "prio", "log", "err"
    };
    return (c < sizeof(names) / sizeof(names[0])) ? names[c] : "?";
}

static const char *trace_act_name(uint8_t a)
{
    static const char *const names[] = {
        "ok", "hide", "skip", "exc", "null", "fail"
    };
    return (a < sizeof(names) / sizeof(names[0])) ? names[a] : "?";
}

static size_t format_trace_line(char *dst, size_t cap, const struct khush_trace_ev *ev)
{
    size_t n = 0;
    n = put_str(dst, n, cap, "#");
    n = put_u64(dst, n, cap, ev->seq);
    n = put_str(dst, n, cap, " ");
    n = put_str(dst, n, cap, trace_cat_name(ev->cat));
    n = put_str(dst, n, cap, " ");
    n = put_str(dst, n, cap, trace_act_name(ev->act));
    n = put_str(dst, n, cap, " u=");
    n = put_u64(dst, n, cap, ev->uid);
    n = put_str(dst, n, cap, " a=");
    n = put_u64(dst, n, cap, ev->a);
    n = put_str(dst, n, cap, " b=");
    n = put_u64(dst, n, cap, ev->b);
    if (ev->tag_len > 0U) {
        n = put_str(dst, n, cap, " ");
        n = put_str(dst, n, cap, ev->tag);
    }
    n = put_str(dst, n, cap, "\n");
    return n;
}

static long format_trace(const char *arg, char *out, size_t cap)
{
    if (!out || cap < 36U) return -1;
    uint32_t want = 0U;
    (void)parse_u32(arg, &want);

    const size_t hdr_reserve = 34U;
    size_t body_cap = cap - hdr_reserve;
    if (body_cap > 464U) body_cap = 464U;

    uint32_t head = 0U, dropped = 0U, first_seq = 0U, emitted = 0U;
    size_t blen = 0U;

    for (uint32_t i = 0; i < 6U; i++) {
        struct khush_trace_ev ev;
        int got_one = 0;
        unsigned long f = khush_os_lock(&g_khush_trace.lock);
        uint32_t cur_head = __atomic_load_n(&g_khush_trace.next_seq, __ATOMIC_RELAXED);
        uint32_t oldest = (cur_head > KHUSH_TRACE_SLOTS) ? (cur_head - KHUSH_TRACE_SLOTS) : 0U;
        if (i == 0U) {
            head = cur_head;
            if (want < oldest) {
                dropped = oldest - want;
                want = oldest;
            }
        }
        if (want >= oldest && want < cur_head) {
            khush_memcpy(&ev, &g_khush_trace.ring[want & KHUSH_TRACE_MASK], sizeof(ev));
            if (ev.seq == want) {
                got_one = 1;
                want++;
            }
        }
        khush_os_unlock(&g_khush_trace.lock, f);
        if (!got_one) break;

        char line[120];
        size_t llen = format_trace_line(line, sizeof(line), &ev);
        if (blen + llen + 1U > body_cap) {
            if (emitted == 0U && body_cap > 2U) {
                first_seq = ev.seq;
                khush_memcpy(out + hdr_reserve, line, body_cap - 2U);
                out[hdr_reserve + body_cap - 2U] = '\n';
                blen = body_cap - 1U;
                emitted = 1U;
            }
            break;
        }
        if (emitted == 0U) first_seq = ev.seq;
        khush_memcpy(out + hdr_reserve + blen, line, llen);
        blen += llen;
        emitted++;
    }

    if (emitted == 0U) {
        size_t n = put_str(out, 0, cap, "eof seq=");
        (void)put_u64(out, n, cap, head);
        return 0;
    }

    char hdr[36];
    size_t hlen = put_str(hdr, 0, sizeof(hdr), "next=");
    hlen = put_u64(hdr, hlen, sizeof(hdr), first_seq + emitted);
    if (dropped > 0U) {
        hlen = put_str(hdr, hlen, sizeof(hdr), " drop=");
        hlen = put_u64(hdr, hlen, sizeof(hdr), dropped);
    }
    hlen = put_str(hdr, hlen, sizeof(hdr), "\n");
    if (hlen > hdr_reserve) hlen = hdr_reserve;

    for (size_t k = 0; k < blen; k++) out[hlen + k] = out[hdr_reserve + k];
    khush_memcpy(out, hdr, hlen);
    out[hlen + blen] = '\0';
    return 0;
}
#endif

static long format_status(char *out, size_t cap)
{
    static const struct {
        const char *key;
        uint32_t    off;
        uint8_t     size;
    } fields[] = {
        { " enabled=",       (uint32_t)offsetof(struct khush_state, enabled),              4 },
        { " binder=",        (uint32_t)offsetof(struct khush_state, binder_active),        4 },
        { " vfs=",           (uint32_t)offsetof(struct khush_state, vfs_mode),             4 },
        { " dents=",         (uint32_t)offsetof(struct khush_state, dents_active),         4 },
        { " prio=",          (uint32_t)offsetof(struct khush_state, prio_mask),            4 },
        { " logv=",          (uint32_t)offsetof(struct khush_state, writev_active),        4 },
        { " calib=",         (uint32_t)offsetof(struct khush_state, ino_calib_ok),         4 },
        { " tcalib=",        (uint32_t)offsetof(struct khush_state, task_calib_ok),        4 },
        { " watched=",       (uint32_t)offsetof(struct khush_state, watched_count),        4 },
        { " hidden=",        (uint32_t)offsetof(struct khush_state, hidden_count),         4 },
        { " paths=",         (uint32_t)offsetof(struct khush_state, hidden_path_count),    4 },
        { " inos=",          (uint32_t)offsetof(struct khush_state, hidden_ino_count),     4 },
        { " codes=",         (uint32_t)offsetof(struct khush_state, tx_rule_count),        4 },
        { " tx_seen=",       (uint32_t)offsetof(struct khush_state, stats.tx_seen),        8 },
        { " pkg_hushed=",    (uint32_t)offsetof(struct khush_state, stats.pkg_rewritten),  8 },
        { " uid_hushed=",    (uint32_t)offsetof(struct khush_state, stats.uid_rewritten),  8 },
        { " intent_hushed=", (uint32_t)offsetof(struct khush_state, stats.intent_rewritten), 8 },
        { " bulk_stripped=", (uint32_t)offsetof(struct khush_state, stats.bulk_stripped),  8 },
        { " reply_hushed=",  (uint32_t)offsetof(struct khush_state, stats.reply_hushed),   8 },
        { " excised=",       (uint32_t)offsetof(struct khush_state, stats.slice_excised),  8 },
        { " exc_fixed=",     (uint32_t)offsetof(struct khush_state, stats.exc_restored),   8 },
        { " single_null=",   (uint32_t)offsetof(struct khush_state, stats.single_nulled),  8 },
        { " vfs_hushed=",    (uint32_t)offsetof(struct khush_state, stats.vfs_filtered),   8 },
        { " ino_hushed=",    (uint32_t)offsetof(struct khush_state, stats.ino_filtered),   8 },
        { " dents_hushed=",  (uint32_t)offsetof(struct khush_state, stats.dents_filtered), 8 },
        { " prio_hushed=",   (uint32_t)offsetof(struct khush_state, stats.prio_filtered),  8 },
        { " logs_hushed=",   (uint32_t)offsetof(struct khush_state, stats.logs_suppressed), 8 },
        { " gate=",          (uint32_t)offsetof(struct khush_state, fast_gate),            4 },
        { " armed=",         (uint32_t)offsetof(struct khush_state, probes_armed),         4 },
        { " allowed=",       (uint32_t)offsetof(struct khush_state, allow_count),          4 },
        { " iso=",           (uint32_t)offsetof(struct khush_state, iso_pkg_count),        4 },
    };

    const uint8_t *base = (const uint8_t *)&g_khush;
    size_t n = 0;
    if (out && cap > 0) out[0] = '\0';
    n = put_str(out, n, cap, "ver=");
    n = put_str(out, n, cap, KHUSH_VERSION);
    n = put_str(out, n, cap, " backend=");
    n = put_str(out, n, cap, khush_os_backend_name());
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        uint64_t v = 0;
        if (fields[i].size == 8) {
            v = __atomic_load_n((const uint64_t *)(base + fields[i].off), __ATOMIC_RELAXED);
        } else {
            v = __atomic_load_n((const uint32_t *)(base + fields[i].off), __ATOMIC_RELAXED);
        }
        n = put_str(out, n, cap, fields[i].key);
        n = put_u64(out, n, cap, v);
    }
    uint32_t sdk = __atomic_load_n(&g_khush.sdk_int, __ATOMIC_RELAXED);
    if (sdk > 0U) {
        n = put_str(out, n, cap, " sdk=");
        n = put_u64(out, n, cap, sdk);
    }
    uint64_t drops = __atomic_load_n(&g_khush.stats.policy_drops, __ATOMIC_RELAXED);
    if (drops > 0ULL) {
        n = put_str(out, n, cap, " drops=");
        n = put_u64(out, n, cap, drops);
    }
#ifdef KHUSH_DEBUG
    n = put_str(out, n, cap, " debug=1 trace_seq=");
    n = put_u64(out, n, cap, __atomic_load_n(&g_khush_trace.next_seq, __ATOMIC_RELAXED));
#endif
    return 0;
}

long khush_ctl_exec(const char *cmdline, char *out, size_t cap)
{
    if (!cmdline || !cmdline[0]) {
        set_reply(out, cap, "err: empty");
        return -1;
    }

    char cmd[24];
    const char *p = parse_tok(cmdline, cmd, sizeof(cmd));
    if (!p) {
        set_reply(out, cap, "err: syntax");
        return -1;
    }

    if (khush_strcmp(cmd, "status") == 0) return format_status(out, cap);

    if (khush_strcmp(cmd, "trace") == 0) {
#ifdef KHUSH_DEBUG
        return format_trace(p, out, cap);
#else
        set_reply(out, cap, "err: debug disabled");
        return -1;
#endif
    }

    if (khush_strcmp(cmd, "trace_clear") == 0) {
#ifdef KHUSH_DEBUG
        khush_trace_clear();
        set_reply(out, cap, "ok");
        return 0;
#else
        set_reply(out, cap, "err: debug disabled");
        return -1;
#endif
    }

    if (khush_strcmp(cmd, "probe_sync") == 0) {
        if (khush_os_probes_synced()) {
            set_reply(out, cap, "ok");
            return 0;
        }
        set_reply(out, cap, "pending");
        return -11;
    }

    static const struct { const char *name; void (*fn)(void); } void_cmds[] = {
        { "tx_begin",     khush_policy_tx_begin },
        { "tx_commit",    khush_policy_tx_commit },
        { "tx_abort",     khush_policy_tx_abort },
        { "clear",        khush_policy_clear },
        { "codes_begin",  khush_policy_codes_begin },
        { "codes_commit", khush_policy_codes_commit },
        { "codes_abort",  khush_policy_codes_abort },
        { "reset_codes",  khush_policy_reset_codes },
        { "clear_ino",    khush_policy_ino_clear },
    };
    for (size_t i = 0; i < sizeof(void_cmds) / sizeof(void_cmds[0]); i++) {
        if (khush_strcmp(cmd, void_cmds[i].name) == 0) {
            void_cmds[i].fn();
            set_reply(out, cap, "ok");
            return 0;
        }
    }

    static const struct {
        const char *name;
        int (*fn)(const char *);
        const char *usage;
    } str_cmds[] = {
        { "unhide",     khush_policy_hide_del,     "err: unhide <pkg>" },
        { "hidepath",   khush_policy_hidepath_add, "err: hidepath </path>" },
        { "unhidepath", khush_policy_hidepath_del, "err: unhidepath </path>" },
        { "iso_pkg",    khush_policy_iso_add,      "err: iso_pkg <pkg>" },
    };
    for (size_t i = 0; i < sizeof(str_cmds) / sizeof(str_cmds[0]); i++) {
        if (khush_strcmp(cmd, str_cmds[i].name) == 0) {
            char arg[KHUSH_MAX_PATH_LEN];
            if (!parse_tok(p, arg, sizeof(arg))) {
                set_reply(out, cap, str_cmds[i].usage);
                return -1;
            }
            int rc = str_cmds[i].fn(arg);
            set_reply(out, cap, rc == 0 ? "ok" : "err");
            return rc;
        }
    }

    if (khush_strcmp(cmd, "enable") == 0) {
        uint32_t v = 1;
        if (!parse_u32(p, &v)) { set_reply(out, cap, "err: enable <0|1>"); return -1; }
        khush_policy_set_enabled(v ? 1 : 0);
        set_reply(out, cap, __atomic_load_n(&g_khush.enabled, __ATOMIC_RELAXED) ? "ok: 1" : "ok: 0");
        return 0;
    }

    if (khush_strcmp(cmd, "sdk") == 0) {
        uint32_t v = 0;
        if (!parse_u32(p, &v)) { set_reply(out, cap, "err: sdk <api>"); return -1; }
        khush_policy_set_sdk(v);
        set_reply(out, cap, "ok");
        return 0;
    }

    if (khush_strcmp(cmd, "intent_ext") == 0) {
        uint32_t v = 1;
        if (!parse_u32(p, &v)) { set_reply(out, cap, "err: intent_ext <0|1>"); return -1; }
        __atomic_store_n(&g_khush.intent_ext_flags, v ? 1 : 0, __ATOMIC_RELEASE);
        set_reply(out, cap, "ok");
        return 0;
    }

    if (khush_strcmp(cmd, "uri_flat") == 0) {
        uint32_t v = 1;
        if (!parse_u32(p, &v)) { set_reply(out, cap, "err: uri_flat <0|1>"); return -1; }
        __atomic_store_n(&g_khush.intent_uri_flat, v ? 1 : 0, __ATOMIC_RELEASE);
        set_reply(out, cap, "ok");
        return 0;
    }

    if (khush_strcmp(cmd, "counts") == 0) {
        uint32_t v[6] = { 0, 0, 0, 0, 0, 0 };
        int n = 0;
        while (n < 6) {
            const char *np = parse_u32(p, &v[n]);
            if (!np) break;
            p = np;
            n++;
        }
        if (n == 2) {
            khush_policy_set_counts_ex(0U, v[0], v[1], 0U, 0U, 0U);
        } else if (n == 3) {
            khush_policy_set_counts_ex(v[0], v[1], v[2], 0U, 0U, 0U);
        } else if (n == 6) {
            khush_policy_set_counts_ex(v[0], v[1], v[2], v[3], v[4], v[5]);
        } else {
            set_reply(out, cap, "err: counts <apps> <launcher> <boot> [iso_a iso_l iso_b]");
            return -1;
        }
        set_reply(out, cap, "ok");
        return 0;
    }

    if (khush_strcmp(cmd, "watch") == 0) {
        uint32_t uid = 0, wflags = KHUSH_FLAG_DEFAULT;
        char pkg[KHUSH_MAX_PKG_LEN];
        pkg[0] = '\0';
        p = parse_u32(p, &uid);
        if (!p) { set_reply(out, cap, "err: watch <uid> [flags] [pkg]"); return -1; }
        const char *p2 = parse_u32(p, &wflags);
        if (p2) (void)parse_tok(p2, pkg, sizeof(pkg));
        int rc = khush_policy_watch_add_ex(uid, wflags, pkg[0] ? pkg : NULL);
        set_reply(out, cap, rc == 0 ? "ok" : "err: watch");
        return rc;
    }

    if (khush_strcmp(cmd, "unwatch") == 0) {
        uint32_t uid = 0;
        if (!parse_u32(p, &uid)) { set_reply(out, cap, "err: unwatch <uid>"); return -1; }
        int rc = khush_policy_watch_del(uid);
        set_reply(out, cap, rc == 0 ? "ok" : "err: not found");
        return rc;
    }

    if (khush_strcmp(cmd, "hide") == 0) {
        uint32_t app_id = 0;
        char pkg[KHUSH_MAX_PKG_LEN];
        p = parse_u32(p, &app_id);
        if (p) p = parse_tok(p, pkg, sizeof(pkg));
        if (!p) { set_reply(out, cap, "err: hide <uid> <pkg>"); return -1; }
        int rc = khush_policy_hide_add(app_id, pkg);
        set_reply(out, cap, rc == 0 ? "ok" : "err: hide");
        return rc;
    }

    if (khush_strcmp(cmd, "allow") == 0) {
        char pkg[KHUSH_MAX_PKG_LEN];
        uint32_t uid = 0;
        p = parse_tok(p, pkg, sizeof(pkg));
        if (!p) { set_reply(out, cap, "err: allow <pkg> [uid]"); return -1; }
        (void)parse_u32(p, &uid);
        int rc = khush_policy_allow_add(pkg, uid);
        set_reply(out, cap, rc == 0 ? "ok" : "err: allow");
        return rc;
    }

    if (khush_strcmp(cmd, "ino") == 0) {
        uint32_t dev = 0, owner = 0, iso_only = 0, gen = 0;
        uint64_t ino = 0;
        p = parse_u32(p, &dev);
        if (p) p = parse_u64(p, &ino);
        if (!p) { set_reply(out, cap, "err: ino <dev> <ino> [owner] [iso_only] [gen]"); return -1; }
        const char *p2 = parse_u32(p, &owner);
        if (p2) {
            const char *p3 = parse_u32(p2, &iso_only);
            if (p3) (void)parse_u32(p3, &gen);
        }
        int rc = khush_policy_ino_add_gen(dev, ino, gen, owner, iso_only != 0U);
        set_reply(out, cap, rc == 0 ? "ok" : "err: ino");
        return rc;
    }

    if (khush_strcmp(cmd, "code") == 0) {
        uint32_t iface = 0, kind = 0, code = 0;
        p = parse_u32(p, &iface);
        if (p) p = parse_u32(p, &kind);
        if (p) p = parse_u32(p, &code);
        if (!p || iface > KHUSH_IFACE_MAX || kind == 0 || kind > KHUSH_TX_KIND_MAX) {
            set_reply(out, cap, "err: code <iface> <kind> <tx>");
            return -1;
        }
        int rc = khush_policy_code_add((uint8_t)iface, (uint8_t)kind, code);
        set_reply(out, cap, rc == 0 ? "ok" : "err: code");
        return rc;
    }

    set_reply(out, cap, "err: unknown");
    return -1;
}
