/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KHUSH_KRUNTIME_H
#define KHUSH_KRUNTIME_H

#include "core.h"
#include "arm64_ro_write.h"

typedef char *(*khush_d_path_fn_t)(const void *path, char *buf, int buflen);
typedef void *(*khush_fget_fn_t)(unsigned int fd);
typedef void  (*khush_fput_fn_t)(void *file);
typedef unsigned long (*khush_lookup_fn_t)(const char *name);

static KHUSH_RO_NOCFI char *khush_rt_call_d_path(khush_d_path_fn_t fn,
                                                 const void *path, char *buf, int buflen)
{
    return fn ? fn(path, buf, buflen) : NULL;
}

static KHUSH_RO_NOCFI void *khush_rt_call_fget(khush_fget_fn_t fn, unsigned int fd)
{
    return fn ? fn(fd) : NULL;
}

static KHUSH_RO_NOCFI void khush_rt_call_fput(khush_fput_fn_t fn, void *file)
{
    if (fn) fn(file);
}

static KHUSH_RO_NOCFI unsigned long khush_rt_call_lookup(khush_lookup_fn_t fn, const char *name)
{
    return fn ? fn(name) : 0UL;
}

struct khush_vfs_calib {
    int ready;
    int off_file_path;
    int off_file_inode;
    int off_dentry_inode;
    int off_inode_ino;
    int off_inode_gen;
    int off_inode_sb;
    int off_sb_dev;
};

struct khush_kver_info {
    uint64_t filldir_cont_ret; /* 0 on Linux < 6.1, 1 (true) on Linux >= 6.1 */
    int      inode_perm_has_ns; /* 1 on Linux >= 5.12 (mnt_userns / mnt_idmap arg0) */
    int      kver_68;           /* 1 on Linux >= 6.8 (struct file.f_path at 0x40) */
    int      ver_parsed;        /* 1 when kernel version was parsed or known at compile time */
    uint64_t init_user_ns;
    uint64_t nop_mnt_idmap;
};

static inline int khush_is_valid_kptr(uint64_t p)
{
    if ((p >> 60) != 0xFULL) return 0;
    uint64_t untagged = p | 0xFF00000000000000ULL;
    return untagged >= 0xFFF0000000000000ULL && untagged < (uint64_t)(uintptr_t)-4095L;
}

static inline int khush_is_err_ptr(const void *p)
{
    return (uint64_t)(uintptr_t)p >= (uint64_t)(uintptr_t)-4095L;
}

static inline int khush_is_valid_uptr(const void *p, size_t n)
{
    uint64_t raw = (uint64_t)(uintptr_t)p;
    if (!raw || (raw & (1ULL << 55)) != 0ULL) return 0;
    uint64_t untagged = raw & 0x00FFFFFFFFFFFFFFULL;
    return untagged < 0x0010000000000000ULL && n <= 0x0010000000000000ULL - untagged;
}

static inline void *khush_lookup_first(khush_lookup_fn_t lookup, const char *const *names, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned long a = khush_rt_call_lookup(lookup, names[i]);
        if (a) return (void *)a;
    }
    return NULL;
}

static inline const char *khush_parse_u64_ws(const char *s, uint64_t *out)
{
    if (!s || !out) return NULL;
    while (*s == ' ' || *s == '\t') s++;
    if (*s < '0' || *s > '9') return NULL;
    uint64_t v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10ULL + (uint64_t)(*s - '0');
        s++;
    }
    *out = v;
    return s;
}

static inline int khush_read_kstr_nofault(khush_copy_from_kernel_nf_t cfk, uint64_t page_size,
                                          char *dst, size_t cap, const char *ksrc)
{
    if (!cfk || !dst || !khush_is_valid_kptr((uint64_t)(uintptr_t)ksrc) || cap < 2)
        return -1;
    size_t pg_sz = (page_size >= 4096ULL) ? (size_t)page_size : 4096U;
    size_t pg_mask = pg_sz - 1U;
    size_t off = 0;
    while (off + 1 < cap) {
        size_t page_rem = pg_sz - (size_t)(((uintptr_t)ksrc + off) & pg_mask);
        size_t chunk = cap - 1 - off;
        if (chunk > 16U) chunk = 16U;
        if (chunk > page_rem) chunk = page_rem;
        if (khush_ro_call_cfk(cfk, dst + off, ksrc + off, chunk) != 0) return -1;
        for (size_t i = 0; i < chunk; i++) {
            if (dst[off + i] == '\0') return (int)(off + i);
        }
        off += chunk;
    }
    dst[cap - 1] = '\0';
    return (int)(cap - 1);
}

static inline int khush_parse_kver_banner(const char *banner,
                                          uint32_t *maj_out, uint32_t *min_out)
{
    if (!banner || !maj_out || !min_out) return -1;
    const char *p = banner;
    while (*p && (*p < '0' || *p > '9')) p++;
    if (!*p) return -1;
    uint32_t maj = 0, min = 0;
    while (*p >= '0' && *p <= '9') { maj = maj * 10U + (uint32_t)(*p - '0'); p++; }
    if (*p != '.') return -1;
    p++;
    if (*p < '0' || *p > '9') return -1;
    while (*p >= '0' && *p <= '9') { min = min * 10U + (uint32_t)(*p - '0'); p++; }
    *maj_out = maj;
    *min_out = min;
    return 0;
}

static inline void khush_ro_init_common(struct khush_ro_writer *ro, khush_lookup_fn_t lookup)
{
    static const char *const cfk_syms[] = { "copy_from_kernel_nofault", "probe_kernel_read" };
    static const char *const ctk_syms[] = { "copy_to_kernel_nofault",   "probe_kernel_write" };
    khush_bzero(ro, sizeof(*ro));
    ro->cfk = (khush_copy_from_kernel_nf_t)khush_lookup_first(lookup, cfk_syms, 2);
    ro->ctk = (khush_copy_to_kernel_nf_t)khush_lookup_first(lookup, ctk_syms, 2);
    ro->page_size = khush_detect_page_size();
    ro->vabits = khush_detect_va_bits();
    const int64_t *memstart_p = (const int64_t *)khush_rt_call_lookup(lookup, "memstart_addr");
    const int64_t *pvo_p      = (const int64_t *)khush_rt_call_lookup(lookup, "physvirt_offset");
    const uint64_t *vabits_p  = (const uint64_t *)khush_rt_call_lookup(lookup, "vabits_actual");
    if (ro->cfk && ro->ctk) {
        if (pvo_p) {
            int64_t pvo = 0;
            if (khush_ro_call_cfk(ro->cfk, &pvo, pvo_p, sizeof(pvo)) == 0) {
                ro->physvirt_offset = pvo;
                ro->has_physvirt_offset = 1;
            }
        }
        if (memstart_p) {
            int64_t ms = 0;
            if (khush_ro_call_cfk(ro->cfk, &ms, memstart_p, sizeof(ms)) == 0) {
                ro->memstart_addr = ms;
                ro->has_memstart = 1;
            }
        }
        if (vabits_p) {
            uint64_t sym_vb = 0;
            if (khush_ro_call_cfk(ro->cfk, &sym_vb, vabits_p, sizeof(sym_vb)) == 0 &&
                sym_vb >= 36ULL && sym_vb <= 52ULL) {
                ro->vabits = sym_vb;
            }
        }
        if (ro->has_memstart || ro->has_physvirt_offset)
            ro->ready = 1;
    }
}

static inline void khush_detect_kver_common(struct khush_kver_info *kv,
                                            const struct khush_ro_writer *ro,
                                            khush_lookup_fn_t lookup)
{
    kv->init_user_ns  = (uint64_t)khush_rt_call_lookup(lookup, "init_user_ns");
    kv->nop_mnt_idmap = (uint64_t)khush_rt_call_lookup(lookup, "nop_mnt_idmap");
    if (kv->nop_mnt_idmap) kv->inode_perm_has_ns = 1;

    const char *banner = (const char *)khush_rt_call_lookup(lookup, "linux_banner");
    if (!banner || !ro->cfk) return;

    char buf[96];
    if (khush_read_kstr_nofault(ro->cfk, ro->page_size, buf, sizeof(buf), banner) <= 0)
        return;

    uint32_t maj = 0, min = 0;
    if (khush_parse_kver_banner(buf, &maj, &min) != 0) return;

    if (maj > 6U || (maj == 6U && min >= 1U))  kv->filldir_cont_ret = 1ULL;
    if (maj > 5U || (maj == 5U && min >= 12U)) kv->inode_perm_has_ns = 1;
    if (maj > 6U || (maj == 6U && min >= 8U))  kv->kver_68 = 1;
    kv->ver_parsed = 1;
}

static inline int khush_read_inode_dev_ino_gen(const struct khush_vfs_calib *cal,
                                               khush_copy_from_kernel_nf_t cfk,
                                               uint64_t ino_ptr,
                                               uint32_t *dev_out, uint64_t *ino_out,
                                               uint32_t *gen_out)
{
    if (!cal || !cal->ready || !cfk || !khush_is_valid_kptr(ino_ptr)) return 0;
    uint64_t ino = 0, sb_ptr = 0;
    uint32_t dev = 0, gen = 0;
    if (ino_out &&
        khush_ro_call_cfk(cfk, &ino, (const void *)(uintptr_t)(ino_ptr + (uint64_t)cal->off_inode_ino), 8U) != 0)
        return 0;
    if (khush_ro_call_cfk(cfk, &sb_ptr, (const void *)(uintptr_t)(ino_ptr + (uint64_t)cal->off_inode_sb), 8U) != 0 ||
        !khush_is_valid_kptr(sb_ptr))
        return 0;
    if (khush_ro_call_cfk(cfk, &dev, (const void *)(uintptr_t)(sb_ptr + (uint64_t)cal->off_sb_dev), 4U) != 0)
        return 0;
    if (gen_out && cal->off_inode_gen >= 0) {
        if (khush_ro_call_cfk(cfk, &gen, (const void *)(uintptr_t)(ino_ptr + (uint64_t)cal->off_inode_gen), 4U) != 0)
            gen = 0U;
    }
    if (dev_out) *dev_out = dev;
    if (ino_out) *ino_out = ino;
    if (gen_out) *gen_out = gen;
    return 1;
}

static inline int khush_read_inode_dev_ino(const struct khush_vfs_calib *cal,
                                           khush_copy_from_kernel_nf_t cfk,
                                           uint64_t ino_ptr,
                                           uint32_t *dev_out, uint64_t *ino_out)
{
    return khush_read_inode_dev_ino_gen(cal, cfk, ino_ptr, dev_out, ino_out, NULL);
}

static inline int khush_read_file_dev(const struct khush_vfs_calib *cal,
                                      khush_copy_from_kernel_nf_t cfk,
                                      uint64_t file_ptr, uint32_t *dev_out)
{
    if (dev_out) *dev_out = 0U;
    if (!cal || !cal->ready || !cfk || !khush_is_valid_kptr(file_ptr)) return 0;
    uint64_t ino_ptr = 0;
    if (khush_ro_call_cfk(cfk, &ino_ptr,
                          (const void *)(uintptr_t)(file_ptr + (uint64_t)cal->off_file_inode), 8U) != 0 ||
        !khush_is_valid_kptr(ino_ptr))
        return 0;
    return khush_read_inode_dev_ino(cal, cfk, ino_ptr, dev_out, NULL);
}

static __attribute__((__noinline__, __unused__)) int
khush_rt_is_socket_fd(uint32_t fd, const struct khush_vfs_calib *cal,
                      khush_copy_from_kernel_nf_t cfk,
                      khush_fget_fn_t fget_fn, khush_fput_fn_t fput_fn,
                      khush_d_path_fn_t d_path_fn)
{
    if (!cal || !cal->ready || !cfk || !fget_fn || !fput_fn || !d_path_fn)
        return 1; /* fallback when VFS runtime calibration is unavailable */
    void *f = khush_rt_call_fget(fget_fn, (unsigned int)fd);
    if (!f) return 0;
    int is_sock = 0;
    uint64_t paddr = (uint64_t)(uintptr_t)f + (uint64_t)cal->off_file_path;
    uint64_t pair[2];
    if (khush_ro_call_cfk(cfk, pair, (const void *)(uintptr_t)paddr, sizeof(pair)) == 0 &&
        khush_is_valid_kptr(pair[0]) && khush_is_valid_kptr(pair[1])) {
        char pbuf[64];
        char *r = khush_rt_call_d_path(d_path_fn, (const void *)(uintptr_t)paddr,
                                       pbuf, (int)sizeof(pbuf));
        if (r && !khush_is_err_ptr(r) && r >= pbuf && r < pbuf + sizeof(pbuf)) {
            size_t avail = (size_t)((pbuf + sizeof(pbuf)) - r);
            if ((avail >= 9U && khush_memcmp(r, "socket:[", 8U) == 0) ||
                (avail >= 10U && khush_memcmp(r, "/dev/log/", 9U) == 0))
                is_sock = 1;
        }
    }
    khush_rt_call_fput(fput_fn, f);
    return is_sock;
}

static __attribute__((__noinline__, __unused__)) int
khush_arm64_func_calls_target(khush_copy_from_kernel_nf_t cfk, uint64_t fn_addr, uint64_t target)
{
    if (!cfk || !khush_is_valid_kptr(fn_addr) || !khush_is_valid_kptr(target))
        return 0;
    uint32_t prev_w = 0U;
    for (int chunk = 0; chunk < 2; chunk++) {
        uint32_t insns[48];
        uint64_t base = fn_addr + ((uint64_t)chunk * 48ULL * 4ULL);
        if (khush_ro_call_cfk(cfk, insns, (const void *)(uintptr_t)base, sizeof(insns)) != 0)
            return 0;
        for (int i = 0; i < 48; i++) {
            uint32_t w = insns[i];
            if ((chunk > 0 || i > 0) &&
                (prev_w == 0xD65F03C0U || (prev_w & 0xFFFFFBFFU) == 0xD65F0BFFU ||
                 prev_w == 0xD503201FU) &&
                (w == 0xD503245FU || w == 0xD503233FU || w == 0xD503237FU))
                return 0;
            if ((w & 0x7C000000U) == 0x14000000U) {
                int32_t imm26 = (int32_t)(w & 0x03FFFFFFU);
                if (imm26 & 0x02000000) imm26 |= (int32_t)0xFC000000U;
                uint64_t dest = (base + ((uint64_t)i << 2)) + (uint64_t)((int64_t)imm26 << 2);
                if (dest == target) return 1;
            }
            prev_w = w;
        }
    }
    return 0;
}

static __attribute__((__noinline__, __unused__)) uint64_t
khush_resolve_rust_binder_ioctl(khush_lookup_fn_t lookup, khush_copy_from_kernel_nf_t cfk,
                                uint64_t c_bioctl, int known_ioctl_off)
{
    uint64_t addr = (uint64_t)khush_rt_call_lookup(lookup, "rust_binder_ioctl");
    if (khush_is_valid_kptr(addr) && addr != c_bioctl) return addr;

    uint64_t rfops = (uint64_t)khush_rt_call_lookup(lookup, "rust_binder_fops");
    if (!khush_is_valid_kptr(rfops) || !cfk) return 0ULL;

    if (known_ioctl_off >= 0) {
        uint64_t fn = 0ULL;
        if (khush_ro_call_cfk(cfk, &fn,
                              (const void *)(uintptr_t)(rfops + (uint64_t)known_ioctl_off),
                              sizeof(fn)) == 0 &&
            khush_is_valid_kptr(fn) && fn != c_bioctl)
            return fn;
        return 0ULL;
    }

    static const struct { const char *fops; const char *ioctl; } ref_pairs[] = {
        { "binder_fops",  "binder_ioctl" },
        { "tty_fops",     "tty_ioctl"    },
        { "random_fops",  "random_ioctl" },
        { "urandom_fops", "random_ioctl" },
        { "console_fops", "tty_ioctl"    },
    };
    for (size_t r = 0; r < sizeof(ref_pairs) / sizeof(ref_pairs[0]); r++) {
        uint64_t cfops = (uint64_t)khush_rt_call_lookup(lookup, ref_pairs[r].fops);
        uint64_t cio   = (uint64_t)khush_rt_call_lookup(lookup, ref_pairs[r].ioctl);
        if (!khush_is_valid_kptr(cfops) || !khush_is_valid_kptr(cio)) continue;
        uint64_t ptrs[24];
        if (khush_ro_call_cfk(cfk, ptrs, (const void *)(uintptr_t)cfops, sizeof(ptrs)) != 0)
            continue;
        for (int i = 0; i < 24; i++) {
            if (ptrs[i] != cio) continue;
            uint64_t fn = 0ULL;
            if (khush_ro_call_cfk(cfk, &fn,
                                  (const void *)(uintptr_t)(rfops + (uint64_t)i * sizeof(uint64_t)),
                                  sizeof(fn)) == 0 &&
                khush_is_valid_kptr(fn) && fn != c_bioctl)
                return fn;
            break;
        }
    }
    return 0ULL;
}

static inline int khush_rt_path_match(uint32_t uid, uint32_t wflags, uint64_t path_ptr,
                                      const struct khush_vfs_calib *cal,
                                      khush_copy_from_kernel_nf_t cfk,
                                      khush_d_path_fn_t d_path_fn)
{
    if (!khush_is_valid_kptr(path_ptr) || !cfk) return 0;
    uint64_t pair[2];
    if (khush_ro_call_cfk(cfk, pair, (const void *)(uintptr_t)path_ptr, sizeof(pair)) != 0 ||
        !khush_is_valid_kptr(pair[0]) || !khush_is_valid_kptr(pair[1]))
        return 0;

    if (khush_gate_open(KHUSH_GATE_VFS_INO) && cal && cal->ready &&
        cal->off_dentry_inode >= 0 &&
        __atomic_load_n(&g_khush.hidden_ino_count, __ATOMIC_RELAXED) > 0) {
        uint64_t ino_ptr = 0;
        if (khush_ro_call_cfk(cfk, &ino_ptr,
                              (const void *)(uintptr_t)(pair[1] + (uint64_t)cal->off_dentry_inode), 8U) == 0 &&
            khush_is_valid_kptr(ino_ptr)) {
            uint32_t dev = 0, gen = 0;
            uint64_t ino = 0;
            if (khush_read_inode_dev_ino_gen(cal, cfk, ino_ptr, &dev, &ino, &gen) &&
                khush_is_hidden_ino_gen_for(uid, wflags, dev, ino, gen)) {
                __sync_fetch_and_add(&g_khush.stats.ino_filtered, 1);
                KHUSH_TRACE(KHUSH_TEV_INO, KHUSH_TACT_HIDE, uid, dev, (uint32_t)ino, NULL, 0U);
                return 1;
            }
        }
    }

    if (khush_gate_open(KHUSH_GATE_VFS_PATH) && d_path_fn) {
        char pbuf[384];
        char *res = khush_rt_call_d_path(d_path_fn, (const void *)(uintptr_t)path_ptr,
                                         pbuf, (int)sizeof(pbuf));
        if (res && !khush_is_err_ptr(res) && res >= pbuf && res < pbuf + sizeof(pbuf) &&
            khush_match_resolved_path_for(uid, wflags, res)) {
            __sync_fetch_and_add(&g_khush.stats.vfs_filtered, 1);
            KHUSH_TRACE(KHUSH_TEV_VFS, KHUSH_TACT_HIDE, uid, wflags, 0U, res, 0U);
            return 1;
        }
    }
    return 0;
}

static inline int khush_rt_cwalk_match(uint32_t uid, uint32_t wflags, uint64_t nd_ptr,
                                       khush_copy_from_kernel_nf_t cfk,
                                       khush_d_path_fn_t d_path_fn)
{
    if (!khush_is_valid_kptr(nd_ptr) || !d_path_fn || !cfk) return 0;
    uint64_t pair[2];
    if (khush_ro_call_cfk(cfk, pair, (const void *)(uintptr_t)nd_ptr, sizeof(pair)) != 0 ||
        !khush_is_valid_kptr(pair[0]) || !khush_is_valid_kptr(pair[1]))
        return 0;
    char pbuf[384];
    char *res = khush_rt_call_d_path(d_path_fn, (const void *)(uintptr_t)nd_ptr,
                                     pbuf, (int)sizeof(pbuf));
    if (!res || khush_is_err_ptr(res) || res < pbuf || res >= pbuf + sizeof(pbuf)) return 0;
    if (khush_match_resolved_path_for(uid, wflags, res)) {
        __sync_fetch_and_add(&g_khush.stats.vfs_filtered, 1);
        KHUSH_TRACE(KHUSH_TEV_VFS, KHUSH_TACT_HIDE, uid, wflags, 0U, res, 0U);
        return 1;
    }
    return 0;
}

static inline int khush_rt_inoperm_match(uint32_t uid, uint64_t arg0, uint64_t arg1,
                                         const struct khush_vfs_calib *cal,
                                         const struct khush_kver_info *kv,
                                         khush_copy_from_kernel_nf_t cfk)
{
    if (!cal->ready || __atomic_load_n(&g_khush.hidden_ino_count, __ATOMIC_RELAXED) == 0 || !cfk)
        return 0;
    uint32_t wflags = khush_get_watch_flags(uid);
    if ((wflags & KHUSH_FLAG_VFS_STAT) == 0U) return 0;

    int has_ns = kv->inode_perm_has_ns ||
                 (kv->init_user_ns && arg0 == kv->init_user_ns) ||
                 (kv->nop_mnt_idmap && arg0 == kv->nop_mnt_idmap);
    uint64_t ino_ptr = has_ns ? arg1 : arg0;
    uint32_t dev = 0, gen = 0;
    uint64_t ino = 0;
    if (!khush_read_inode_dev_ino_gen(cal, cfk, ino_ptr, &dev, &ino, &gen)) return 0;
    if (khush_is_hidden_ino_gen_for(uid, wflags, dev, ino, gen)) {
        __sync_fetch_and_add(&g_khush.stats.ino_filtered, 1);
        KHUSH_TRACE(KHUSH_TEV_INO, KHUSH_TACT_HIDE, uid, dev, (uint32_t)ino, NULL, 0U);
        return 1;
    }
    return 0;
}

static inline int khush_rt_iterdir_enter(uint32_t uid, uint32_t tid, uint64_t file_ptr,
                                         const struct khush_vfs_calib *cal,
                                         khush_copy_from_kernel_nf_t cfk,
                                         khush_d_path_fn_t d_path_fn)
{
    if ((khush_get_watch_flags(uid) & KHUSH_FLAG_VFS_DENTS) == 0U) return 0;
    if (!cal->ready || !d_path_fn || !cfk || !khush_is_valid_kptr(file_ptr)) return 0;

    uint64_t path_ptr = file_ptr + (uint64_t)cal->off_file_path;
    uint64_t pair[2];
    if (khush_ro_call_cfk(cfk, pair, (const void *)(uintptr_t)path_ptr, sizeof(pair)) != 0 ||
        !khush_is_valid_kptr(pair[0]) || !khush_is_valid_kptr(pair[1]))
        return 0;

    char pbuf[256];
    char *res = khush_rt_call_d_path(d_path_fn, (const void *)(uintptr_t)path_ptr,
                                     pbuf, (int)sizeof(pbuf));
    if (!res || khush_is_err_ptr(res) || res < pbuf || res >= pbuf + sizeof(pbuf)) return 0;

    uint32_t dir_dev = 0;
    (void)khush_read_file_dev(cal, cfk, file_ptr, &dir_dev);
    return khush_tid_set_dir_scope(tid, res, dir_dev);
}

static inline int khush_rt_filldir_match(uint32_t uid, uint32_t tid, uint64_t name_ptr,
                                         int namlen, uint64_t ino,
                                         khush_copy_from_kernel_nf_t cfk)
{
    if (!khush_is_valid_kptr(name_ptr) || namlen <= 0 || !cfk) return 0;
    int clen = (namlen > 255) ? 255 : namlen;
    char name[256];
    if (khush_ro_call_cfk(cfk, name, (const void *)(uintptr_t)name_ptr, (size_t)clen) != 0)
        return 0;
    name[clen] = '\0';
    return khush_should_hide_filldir(uid, tid, ino, name, clen);
}

static __attribute__((__noinline__, __unused__)) int
khush_calib2_verify_dentry_pair(khush_copy_from_kernel_nf_t cfk,
                                uint64_t d1, uint64_t i1,
                                uint64_t d2, uint64_t i2)
{
    uint8_t b1[128], b2[128];
    if (khush_ro_call_cfk(cfk, b1, (const void *)(uintptr_t)d1, sizeof(b1)) != 0 ||
        khush_ro_call_cfk(cfk, b2, (const void *)(uintptr_t)d2, sizeof(b2)) != 0)
        return -1;
    for (int o = 0x10; o + 8 <= (int)sizeof(b1); o += 8) {
        uint64_t v1 = 0, v2 = 0;
        khush_memcpy(&v1, b1 + o, 8U);
        khush_memcpy(&v2, b2 + o, 8U);
        if (v1 == i1 && v2 == i2) return o;
    }
    return -1;
}

static __attribute__((__noinline__, __unused__)) int
khush_calib2_match_sb_dev(khush_copy_from_kernel_nf_t cfk,
                          uint64_t sb1, uint64_t sb2,
                          uint32_t dev1, uint32_t dev2)
{
    uint8_t s1[128], s2[128];
    if (khush_ro_call_cfk(cfk, s1, (const void *)(uintptr_t)sb1, sizeof(s1)) != 0 ||
        khush_ro_call_cfk(cfk, s2, (const void *)(uintptr_t)sb2, sizeof(s2)) != 0)
        return -1;
    for (int od = 0x00; od <= 0x70; od += 4) {
        uint32_t d1 = 0, d2 = 0;
        khush_memcpy(&d1, s1 + od, 4U);
        khush_memcpy(&d2, s2 + od, 4U);
        if (d1 == dev1 && d2 == dev2) return od;
    }
    return -1;
}

static __attribute__((__noinline__, __unused__)) int
khush_calib2_find_inode(khush_copy_from_kernel_nf_t cfk,
                        const void *f1, const void *f2,
                        uint64_t dev1, uint64_t ino1,
                        uint64_t dev2, uint64_t ino2,
                        struct khush_vfs_calib *out,
                        uint64_t *i1_out, uint64_t *i2_out)
{
    for (int off_fi = 0x08; off_fi <= 0x98; off_fi += 8) {
        uint64_t i1_ptr = 0, i2_ptr = 0;
        if (khush_ro_call_cfk(cfk, &i1_ptr, (const uint8_t *)f1 + off_fi, 8U) != 0 ||
            khush_ro_call_cfk(cfk, &i2_ptr, (const uint8_t *)f2 + off_fi, 8U) != 0)
            continue;
        if (!khush_is_valid_kptr(i1_ptr) || !khush_is_valid_kptr(i2_ptr) || i1_ptr == i2_ptr)
            continue;

        for (int oi = 0x20; oi <= 0x110; oi += 8) {
            uint64_t v1 = 0, v2 = 0;
            if (khush_ro_call_cfk(cfk, &v1, (const void *)(uintptr_t)(i1_ptr + (uint64_t)oi), 8U) != 0 ||
                khush_ro_call_cfk(cfk, &v2, (const void *)(uintptr_t)(i2_ptr + (uint64_t)oi), 8U) != 0)
                continue;
            if (v1 != ino1 || v2 != ino2) continue;

            for (int osb = 0x10; osb <= 0xC0; osb += 8) {
                uint64_t sb1 = 0, sb2 = 0;
                if (khush_ro_call_cfk(cfk, &sb1, (const void *)(uintptr_t)(i1_ptr + (uint64_t)osb), 8U) != 0 ||
                    khush_ro_call_cfk(cfk, &sb2, (const void *)(uintptr_t)(i2_ptr + (uint64_t)osb), 8U) != 0)
                    continue;
                if (!khush_is_valid_kptr(sb1) || !khush_is_valid_kptr(sb2)) continue;
                int od = khush_calib2_match_sb_dev(cfk, sb1, sb2, (uint32_t)dev1, (uint32_t)dev2);
                if (od >= 0) {
                    out->off_file_inode = off_fi;
                    out->off_inode_ino  = oi;
                    out->off_inode_sb   = osb;
                    out->off_sb_dev     = od;
                    *i1_out = i1_ptr;
                    *i2_out = i2_ptr;
                    return 1;
                }
            }
        }
    }
    return 0;
}

static __attribute__((__noinline__, __unused__)) int
khush_calib2_find_path(khush_copy_from_kernel_nf_t cfk,
                       khush_d_path_fn_t d_path_fn,
                       const void *f1, const void *f2,
                       uint64_t i1_ptr, uint64_t i2_ptr,
                       int prefer_68, int *off_di_out)
{
    static const int offs_new[15] = {
        0x40, 0x48, 0x38, 0x50, 0x58, 0x60, 0x68, 0x70, 0x78,
        0x10, 0x18, 0x08, 0x20, 0x28, 0x30
    };
    static const int offs_old[15] = {
        0x10, 0x18, 0x08, 0x20, 0x28, 0x30, 0x38,
        0x40, 0x48, 0x50, 0x58, 0x60, 0x68, 0x70, 0x78
    };
    const int *cands = prefer_68 ? offs_new : offs_old;

    for (int i = 0; i < 15; i++) {
        int off = cands[i];
        uint64_t p1[2], p2[2];
        if (khush_ro_call_cfk(cfk, p1, (const uint8_t *)f1 + off, 16U) != 0 ||
            khush_ro_call_cfk(cfk, p2, (const uint8_t *)f2 + off, 16U) != 0)
            continue;
        if (!khush_is_valid_kptr(p1[0]) || !khush_is_valid_kptr(p1[1]) ||
            !khush_is_valid_kptr(p2[0]) || !khush_is_valid_kptr(p2[1]))
            continue;
        int off_di = khush_calib2_verify_dentry_pair(cfk, p1[1], i1_ptr, p2[1], i2_ptr);
        if (off_di < 0) continue;
        char b1[128], b2[128];
        char *r1 = khush_rt_call_d_path(d_path_fn, (const uint8_t *)f1 + off, b1, (int)sizeof(b1));
        char *r2 = khush_rt_call_d_path(d_path_fn, (const uint8_t *)f2 + off, b2, (int)sizeof(b2));
        if (r1 && !khush_is_err_ptr(r1) && r1[0] == '/' &&
            r2 && !khush_is_err_ptr(r2) && r2[0] == '/' &&
            khush_strcmp(r1, r2) != 0) {
            if (off_di_out) *off_di_out = off_di;
            return off;
        }
    }
    return -1;
}

static __attribute__((__noinline__, __unused__)) long
khush_run_calib2(const char *argstr,
                 struct khush_vfs_calib *cal,
                 khush_copy_from_kernel_nf_t cfk,
                 khush_fget_fn_t fget_fn,
                 khush_fput_fn_t fput_fn,
                 khush_d_path_fn_t d_path_fn,
                 int prefer_68)
{
    if (!cal || !cfk || !fget_fn || !fput_fn || !d_path_fn) return -1;
    uint64_t fd1 = 0, dev1 = 0, ino1 = 0, fd2 = 0, dev2 = 0, ino2 = 0;
    const char *p = argstr;
    if (!(p = khush_parse_u64_ws(p, &fd1))) return -1;
    if (!(p = khush_parse_u64_ws(p, &dev1))) return -1;
    if (!(p = khush_parse_u64_ws(p, &ino1))) return -1;
    if (!(p = khush_parse_u64_ws(p, &fd2))) return -1;
    if (!(p = khush_parse_u64_ws(p, &dev2))) return -1;
    if (!(p = khush_parse_u64_ws(p, &ino2))) return -1;
    if (dev1 == dev2 && ino1 == ino2) return -1;

    void *f1 = khush_rt_call_fget(fget_fn, (unsigned int)fd1);
    void *f2 = khush_rt_call_fget(fget_fn, (unsigned int)fd2);
    if (!f1 || !f2) {
        if (f1) khush_rt_call_fput(fput_fn, f1);
        if (f2) khush_rt_call_fput(fput_fn, f2);
        return -1;
    }

    struct khush_vfs_calib tmp;
    khush_bzero(&tmp, sizeof(tmp));
    tmp.off_dentry_inode = -1;
    tmp.off_inode_gen    = -1;
    uint64_t i1_ptr = 0, i2_ptr = 0;
    int ok = 0;
    if (khush_calib2_find_inode(cfk, f1, f2, dev1, ino1, dev2, ino2, &tmp, &i1_ptr, &i2_ptr)) {
        int off_di = -1;
        int fp = khush_calib2_find_path(cfk, d_path_fn, f1, f2, i1_ptr, i2_ptr, prefer_68, &off_di);
        if (fp >= 0) {
            tmp.off_file_path    = fp;
            tmp.off_dentry_inode = off_di;
            tmp.ready = 1;
            *cal = tmp;
            g_khush.ino_calib_ok = 1;
            ok = 1;
        }
    }

    khush_rt_call_fput(fput_fn, f1);
    khush_rt_call_fput(fput_fn, f2);
    KHUSH_TRACE(KHUSH_TEV_CALIB, ok ? KHUSH_TACT_OK : KHUSH_TACT_FAIL, 0U,
                (uint32_t)tmp.off_file_path, (uint32_t)tmp.off_inode_ino, "calib2", 6U);
    return ok ? 0 : -1;
}

#endif
