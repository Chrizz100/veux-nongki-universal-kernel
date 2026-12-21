/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KHUSH_ARM64_RO_WRITE_H
#define KHUSH_ARM64_RO_WRITE_H

#if defined(KHUSH_KBUILD) || (defined(__KERNEL__) && !defined(KHUSH_KPM))
#include <linux/types.h>
#include <linux/stddef.h>
#include <linux/compiler.h>
#ifndef __nocfi
#define __nocfi
#endif
#define KHUSH_RO_NOCFI noinline __nocfi __attribute__((__unused__))
#else
#include <stdint.h>
#include <stddef.h>
#define KHUSH_RO_NOCFI inline __attribute__((__unused__))
#endif
#include "core.h"

typedef long (*khush_copy_from_kernel_nf_t)(void *dst, const void *src, size_t size);
typedef long (*khush_copy_to_kernel_nf_t)(void *dst, const void *src, size_t size);

static KHUSH_RO_NOCFI long khush_ro_call_cfk(khush_copy_from_kernel_nf_t fn,
                                             void *dst, const void *src, size_t size)
{
    return fn(dst, src, size);
}

static KHUSH_RO_NOCFI long khush_ro_call_ctk(khush_copy_to_kernel_nf_t fn,
                                             void *dst, const void *src, size_t size)
{
    return fn(dst, src, size);
}

struct khush_ro_writer {
    khush_copy_from_kernel_nf_t cfk;
    khush_copy_to_kernel_nf_t   ctk;
    int64_t                     memstart_addr;
    uint64_t                    vabits;
    uint64_t                    page_size;
    int                         ready;
};

static inline uint64_t khush_detect_page_size(void)
{
#if defined(__aarch64__)
    uint64_t tcr = 0;
    __asm__ volatile("mrs %0, tcr_el1" : "=r"(tcr));
    /* TCR_EL1.TG1 [31:30]: 1=16KB, 2=4KB, 3=64KB */
    uint64_t tg1 = (tcr >> 30) & 3ULL;
    if (tg1 == 1ULL) return 16384ULL;
    if (tg1 == 3ULL) return 65536ULL;
#endif
    return 4096ULL;
}

static inline uint64_t khush_detect_va_bits(void)
{
#if defined(__aarch64__)
    uint64_t tcr = 0;
    __asm__ volatile("mrs %0, tcr_el1" : "=r"(tcr));
    /* TCR_EL1.T1SZ [21:16]: VA_BITS = 64 - T1SZ */
    uint64_t t1sz = (tcr >> 16) & 0x3FULL;
    uint64_t vb = (t1sz <= 28ULL) ? (64ULL - t1sz) : 39ULL;
    if (vb >= 36ULL && vb <= 52ULL) return vb;
#endif
    return 39ULL;
}

static inline int khush_arm64_at_s1e0r(uint64_t va, uint64_t page_size, uint64_t *pa_out)
{
#if defined(__aarch64__)
    if ((va & (1ULL << 55)) == 0ULL) va &= 0x00FFFFFFFFFFFFFFULL;
    uint64_t daif, par;
    __asm__ volatile(
        "mrs %0, daif\n"
        "msr daifset, #2\n"
        "at s1e0r, %2\n"
        "isb\n"
        "mrs %1, par_el1\n"
        "msr daif, %0\n"
        : "=&r"(daif), "=&r"(par)
        : "r"(va)
        : "memory"
    );
    if (par & 1ULL) return -1;
    uint64_t mask = (page_size >= 4096ULL) ? (page_size - 1ULL) : 0xFFFULL;
    uint64_t pa_base = par & 0x000FFFFFFFFFF000ULL & ~mask;
    *pa_out = pa_base | (va & mask);
    return 0;
#else
    (void)va; (void)page_size; (void)pa_out;
    return -1;
#endif
}

static inline int khush_verify_and_write_slice(const struct khush_ro_writer *w,
                                               uint64_t va, uint64_t kva,
                                               const uint8_t *orig, const uint8_t *patch,
                                               size_t chunk)
{
    uint64_t anchor_va = va & ~15ULL;
    uint64_t delta = va - anchor_va;
    uint64_t anchor_kva = kva - delta;
    uint8_t u_anc[16], k_anc[16];
    if (khush_os_copy_from_user(u_anc, (const void *)(uintptr_t)anchor_va, 16U) != 0)
        return -1;
    if (khush_ro_call_cfk(w->cfk, k_anc, (const void *)(uintptr_t)anchor_kva, 16U) != 0)
        return -1;
    if (khush_memcmp(u_anc, k_anc, 16U) != 0)
        return -1;

    uint8_t k_cur[KHUSH_MAX_PKG_LEN * 2];
    if (chunk > sizeof(k_cur)) return -1;
    if (khush_ro_call_cfk(w->cfk, k_cur, (const void *)(uintptr_t)kva, chunk) != 0) return -1;
    if (khush_memcmp(k_cur, orig, chunk) != 0) return -1;

    return (khush_ro_call_ctk(w->ctk, (void *)(uintptr_t)kva, patch, chunk) == 0) ? 0 : -1;
}

static inline int khush_arm64_write_ro_user(const struct khush_ro_writer *w,
                                            void *uaddr, const void *orig,
                                            const void *patch, size_t n)
{
    if (!uaddr || !orig || !patch || n == 0 || n > KHUSH_MAX_PKG_LEN * 2) return -1;
    if (khush_os_copy_to_user(uaddr, patch, n) == 0) return 0;
    if (!w || !w->ready || !w->cfk || !w->ctk) return -1;

    uint64_t pg_sz = (w->page_size >= 4096ULL) ? w->page_size : 4096ULL;
    uint64_t pg_mask = pg_sz - 1ULL;
    uint64_t vabits = (w->vabits >= 36ULL && w->vabits <= 52ULL) ? w->vabits : khush_detect_va_bits();
    uint64_t page_off_lo = 0ULL - (1ULL << vabits);
    uint64_t page_off_hi = 0ULL - (1ULL << (vabits - 1ULL));

    size_t off = 0;
    while (off < n) {
        uint64_t va = (uint64_t)(uintptr_t)uaddr + off;
        size_t page_rem = (size_t)(pg_sz - (va & pg_mask));
        size_t chunk = (n - off < page_rem) ? (n - off) : page_rem;

        uint64_t pa = 0;
        if (khush_arm64_at_s1e0r(va, pg_sz, &pa) != 0) return -1;

        uint64_t phys_off = pa - (uint64_t)w->memstart_addr;
        uint64_t kva_lo = phys_off | page_off_lo;
        uint64_t kva_hi = phys_off | page_off_hi;

        const uint8_t *o = (const uint8_t *)orig + off;
        const uint8_t *p = (const uint8_t *)patch + off;

        if (khush_verify_and_write_slice(w, va, kva_lo, o, p, chunk) != 0) {
            if (khush_verify_and_write_slice(w, va, kva_hi, o, p, chunk) != 0) {
                return -1;
            }
        }
        off += chunk;
    }
    return 0;
}

#endif
