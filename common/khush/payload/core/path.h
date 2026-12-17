/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KHUSH_PATH_H
#define KHUSH_PATH_H

#if defined(KHUSH_KBUILD) || (defined(__KERNEL__) && !defined(KHUSH_KPM))
#include <linux/types.h>
#include <linux/stddef.h>
#else
#include <stdint.h>
#include <stddef.h>
#endif
#include "core.h"

static inline char khush_ascii_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static inline int khush_prefix_eq(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

static inline int khush_prefix_ieq(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (khush_ascii_lower(a[i]) != khush_ascii_lower(b[i])) return 0;
    }
    return 1;
}

static inline int khush_is_ignorable_cp(uint32_t cp)
{
    if (cp == 0x00ADU || cp == 0x034FU || cp == 0x061CU ||
        cp == 0x3164U || cp == 0xFEFFU || cp == 0xFFA0U)
        return 1;
    if ((cp >= 0x115FU && cp <= 0x1160U) ||
        (cp >= 0x17B4U && cp <= 0x17B5U) ||
        (cp >= 0x180BU && cp <= 0x180FU) ||
        (cp >= 0x200BU && cp <= 0x200FU) ||
        (cp >= 0x202AU && cp <= 0x202EU) ||
        (cp >= 0x2060U && cp <= 0x206FU) ||
        (cp >= 0xFE00U && cp <= 0xFE0FU) ||
        (cp >= 0xFFF0U && cp <= 0xFFF8U) ||
        (cp >= 0x1BCA0U && cp <= 0x1BCA3U) ||
        (cp >= 0x1D173U && cp <= 0x1D17AU) ||
        (cp >= 0xE0000U && cp <= 0xE0FFFU))
        return 1;
    return 0;
}

static inline size_t khush_utf8_decode(const char *s, size_t max_n, uint32_t *cp)
{
    uint8_t b0 = (uint8_t)s[0];
    if (b0 < 0x80U) { *cp = b0; return 1; }
    if ((b0 & 0xE0U) == 0xC0U && max_n >= 2) {
        uint8_t b1 = (uint8_t)s[1];
        if ((b1 & 0xC0U) == 0x80U) {
            *cp = ((uint32_t)(b0 & 0x1FU) << 6) | (uint32_t)(b1 & 0x3FU);
            return 2;
        }
    } else if ((b0 & 0xF0U) == 0xE0U && max_n >= 3) {
        uint8_t b1 = (uint8_t)s[1], b2 = (uint8_t)s[2];
        if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U) {
            *cp = ((uint32_t)(b0 & 0x0FU) << 12) |
                  ((uint32_t)(b1 & 0x3FU) << 6) |
                  (uint32_t)(b2 & 0x3FU);
            return 3;
        }
    } else if ((b0 & 0xF8U) == 0xF0U && max_n >= 4) {
        uint8_t b1 = (uint8_t)s[1], b2 = (uint8_t)s[2], b3 = (uint8_t)s[3];
        if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U && (b3 & 0xC0U) == 0x80U) {
            *cp = ((uint32_t)(b0 & 0x07U) << 18) |
                  ((uint32_t)(b1 & 0x3FU) << 12) |
                  ((uint32_t)(b2 & 0x3FU) << 6) |
                  (uint32_t)(b3 & 0x3FU);
            return 4;
        }
    }
    *cp = b0;
    return 1;
}

static __attribute__((__noinline__, __unused__))
size_t khush_canonicalize_path_ex(const char *src, char *dst, size_t cap,
                                  int *had_ignorable)
{
    if (had_ignorable) *had_ignorable = 0;
    if (!src || !src[0] || cap < 2) return 0;

    if (src[0] == '/') {
        size_t n = 0;
        int need_slow = 0;
        char prev = 0;
        while (src[n] != '\0') {
            uint8_t c = (uint8_t)src[n];
            if (c >= 0x80U || (prev == '/' && (c == '/' || c == '.'))) {
                need_slow = 1;
                break;
            }
            if (n + 1 >= cap) break;
            dst[n++] = (char)c;
            prev = (char)c;
        }
        if (!need_slow) {
            if (n > 1 && dst[n - 1] == '/') n--;
            dst[n] = '\0';
            return n;
        }
    }

    int abs_path = (src[0] == '/');
    size_t out = 0;
    size_t i = 0;

    if (abs_path) {
        dst[out++] = '/';
        while (src[i] == '/') i++;
    }

    while (src[i] != '\0') {
        size_t start = i;
        while (src[i] != '\0' && src[i] != '/') i++;
        size_t raw_len = i - start;
        while (src[i] == '/') i++;

        char seg[128];
        size_t seg_len = 0;
        size_t p = 0;
        while (p < raw_len) {
            uint32_t cp = 0;
            size_t step = khush_utf8_decode(src + start + p, raw_len - p, &cp);
            if (khush_is_ignorable_cp(cp)) {
                if (had_ignorable) *had_ignorable = 1;
            } else {
                for (size_t k = 0; k < step && seg_len < sizeof(seg); k++) {
                    seg[seg_len++] = src[start + p + k];
                }
            }
            p += step;
        }

        if (seg_len == 0) continue;
        if (seg_len == 1 && seg[0] == '.') continue;
        if (seg_len == 2 && seg[0] == '.' && seg[1] == '.') {
            size_t floor_pos = abs_path ? 1U : 0U;
            if (out > floor_pos) {
                if (dst[out - 1] == '/') out--;
                while (out > floor_pos && dst[out - 1] != '/') out--;
            }
            continue;
        }

        if (out > 0 && dst[out - 1] != '/') {
            if (out + 1 >= cap) break;
            dst[out++] = '/';
        }
        if (out + seg_len >= cap) {
            seg_len = cap - 1 - out;
            if (seg_len == 0) break;
        }
        for (size_t k = 0; k < seg_len; k++) dst[out++] = seg[k];
    }

    if (out > 1 && dst[out - 1] == '/') out--;
    dst[out] = '\0';
    return out;
}

static inline size_t khush_canonicalize_path(const char *src, char *dst, size_t cap)
{
    return khush_canonicalize_path_ex(src, dst, cap, NULL);
}

static inline int khush_match_pkg_boundary(const char *seg, const char *pkg, uint16_t plen)
{
    if (!seg || !pkg || plen == 0) return 0;
    for (uint16_t i = 0; i < plen; i++) {
        if (khush_ascii_lower(seg[i]) != khush_ascii_lower(pkg[i])) return 0;
    }
    char c = seg[plen];
    return (c == '\0' || c == '/' || c == '-' || c == ':' || c == '=');
}

static inline uint32_t khush_extract_pkg_token(const char *seg, int *has_dot_out)
{
    uint32_t n = 0;
    int has_dot = 0;
    if (!seg) {
        if (has_dot_out) *has_dot_out = 0;
        return 0;
    }
    while (n < KHUSH_MAX_PKG_LEN) {
        char c = seg[n];
        if (c == '\0' || c == '/' || c == '-' || c == ':' || c == '=') break;
        if (c == '.') has_dot = 1;
        n++;
    }
    if (has_dot_out) *has_dot_out = has_dot;
    return n;
}

static inline const char *khush_skip_digits_slash(const char *p)
{
    const char *start = p;
    while (*p >= '0' && *p <= '9') p++;
    return (p > start && *p == '/') ? (p + 1) : NULL;
}

static inline const char *khush_skip_digits_end_or_slash(const char *p)
{
    const char *start = p;
    while (*p >= '0' && *p <= '9') p++;
    if (p == start) return NULL;
    return (*p == '\0' || *p == '/') ? p : NULL;
}

static __attribute__((__noinline__, __unused__))
const char *khush_storage_suffix(const char *canon)
{
    if (!canon || canon[0] != '/') return NULL;
    if (khush_prefix_ieq(canon, "/sdcard", 7) && (canon[7] == '\0' || canon[7] == '/'))
        return canon + 7;
    if (khush_prefix_eq(canon, "/storage/self/primary", 21) && (canon[21] == '\0' || canon[21] == '/'))
        return canon + 21;
    if (khush_prefix_eq(canon, "/storage/emulated/", 18))
        return khush_skip_digits_end_or_slash(canon + 18);
    if (khush_prefix_eq(canon, "/data/media/", 12))
        return khush_skip_digits_end_or_slash(canon + 12);

    if (khush_prefix_eq(canon, "/mnt/", 5)) {
        const char *m = canon + 5;
        static const struct { const char *pfx; uint8_t len; uint8_t has_primary; } uid_mnts[] = {
            { "user/",           5, 1 },
            { "installer/",     10, 0 },
            { "androidwritable/", 16, 0 },
            { "pass_through/",  13, 0 },
        };
        for (size_t i = 0; i < sizeof(uid_mnts) / sizeof(uid_mnts[0]); i++) {
            if (!khush_prefix_eq(m, uid_mnts[i].pfx, uid_mnts[i].len)) continue;
            const char *p = khush_skip_digits_slash(m + uid_mnts[i].len);
            if (!p) return NULL;
            if (uid_mnts[i].has_primary && khush_prefix_eq(p, "primary", 7) &&
                (p[7] == '\0' || p[7] == '/'))
                return p + 7;
            if (khush_prefix_eq(p, "emulated/", 9))
                return khush_skip_digits_end_or_slash(p + 9);
            return NULL;
        }
        if (khush_prefix_eq(m, "runtime/", 8)) {
            const char *r = m + 8;
            static const struct { const char *pfx; uint8_t len; } rt[] = {
                { "default/emulated/", 17 },
                { "read/emulated/",    14 },
                { "write/emulated/",   15 },
                { "full/emulated/",    14 },
            };
            for (size_t i = 0; i < sizeof(rt) / sizeof(rt[0]); i++) {
                if (khush_prefix_eq(r, rt[i].pfx, rt[i].len))
                    return khush_skip_digits_end_or_slash(r + rt[i].len);
            }
        }
    }
    return NULL;
}

static inline const char *khush_android_sub(const char *p)
{
    if (!p || !khush_prefix_ieq(p, "/Android/", 9)) return NULL;
    p += 9;
    if (khush_prefix_ieq(p, "data/", 5))  return p + 5;
    if (khush_prefix_ieq(p, "obb/", 4))   return p + 4;
    if (khush_prefix_ieq(p, "media/", 6)) return p + 6;
    return NULL;
}

static inline int khush_is_android_dir_root_suffix(const char *p)
{
    if (!p || !khush_prefix_ieq(p, "/Android/", 9)) return 0;
    p += 9;
    if (khush_prefix_ieq(p, "data", 4)  && p[4] == '\0') return 1;
    if (khush_prefix_ieq(p, "obb", 3)   && p[3] == '\0') return 1;
    if (khush_prefix_ieq(p, "media", 5) && p[5] == '\0') return 1;
    return 0;
}

static inline int khush_is_android_storage_root(const char *canon)
{
    if (!canon || !canon[0]) return 0;
    if (canon[0] != '/') {
        if (!khush_prefix_ieq(canon, "Android/", 8)) return 0;
        const char *p = canon + 8;
        return (khush_prefix_ieq(p, "data", 4)  && p[4] == '\0') ||
               (khush_prefix_ieq(p, "obb", 3)   && p[3] == '\0') ||
               (khush_prefix_ieq(p, "media", 5) && p[5] == '\0');
    }
    const char *suf = khush_storage_suffix(canon);
    return suf ? khush_is_android_dir_root_suffix(suf) : 0;
}

static inline const char *khush_sdcard_rel_from_suf(const char *suf)
{
    if (!suf || suf[0] != '/' || suf[1] == '\0') return NULL;
    return suf + 1;
}

static inline const char *khush_sdcard_rel(const char *canon)
{
    return khush_sdcard_rel_from_suf(khush_storage_suffix(canon));
}

static inline const char *khush_extract_abs_app_segment_ex(const char *canon, const char *suf,
                                                           int *is_data_app_out)
{
    if (is_data_app_out) *is_data_app_out = 0;
    if (!canon || canon[0] != '/') return NULL;

    if (khush_prefix_eq(canon, "/data/", 6)) {
        const char *d = canon + 6;
        if (khush_prefix_eq(d, "data/", 5)) return d + 5;
        if (khush_prefix_eq(d, "user/", 5)) return khush_skip_digits_slash(d + 5);
        if (khush_prefix_eq(d, "user_de/", 8)) return khush_skip_digits_slash(d + 8);
        if (khush_prefix_eq(d, "app/", 4)) {
            if (is_data_app_out) *is_data_app_out = 1;
            const char *p = d + 4;
            if (p[0] == '~' && p[1] == '~') {
                while (*p && *p != '/') p++;
                return (*p == '/') ? (p + 1) : NULL;
            }
            return p;
        }
        if (khush_prefix_eq(d, "misc/profiles/ref/", 18)) return d + 18;
        if (khush_prefix_eq(d, "misc/profiles/cur/", 18)) return khush_skip_digits_slash(d + 18);
        if (khush_prefix_eq(d, "misc_ce/", 8) || khush_prefix_eq(d, "misc_de/", 8)) {
            const char *p = khush_skip_digits_slash(d + 8);
            if (p && khush_prefix_eq(p, "sdksandbox/", 11)) return p + 11;
        }
    }

    return suf ? khush_android_sub(suf) : NULL;
}

static inline const char *khush_extract_abs_app_segment(const char *canon)
{
    return khush_extract_abs_app_segment_ex(canon, khush_storage_suffix(canon), NULL);
}

static inline uint8_t khush_classify_dir_path(const char *canon, uint8_t *is_sdcard_out)
{
    if (is_sdcard_out) *is_sdcard_out = 0;
    if (!canon || canon[0] != '/') return KHUSH_DIR_SCOPE_NONE;

    if (khush_prefix_eq(canon, "/data/", 6)) {
        const char *d = canon + 6;
        if (khush_strcmp(d, "data") == 0 || khush_strcmp(d, "app") == 0 ||
            khush_strcmp(d, "misc/profiles/ref") == 0)
            return KHUSH_DIR_SCOPE_PKG_PARENT;
        if (khush_prefix_eq(d, "user/", 5) || khush_prefix_eq(d, "user_de/", 8)) {
            const char *end = khush_skip_digits_end_or_slash(d + (d[4] == '/' ? 5 : 8));
            if (end && *end == '\0') return KHUSH_DIR_SCOPE_PKG_PARENT;
        }
        if (khush_prefix_eq(d, "app/~~", 6)) {
            const char *p = d + 6;
            while (*p && *p != '/') p++;
            if (*p == '\0') return KHUSH_DIR_SCOPE_PKG_PARENT;
        }
        if (khush_prefix_eq(d, "misc/profiles/cur/", 18)) {
            const char *end = khush_skip_digits_end_or_slash(d + 18);
            if (end && *end == '\0') return KHUSH_DIR_SCOPE_PKG_PARENT;
        }
        if (khush_prefix_eq(d, "misc_ce/", 8) || khush_prefix_eq(d, "misc_de/", 8)) {
            const char *p = khush_skip_digits_slash(d + 8);
            if (p && khush_strcmp(p, "sdksandbox") == 0) return KHUSH_DIR_SCOPE_PKG_PARENT;
        }
    }

    const char *suf = khush_storage_suffix(canon);
    if (suf) {
        if (is_sdcard_out) *is_sdcard_out = 1;
        return khush_is_android_dir_root_suffix(suf)
             ? KHUSH_DIR_SCOPE_PKG_PARENT
             : KHUSH_DIR_SCOPE_SDCARD;
    }
    return KHUSH_DIR_SCOPE_NONE;
}

#endif
