/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KHUSH_PARCEL_H
#define KHUSH_PARCEL_H

#if defined(KHUSH_KBUILD) || (defined(__KERNEL__) && !defined(KHUSH_KPM))
#include <linux/types.h>
#include <linux/stddef.h>
#else
#include <stdint.h>
#include <stddef.h>
#endif
#include "core.h"

#define KHUSH_PARCEL_SYST_HEADER 0x53595354U
#define KHUSH_PARCEL_MAX_SCAN    512U
#define KHUSH_INTENT_MAX_SCAN    4096U

struct khush_str_ref {
    uint32_t count;
    uint32_t data_offset;
    uint32_t next_offset;
    uint8_t  is_null;
};

struct khush_intent_targets {
    struct khush_str_ref action_str8;
    struct khush_str_ref pkg_str8;
    struct khush_str_ref comp_str16;
    uint8_t has_action;
    uint8_t has_pkg;
    uint8_t has_comp;
    uint8_t has_cat_launcher;
    char    action_copy[64];
    uint8_t pkg_copy[KHUSH_MAX_PKG_LEN];
    uint16_t comp_copy[KHUSH_MAX_PKG_LEN];
};

static inline uint32_t khush_align4(uint32_t v)
{
    return (v + 3U) & ~3U;
}

static inline uint32_t khush_read_u32(const uint8_t *buf, uint32_t off)
{
    return (uint32_t)buf[off]
         | ((uint32_t)buf[off + 1] << 8)
         | ((uint32_t)buf[off + 2] << 16)
         | ((uint32_t)buf[off + 3] << 24);
}

static inline uint16_t khush_read_u16(const uint8_t *buf, uint32_t off)
{
    return (uint16_t)((uint16_t)buf[off] | ((uint16_t)buf[off + 1] << 8));
}

/* Unified Parcel String8/String16 reader: returns 0=present, 1=null, -1=oob/invalid. */
static inline int khush_parcel_read_str(const uint8_t *buf, uint32_t buf_len,
                                        uint32_t off, int is_u16, struct khush_str_ref *out)
{
    if (off + 4U > buf_len) return -1;
    int32_t slen = (int32_t)khush_read_u32(buf, off);
    if (slen < 0) {
        out->count = 0;
        out->data_offset = off + 4U;
        out->next_offset = off + 4U;
        out->is_null = 1;
        return 1;
    }
    uint32_t max_chars = is_u16 ? 1024U : 2048U;
    if ((uint32_t)slen > max_chars) return -1;
    uint32_t raw_bytes = is_u16 ? (((uint32_t)slen + 1U) * 2U) : ((uint32_t)slen + 1U);
    uint32_t aligned = khush_align4(raw_bytes);
    if (off + 4U + aligned > buf_len) return -1;

    out->count = (uint32_t)slen;
    out->data_offset = off + 4U;
    out->next_offset = off + 4U + aligned;
    out->is_null = 0;
    return 0;
}

static inline int khush_parcel_read_str16(const uint8_t *buf, uint32_t buf_len,
                                          uint32_t off, struct khush_str_ref *out)
{
    return khush_parcel_read_str(buf, buf_len, off, 1, out);
}

static inline int khush_parcel_read_str8(const uint8_t *buf, uint32_t buf_len,
                                         uint32_t off, struct khush_str_ref *out)
{
    return khush_parcel_read_str(buf, buf_len, off, 0, out);
}

static inline int khush_str16_equals_ascii(const uint8_t *buf,
                                           const struct khush_str_ref *ref,
                                           const char *ascii, uint32_t ascii_len)
{
    if (ref->is_null || ref->count != ascii_len) return 0;
    for (uint32_t i = 0; i < ascii_len; i++) {
        if (khush_read_u16(buf, ref->data_offset + i * 2U) != (uint16_t)(unsigned char)ascii[i])
            return 0;
    }
    return 1;
}

static inline uint8_t khush_dummy_char(uint32_t i)
{
    if (i == 0U) return (uint8_t)'z';
    if (i == 1U) return (uint8_t)'.';
    if (i == 2U) return (uint8_t)'k';
    return (uint8_t)('0' + (i % 10U));
}

static inline void khush_fill_dummy_utf16(uint16_t *dst, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) dst[i] = (uint16_t)khush_dummy_char(i);
}

static inline void khush_fill_dummy_utf8(uint8_t *dst, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) dst[i] = khush_dummy_char(i);
}

static inline int khush_is_dummy_utf16(const uint16_t *s, uint32_t len)
{
    if (!s || len == 0U) return 0;
    for (uint32_t i = 0; i < len; i++) {
        if (s[i] != (uint16_t)khush_dummy_char(i)) return 0;
    }
    return 1;
}

static inline int khush_parcel_parse_iface_at(const uint8_t *buf, uint32_t buf_len,
                                              uint32_t token_off, uint32_t *arg0_off)
{
#define KHUSH_DESC_ENTRY(s) { s, (uint32_t)(sizeof(s) - 1U) }
    static const struct {
        const char *desc;
        uint32_t    len;
    } ifaces[] = {
        KHUSH_DESC_ENTRY("android.content.pm.IPackageManager"),
        KHUSH_DESC_ENTRY("android.content.pm.IPackageManagerNative"),
        KHUSH_DESC_ENTRY("android.permission.IPermissionManager"),
        KHUSH_DESC_ENTRY("android.content.pm.ILauncherApps"),
        KHUSH_DESC_ENTRY("android.app.IActivityManager"),
        KHUSH_DESC_ENTRY("com.android.internal.view.IInputMethodManager"),
        KHUSH_DESC_ENTRY("android.view.accessibility.IAccessibilityManager"),
        KHUSH_DESC_ENTRY("android.app.usage.IUsageStatsManager"),
        KHUSH_DESC_ENTRY("android.content.pm.IPackageInstaller"),
        KHUSH_DESC_ENTRY("android.content.pm.IShortcutService"),
        KHUSH_DESC_ENTRY("com.android.internal.app.IAppOpsService"),
    };
#undef KHUSH_DESC_ENTRY
    struct khush_str_ref desc;
    if (khush_parcel_read_str16(buf, buf_len, token_off, &desc) != 0) return -1;
    for (int i = 0; i <= KHUSH_IFACE_MAX; i++) {
        if (khush_str16_equals_ascii(buf, &desc, ifaces[i].desc, ifaces[i].len)) {
            *arg0_off = desc.next_offset;
            return i;
        }
    }
    return -1;
}

static inline int khush_parcel_parse_iface(const uint8_t *buf, uint32_t buf_len,
                                           uint32_t *arg0_off)
{
    if (buf_len < 20U) return -1;
    int rc = khush_parcel_parse_iface_at(buf, buf_len, 12U, arg0_off);
    if (rc >= 0) return rc;
    return khush_parcel_parse_iface_at(buf, buf_len, 8U, arg0_off);
}

static inline int khush_u_read_u32(uint64_t base, uint32_t total, uint32_t off, uint32_t *out)
{
    if (off + 4U > total) return -1;
    uint8_t b[4];
    if (khush_os_copy_from_user(b, (const void *)(uintptr_t)(base + off), 4U) != 0) return -1;
    *out = khush_read_u32(b, 0);
    return 0;
}

static inline int khush_u_skip_str(uint64_t base, uint32_t total, uint32_t off, int is_u16,
                                   struct khush_str_ref *ref_out, void *copy_dst, uint32_t copy_cap)
{
    uint32_t raw = 0;
    if (khush_u_read_u32(base, total, off, &raw) != 0) return -1;
    int32_t slen = (int32_t)raw;
    if (slen < 0) {
        if (ref_out) {
            ref_out->count = 0;
            ref_out->data_offset = off + 4U;
            ref_out->next_offset = off + 4U;
            ref_out->is_null = 1;
        }
        return 1;
    }
    uint32_t max_chars = is_u16 ? (KHUSH_INTENT_MAX_SCAN / 2U) : KHUSH_INTENT_MAX_SCAN;
    if ((uint32_t)slen > max_chars) return -1;
    uint32_t elem_sz = is_u16 ? 2U : 1U;
    uint32_t aligned = khush_align4(((uint32_t)slen + 1U) * elem_sz);
    if (off + 4U + aligned > total) return -1;
    if (ref_out) {
        ref_out->count = (uint32_t)slen;
        ref_out->data_offset = off + 4U;
        ref_out->next_offset = off + 4U + aligned;
        ref_out->is_null = 0;
    }
    if (copy_dst && copy_cap > 0 && (uint32_t)slen < copy_cap) {
        if ((uint32_t)slen > 0 &&
            khush_os_copy_from_user(copy_dst, (const void *)(uintptr_t)(base + off + 4U),
                                    (size_t)slen * elem_sz) != 0)
            return -1;
        if (is_u16) ((uint16_t *)copy_dst)[slen] = 0;
        else        ((uint8_t *)copy_dst)[slen] = 0;
    }
    return 0;
}

static inline int khush_u_skip_str8(uint64_t base, uint32_t total, uint32_t off,
                                    struct khush_str_ref *ref_out, void *copy_dst, uint32_t copy_cap)
{
    return khush_u_skip_str(base, total, off, 0, ref_out, copy_dst, copy_cap);
}

static inline int khush_u_skip_str16(uint64_t base, uint32_t total, uint32_t off,
                                     struct khush_str_ref *ref_out, uint16_t *copy_dst, uint32_t copy_cap)
{
    return khush_u_skip_str(base, total, off, 1, ref_out, copy_dst, copy_cap);
}

static inline int khush_u_skip_uri_part(uint64_t base, uint32_t total, uint32_t *cur)
{
    uint32_t repr = 0;
    if (khush_u_read_u32(base, total, *cur, &repr) != 0) return -1;
    *cur += 4U;
    if (repr > 2U) return -1;
    struct khush_str_ref tmp;
    int n = (repr == 0U) ? 2 : 1;
    for (int i = 0; i < n; i++) {
        if (khush_u_skip_str8(base, total, *cur, &tmp, NULL, 0) < 0) return -1;
        *cur = tmp.next_offset;
    }
    return 0;
}

static inline int khush_parcel_parse_intent_user_ex(uint64_t base, uint32_t data_size,
                                                    uint32_t off, int has_ext_flags,
                                                    int uri_flat,
                                                    struct khush_intent_targets *out)
{
    khush_bzero(out, sizeof(*out));
    uint32_t limit = (data_size > KHUSH_INTENT_MAX_SCAN) ? KHUSH_INTENT_MAX_SCAN : data_size;

    uint32_t present = 0;
    if (khush_u_read_u32(base, limit, off, &present) != 0) return -1;
    if (present == 0U) return 0;
    uint32_t cur = off + 4U;

    int act_rc = khush_u_skip_str8(base, limit, cur, &out->action_str8,
                                   out->action_copy, sizeof(out->action_copy));
    if (act_rc < 0) return -1;
    if (act_rc == 0 && out->action_str8.count > 0) out->has_action = 1;
    cur = out->action_str8.next_offset;

    uint32_t uri_type = 0;
    if (khush_u_read_u32(base, limit, cur, &uri_type) != 0) return -1;
    cur += 4U;
    struct khush_str_ref tmp;
    if (uri_type >= 1U && uri_type <= 3U) {
        char ustr[64];
        ustr[0] = '\0';
        int urc = khush_u_skip_str8(base, limit, cur, &tmp, ustr, sizeof(ustr));
        if (urc < 0) return -1;
        cur = tmp.next_offset;
        if (uri_type == 2U || uri_type == 3U) {
            int flat = uri_flat;
            if (!flat && urc == 0) {
                for (uint32_t i = 0; i < sizeof(ustr) && ustr[i]; i++) {
                    if (ustr[i] == ':' || ustr[i] == '/') { flat = 1; break; }
                }
            }
            if (!flat) {
                int nparts = (uri_type == 2U) ? 2 : 4;
                for (int p = 0; p < nparts; p++) {
                    if (khush_u_skip_uri_part(base, limit, &cur) != 0) return -1;
                }
            }
        }
    } else if (uri_type != 0U) {
        return 0;
    }

    for (int i = 0; i < 2; i++) {
        if (khush_u_skip_str8(base, limit, cur, &tmp, NULL, 0) < 0) return -1;
        cur = tmp.next_offset;
    }

    uint32_t flags_bytes = has_ext_flags ? 8U : 4U;
    if (cur + flags_bytes > limit) return -1;
    cur += flags_bytes;

    int pkg_rc = khush_u_skip_str8(base, limit, cur, &out->pkg_str8,
                                   out->pkg_copy, sizeof(out->pkg_copy));
    if (pkg_rc < 0) return -1;
    if (pkg_rc == 0 && out->pkg_str8.count > 0) out->has_pkg = 1;
    cur = out->pkg_str8.next_offset;

    int comp_rc = khush_u_skip_str16(base, limit, cur, &out->comp_str16,
                                     out->comp_copy, KHUSH_MAX_PKG_LEN);
    if (comp_rc < 0) return 0;
    cur = out->comp_str16.next_offset;
    if (comp_rc == 0 && out->comp_str16.count > 0) {
        out->has_comp = 1;
        if (khush_u_skip_str16(base, limit, cur, &tmp, NULL, 0) < 0) return 0;
        cur = tmp.next_offset;
    }

    uint32_t has_bounds = 0;
    if (khush_u_read_u32(base, limit, cur, &has_bounds) != 0) return 0;
    cur += 4U;
    if (has_bounds != 0U) {
        if (cur + 16U > limit) return 0;
        cur += 16U;
    }

    uint32_t ncats = 0;
    if (khush_u_read_u32(base, limit, cur, &ncats) != 0) return 0;
    cur += 4U;
    if (ncats > 32U) return 0;
    static const char cat_launcher[] = "android.intent.category.LAUNCHER";
    for (uint32_t i = 0; i < ncats; i++) {
        char cat[64];
        cat[0] = '\0';
        int crc = khush_u_skip_str8(base, limit, cur, &tmp, cat, sizeof(cat));
        if (crc < 0) break;
        if (crc == 0 && tmp.count == sizeof(cat_launcher) - 1U &&
            khush_memcmp(cat, cat_launcher, sizeof(cat_launcher) - 1U) == 0) {
            out->has_cat_launcher = 1;
        }
        cur = tmp.next_offset;
    }
    return 0;
}

static inline int khush_parcel_parse_intent_user(uint64_t base, uint32_t data_size,
                                                 uint32_t off, int has_ext_flags,
                                                 struct khush_intent_targets *out)
{
    return khush_parcel_parse_intent_user_ex(base, data_size, off, has_ext_flags, 0, out);
}

static inline int khush_parcel_parse_intent(const uint8_t *buf, uint32_t buf_len,
                                            uint32_t off, int has_ext_flags,
                                            struct khush_intent_targets *out)
{
    return khush_parcel_parse_intent_user_ex((uint64_t)(uintptr_t)buf, buf_len, off, has_ext_flags, 0, out);
}

#endif
