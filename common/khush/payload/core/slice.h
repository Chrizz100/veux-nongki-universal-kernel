/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KHUSH_SLICE_H
#define KHUSH_SLICE_H

#include "core.h"
#include "parcel.h"

#define KHUSH_SLICE_APPINFO      1
#define KHUSH_SLICE_PKGINFO      2
#define KHUSH_SLICE_RESOLVEINFO  3
#define KHUSH_SLICE_LAUNCHER_ACT 4
#define KHUSH_SLICE_MAX_ITEMS    176
#define KHUSH_SLICE_WIN_SIZE    320U
#define KHUSH_SLICE_OVERLAP     224U
#define KHUSH_SLICE_MAX_SPAN    131068U
#define KHUSH_RO_CHUNK          128U
#define KHUSH_SLICE_HID_BIT     0x8000U
#define KHUSH_SLICE_OFF_MASK    0x7FFFU

__attribute__((__noinline__))
static int khush_ro_write_bytes(uint64_t uaddr, const void *src, uint32_t len)
{
    uint32_t off = 0;
    while (off < len) {
        uint32_t step = len - off;
        if (step > KHUSH_RO_CHUNK) step = KHUSH_RO_CHUNK;
        uint8_t orig[KHUSH_RO_CHUNK];
        if (khush_os_copy_from_user(orig, (const void *)(uintptr_t)(uaddr + off), step) != 0)
            return -1;
        if (khush_os_write_ro_user((void *)(uintptr_t)(uaddr + off), orig,
                                   (const uint8_t *)src + off, step) != 0)
            return -1;
        off += step;
    }
    return 0;
}

static inline int khush_ro_write_u32(uint64_t uaddr, uint32_t v)
{
    return khush_ro_write_bytes(uaddr, &v, 4U);
}

static inline int khush_ro_write_u64(uint64_t uaddr, uint64_t v)
{
    return khush_ro_write_bytes(uaddr, &v, 8U);
}

/* Left-to-right overlapping move (requires dst_uaddr <= src_uaddr). */
__attribute__((__noinline__))
static int khush_ro_memmove_left(uint64_t dst_uaddr, uint64_t src_uaddr, uint32_t len)
{
    if (dst_uaddr == src_uaddr || len == 0) return 0;
    if (dst_uaddr > src_uaddr) return -1;
    uint32_t off = 0;
    while (off < len) {
        uint32_t step = len - off;
        if (step > KHUSH_RO_CHUNK) step = KHUSH_RO_CHUNK;
        uint8_t sbuf[KHUSH_RO_CHUNK];
        uint8_t orig[KHUSH_RO_CHUNK];
        if (khush_os_copy_from_user(sbuf, (const void *)(uintptr_t)(src_uaddr + off), step) != 0)
            return -1;
        if (khush_os_copy_from_user(orig, (const void *)(uintptr_t)(dst_uaddr + off), step) != 0)
            return -1;
        if (khush_memcmp(sbuf, orig, step) != 0) {
            if (khush_os_write_ro_user((void *)(uintptr_t)(dst_uaddr + off), orig, sbuf, step) != 0)
                return -1;
        }
        off += step;
    }
    return 0;
}

static inline int slice_is_pkg_char(uint8_t c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '.';
}

static int slice_parse_str(const uint8_t *b, uint32_t off, uint32_t end, int is_u16,
                           int nullable, int require_pkg,
                           uint32_t *str_off_out, uint32_t *str_len_out)
{
    if (off + 4U > end) return -1;
    int32_t slen = (int32_t)khush_read_u32(b, off);
    if (slen == -1) {
        if (!nullable) return -1;
        if (str_off_out) *str_off_out = 0;
        if (str_len_out) *str_len_out = 0;
        return (int)(off + 4U);
    }
    if (slen < 0 || (uint32_t)slen > 256U) return -1;
    uint32_t len = (uint32_t)slen;
    uint32_t step = is_u16 ? 2U : 1U;
    uint32_t next = off + 4U + khush_align4((len + 1U) * step);
    if (next > end) return -1;

    uint32_t term = is_u16 ? (uint32_t)khush_read_u16(b, off + 4U + len * 2U)
                           : (uint32_t)b[off + 4U + len];
    if (term != 0U) return -1;
    if (!is_u16) {
        for (uint32_t i = off + 4U + len + 1U; i < next; i++) {
            if (b[i] != 0) return -1;
        }
    }

    if (require_pkg) {
        if (len < 3U || len >= KHUSH_MAX_PKG_LEN) return -1;
        uint16_t c0 = is_u16 ? khush_read_u16(b, off + 4U) : (uint16_t)b[off + 4U];
        if (c0 > 0x7FU || !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z'))) return -1;
        uint16_t clast = is_u16 ? khush_read_u16(b, off + 4U + (len - 1U) * 2U)
                                : (uint16_t)b[off + 4U + len - 1U];
        if (clast == (uint16_t)'.') return -1;
        int dots = 0;
        uint16_t prev = 0;
        for (uint32_t i = 0; i < len; i++) {
            uint16_t c = is_u16 ? khush_read_u16(b, off + 4U + i * 2U)
                                : (uint16_t)b[off + 4U + i];
            if (c > 0x7FU || !slice_is_pkg_char((uint8_t)c)) return -1;
            if (c == (uint16_t)'.') {
                dots++;
                if (prev == (uint16_t)'.') return -1;
            }
            prev = c;
        }
        if (dots == 0 && len < 4U) return -1;
    } else {
        for (uint32_t i = 0; i < len; i++) {
            uint16_t c = is_u16 ? khush_read_u16(b, off + 4U + i * 2U)
                                : (uint16_t)b[off + 4U + i];
            if ((is_u16 && c == 0U) || (c < 0x20U && c != '\t' && c != '\n' && c != '\r'))
                return -1;
        }
    }
    if (str_off_out) *str_off_out = off + 4U;
    if (str_len_out) *str_len_out = len;
    return (int)next;
}

static int slice_parse_str_any(const uint8_t *b, uint32_t off, uint32_t end,
                               int nullable, int require_pkg,
                               uint32_t *str_off_out, uint32_t *str_len_out, int *is_u16_out)
{
    int p = slice_parse_str(b, off, end, 0, nullable, require_pkg, str_off_out, str_len_out);
    if (p >= 0) {
        if (is_u16_out) *is_u16_out = 0;
        return p;
    }
    p = slice_parse_str(b, off, end, 1, nullable, require_pkg, str_off_out, str_len_out);
    if (p >= 0) {
        if (is_u16_out) *is_u16_out = 1;
        return p;
    }
    return -1;
}

static int slice_parse_pkg_item_hdr(const uint8_t *b, uint32_t off, uint32_t end,
                                    int name_nullable,
                                    uint32_t *pkg_off_out, uint32_t *pkg_len_out, int *is_u16_out)
{
    int p = slice_parse_str_any(b, off, end, name_nullable, 0, NULL, NULL, NULL);
    if (p < 0) return 0;
    uint32_t po = 0, pl = 0;
    int u16 = 0;
    int p2 = slice_parse_str_any(b, (uint32_t)p, end, 0, 1, &po, &pl, &u16);
    if (p2 < 0) return 0;
    uint32_t q = (uint32_t)p2;
    if (q + 8U > end) return 0;
    uint32_t label_res = khush_read_u32(b, q);
    uint32_t text_kind = khush_read_u32(b, q + 4U);
    if (label_res != 0U && (label_res >> 24) == 0U) return 0;
    q += 8U;
    if (text_kind == 1U) {
        int next = slice_parse_str_any(b, q, end, 1, 0, NULL, NULL, NULL);
        if (next < 0) return 0;
        q = (uint32_t)next;
    } else if (text_kind != 0U) {
        return 0;
    }
    if (q + 20U > end) return 0;
    uint32_t icon = khush_read_u32(b, q);
    uint32_t logo = khush_read_u32(b, q + 4U);
    if (icon != 0U && (icon >> 24) == 0U) return 0;
    if (logo != 0U && (logo >> 24) == 0U) return 0;
    int32_t mlen = (int32_t)khush_read_u32(b, q + 8U);
    uint32_t mq = q + 12U;
    if (mlen == -1 || mlen == 0) {
        if (mq + 8U > end) return 0;
        uint32_t banner = khush_read_u32(b, mq);
        int32_t show_user = (int32_t)khush_read_u32(b, mq + 4U);
        if (banner != 0U && (banner >> 24) == 0U) return 0;
        if (show_user != -10000 && (show_user < -3 || show_user > 9999)) return 0;
    } else if (!(mlen > 0 && mq + 4U <= end && khush_read_u32(b, mq) == 0x4C444E42U)) {
        return 0;
    }
    if (pkg_off_out) *pkg_off_out = po;
    if (pkg_len_out) *pkg_len_out = pl;
    if (is_u16_out)  *is_u16_out  = u16;
    return 1;
}

__attribute__((__noinline__))
static int slice_is_appinfo_start(const uint8_t *b, uint32_t off, uint32_t end,
                                  uint32_t *pkg_off_out, uint32_t *pkg_len_out, int *is_u16_out)
{
    if (off + 40U > end) return 0;
    if (khush_read_u32(b, off) != 1U || khush_read_u32(b, off + 4U) != 0U) return 0;
    return slice_parse_pkg_item_hdr(b, off + 8U, end, 1, pkg_off_out, pkg_len_out, is_u16_out);
}

__attribute__((__noinline__))
static int slice_is_pkginfo_start(const uint8_t *b, uint32_t off, uint32_t end,
                                  uint32_t *pkg_off_out, uint32_t *pkg_len_out, int *is_u16_out)
{
    if (off + 48U > end) return 0;
    if (khush_read_u32(b, off) != 1U) return 0;
    uint32_t po = 0, pl = 0;
    int u16 = 0;
    int p = slice_parse_str_any(b, off + 4U, end, 0, 1, &po, &pl, &u16);
    if (p < 0) return 0;
    uint32_t cur = (uint32_t)p;
    if (cur + 4U > end) return 0;
    int32_t nsplits = (int32_t)khush_read_u32(b, cur);
    cur += 4U;
    if (nsplits < -1 || nsplits > 64) return 0;
    for (int32_t i = 0; i < nsplits; i++) {
        p = slice_parse_str_any(b, cur, end, 1, 0, NULL, NULL, NULL);
        if (p < 0) return 0;
        cur = (uint32_t)p;
    }
    if (cur + 8U > end) return 0;
    cur += 8U;
    p = slice_parse_str_any(b, cur, end, 1, 0, NULL, NULL, NULL);
    if (p < 0) return 0;
    cur = (uint32_t)p;
    if (cur + 8U > end) return 0;
    cur += 4U;
    int32_t nrev = (int32_t)khush_read_u32(b, cur);
    cur += 4U;
    if (nrev < -1 || nrev > 64) return 0;
    if (nrev != nsplits && !(nrev == -1 && nsplits <= 0) && !(nsplits == -1 && nrev <= 0))
        return 0;
    if (nrev > 0) {
        if (cur + (uint32_t)nrev * 4U > end) return 0;
        cur += (uint32_t)nrev * 4U;
    }
    p = slice_parse_str_any(b, cur, end, 1, 0, NULL, NULL, NULL);
    if (p < 0) return 0;
    cur = (uint32_t)p;
    if (cur + 8U > end) return 0;
    uint32_t shared_lbl = khush_read_u32(b, cur);
    if (shared_lbl != 0U && (shared_lbl >> 24) == 0U) return 0;
    int app_ok = 0;
    for (uint32_t delta = 4U; delta <= 12U && cur + delta + 40U <= end; delta += 4U) {
        if (khush_read_u32(b, cur + delta) == 1U &&
            slice_is_appinfo_start(b, cur + delta, end, NULL, NULL, NULL)) {
            app_ok = 1;
            break;
        }
    }
    if (!app_ok && cur + 28U <= end && khush_read_u32(b, cur + 4U) == 0U) {
        /* PackageInfo with null applicationInfo (APEX / archived packages on Android 15-17):
         * sharedUserLabel(4) + appInfo=0(4) + firstInstallTime(8) + lastUpdateTime(8) + gidsLen(4). */
        uint64_t fit = (uint64_t)khush_read_u32(b, cur + 8U) |
                       ((uint64_t)khush_read_u32(b, cur + 12U) << 32);
        int32_t gids_len = (int32_t)khush_read_u32(b, cur + 24U);
        if ((fit == 0ULL || fit >= 946684800000ULL) && gids_len >= -1 && gids_len <= 64)
            app_ok = 1;
    }
    if (!app_ok) return 0;
    if (pkg_off_out) *pkg_off_out = po;
    if (pkg_len_out) *pkg_len_out = pl;
    if (is_u16_out)  *is_u16_out  = u16;
    return 1;
}

__attribute__((__noinline__))
static int slice_is_resolveinfo_start(const uint8_t *b, uint32_t off, uint32_t end,
                                      uint32_t *pkg_off_out, uint32_t *pkg_len_out, int *is_u16_out)
{
    if (off + 44U > end) return 0;
    if (khush_read_u32(b, off) != 1U) return 0;
    uint32_t ctype = khush_read_u32(b, off + 4U);
    if (ctype < 1U || ctype > 3U) return 0;
    return slice_parse_pkg_item_hdr(b, off + 8U, end, 0, pkg_off_out, pkg_len_out, is_u16_out);
}

/* LauncherActivityInfoInternal: present(1) + mActivityInfo_present(1) + PackageItemInfo(...) */
__attribute__((__noinline__))
static int slice_is_launcher_act_start(const uint8_t *b, uint32_t off, uint32_t end,
                                       uint32_t *pkg_off_out, uint32_t *pkg_len_out, int *is_u16_out)
{
    if (off + 44U > end) return 0;
    if (khush_read_u32(b, off) != 1U || khush_read_u32(b, off + 4U) != 1U) return 0;
    return slice_parse_pkg_item_hdr(b, off + 8U, end, 0, pkg_off_out, pkg_len_out, is_u16_out);
}

/* Skip Android 11-17 EX_HAS_NOTED_APPOPS (-127) and EX_HAS_STRICTMODE (-128) reply headers. */
static inline int khush_skip_reply_headers(uint64_t data_uaddr, uint32_t data_size,
                                           uint32_t *base_off_out)
{
    uint32_t off = 0;
    for (int guard = 0; guard < 4; guard++) {
        uint32_t code = 0;
        if (khush_u_read_u32(data_uaddr, data_size, off, &code) != 0) return -1;
        if (code != 0xFFFFFF81U && code != 0xFFFFFF80U) break;
        uint32_t hlen = 0;
        if (khush_u_read_u32(data_uaddr, data_size, off + 4U, &hlen) != 0) return -1;
        if (hlen > 4096U || off + 8U > data_size || hlen > data_size - (off + 8U)) return -1;
        off += 8U + hlen;
    }
    *base_off_out = off;
    return 0;
}

static int slice_u_skip_str(uint64_t data_uaddr, uint32_t end_off, uint32_t off,
                            int is_u16, int nullable, uint32_t *next_out)
{
    uint32_t raw = 0U;
    if (khush_u_read_u32(data_uaddr, end_off, off, &raw) != 0) return -1;
    int32_t slen = (int32_t)raw;
    if (slen == -1) {
        if (!nullable) return -1;
        *next_out = off + 4U;
        return 0;
    }
    if (slen < 0 || (uint32_t)slen > 256U) return -1;
    uint32_t len = (uint32_t)slen;
    uint32_t step = is_u16 ? 2U : 1U;
    uint32_t next = off + 4U + khush_align4((len + 1U) * step);
    if (next > end_off) return -1;
    uint16_t term16 = 0U;
    uint8_t term8 = 0U;
    if (is_u16) {
        if (khush_os_copy_from_user(&term16,
                (const void *)(uintptr_t)(data_uaddr + off + 4U + len * 2U), 2U) != 0 ||
            term16 != 0U)
            return -1;
    } else {
        if (khush_os_copy_from_user(&term8,
                (const void *)(uintptr_t)(data_uaddr + off + 4U + len), 1U) != 0 ||
            term8 != 0U)
            return -1;
    }
    *next_out = next;
    return 0;
}

/* Fallback for PackageInfo items with many splitNames whose header spills past KHUSH_SLICE_WIN_SIZE. */
__attribute__((__noinline__))
static int slice_is_pkginfo_start_user(uint64_t data_uaddr, uint32_t abs_o, uint32_t end_off,
                                       uint32_t pkg_next_rel, int is_u16)
{
    uint32_t cur = abs_o + pkg_next_rel;
    uint32_t raw = 0U;
    if (khush_u_read_u32(data_uaddr, end_off, cur, &raw) != 0) return 0;
    int32_t nsplits = (int32_t)raw;
    cur += 4U;
    if (nsplits < -1 || nsplits > 64) return 0;
    for (int32_t i = 0; i < nsplits; i++) {
        if (slice_u_skip_str(data_uaddr, end_off, cur, is_u16, 1, &cur) != 0) return 0;
    }
    if (cur + 8U > end_off) return 0;
    cur += 8U;
    if (slice_u_skip_str(data_uaddr, end_off, cur, is_u16, 1, &cur) != 0) return 0;
    if (cur + 8U > end_off) return 0;
    cur += 4U;
    if (khush_u_read_u32(data_uaddr, end_off, cur, &raw) != 0) return 0;
    int32_t nrev = (int32_t)raw;
    cur += 4U;
    if (nrev < -1 || nrev > 64) return 0;
    if (nrev != nsplits && !(nrev == -1 && nsplits <= 0) && !(nsplits == -1 && nrev <= 0))
        return 0;
    if (nrev > 0) {
        if (cur + (uint32_t)nrev * 4U > end_off) return 0;
        cur += (uint32_t)nrev * 4U;
    }
    if (slice_u_skip_str(data_uaddr, end_off, cur, is_u16, 1, &cur) != 0) return 0;
    if (cur + 8U > end_off) return 0;

    uint32_t tlen = end_off - cur;
    if (tlen > 192U) tlen = 192U;
    uint8_t tail[192];
    if (khush_os_copy_from_user(tail, (const void *)(uintptr_t)(data_uaddr + cur), tlen) != 0)
        return 0;
    uint32_t shared_lbl = khush_read_u32(tail, 0U);
    if (shared_lbl != 0U && (shared_lbl >> 24) == 0U) return 0;
    for (uint32_t delta = 4U; delta <= 12U && delta + 40U <= tlen; delta += 4U) {
        if (khush_read_u32(tail, delta) == 1U &&
            slice_is_appinfo_start(tail, delta, tlen, NULL, NULL, NULL))
            return 1;
    }
    if (tlen >= 28U && khush_read_u32(tail, 4U) == 0U) {
        uint64_t fit = (uint64_t)khush_read_u32(tail, 8U) |
                       ((uint64_t)khush_read_u32(tail, 12U) << 32);
        int32_t gids_len = (int32_t)khush_read_u32(tail, 24U);
        if ((fit == 0ULL || fit >= 946684800000ULL) && gids_len >= -1 && gids_len <= 64)
            return 1;
    }
    return 0;
}

__attribute__((__noinline__))
static int khush_scan_slice_window(uint64_t data_uaddr, uint32_t start_off,
                                   uint32_t pos, uint32_t end_off,
                                   int slice_kind, uint32_t wflags, uint64_t self_key,
                                   uint16_t *rel_offs, uint32_t *nitems, uint32_t *hidden_cnt,
                                   uint32_t *last_abs_off, int *have_last,
                                   uint32_t *chunk_out)
{
    uint32_t chunk = end_off - pos;
    if (chunk > KHUSH_SLICE_WIN_SIZE) chunk = KHUSH_SLICE_WIN_SIZE;
    uint8_t win[KHUSH_SLICE_WIN_SIZE];
    if (khush_os_copy_from_user(win, (const void *)(uintptr_t)(data_uaddr + pos), chunk) != 0)
        return -1;

    uint32_t scan_limit = (pos + chunk < end_off && chunk > KHUSH_SLICE_OVERLAP)
                        ? (chunk - KHUSH_SLICE_OVERLAP)
                        : chunk;

    for (uint32_t o = 0; o + 40U <= chunk && o < scan_limit && *nitems < KHUSH_SLICE_MAX_ITEMS; o += 4U) {
        uint32_t abs_o = pos + o;
        if (*have_last && abs_o <= *last_abs_off) continue;
        if (abs_o < start_off || ((abs_o - start_off) & 3U) != 0U) continue;
        uint32_t delta4 = (abs_o - start_off) >> 2;
        if (delta4 > KHUSH_SLICE_OFF_MASK) continue;
        uint32_t po = 0, pl = 0;
        int is_u16 = 0;
        int hit = 0;
        if (slice_kind == KHUSH_SLICE_APPINFO)
            hit = slice_is_appinfo_start(win, o, chunk, &po, &pl, &is_u16);
        else if (slice_kind == KHUSH_SLICE_PKGINFO) {
            hit = slice_is_pkginfo_start(win, o, chunk, &po, &pl, &is_u16);
            if (!hit && pos + chunk < end_off && khush_read_u32(win, o) == 1U) {
                int p = slice_parse_str_any(win, o + 4U, chunk, 0, 1, &po, &pl, &is_u16);
                if (p > 0) {
                    hit = slice_is_pkginfo_start_user(data_uaddr, abs_o, end_off,
                                                      (uint32_t)p - o, is_u16);
                }
            }
        }
        else if (slice_kind == KHUSH_SLICE_RESOLVEINFO)
            hit = slice_is_resolveinfo_start(win, o, chunk, &po, &pl, &is_u16);
        else if (slice_kind == KHUSH_SLICE_LAUNCHER_ACT)
            hit = slice_is_launcher_act_start(win, o, chunk, &po, &pl, &is_u16);
        if (!hit) continue;
        int m = is_u16 ? khush_is_pkg_hidden_for_u16(wflags, self_key, (const uint16_t *)(win + po), pl)
                       : khush_is_pkg_hidden_for_u8(wflags, self_key, win + po, pl);
        rel_offs[*nitems] = (uint16_t)(delta4 | (m ? KHUSH_SLICE_HID_BIT : 0U));
        if (m) (*hidden_cnt)++;
        (*nitems)++;
        *last_abs_off = abs_o;
        *have_last = 1;
    }

    *chunk_out = chunk;
    return 0;
}

typedef void (*khush_slice_sanitize_fn)(uint64_t data_uaddr, uint64_t data_size,
                                        uint32_t wflags, uint64_t self_key);

__attribute__((__noinline__))
static int khush_excise_slice_range(uint64_t data_uaddr, uint32_t start_off, uint32_t end_off,
                                    int slice_kind, uint32_t wflags, uint64_t self_key,
                                    uint32_t max_excise, khush_slice_sanitize_fn sanitize_fn,
                                    uint32_t *new_end_out, uint32_t *survived_out,
                                    uint32_t *removed_out)
{
    *new_end_out = end_off;
    *survived_out = 0;
    *removed_out = 0;
    if (end_off <= start_off || (end_off - start_off) > KHUSH_SLICE_MAX_SPAN) return -1;

    uint16_t rel_offs[KHUSH_SLICE_MAX_ITEMS];
    uint32_t nitems = 0;
    uint32_t hidden_cnt = 0;
    uint32_t last_abs_off = 0;
    int have_last = 0;

    uint32_t pos = start_off;
    while (pos < end_off && nitems < KHUSH_SLICE_MAX_ITEMS) {
        uint32_t chunk = 0;
        if (khush_scan_slice_window(data_uaddr, start_off, pos, end_off, slice_kind,
                                    wflags, self_key, rel_offs, &nitems, &hidden_cnt,
                                    &last_abs_off, &have_last, &chunk) != 0)
            return -1;
        if (pos + chunk >= end_off) break;
        pos += (KHUSH_SLICE_WIN_SIZE - KHUSH_SLICE_OVERLAP);
    }

    if (nitems == 0 || (rel_offs[0] & KHUSH_SLICE_OFF_MASK) != 0U ||
        nitems >= KHUSH_SLICE_MAX_ITEMS)
        return -1;

    if (hidden_cnt == 0) {
        *survived_out = nitems;
        return 0;
    }

    uint32_t write_pos = start_off;
    uint32_t survived = 0;
    uint32_t removed = 0;
    for (uint32_t k = 0; k < nitems; k++) {
        uint32_t cur_off = start_off + ((uint32_t)(rel_offs[k] & KHUSH_SLICE_OFF_MASK) << 2);
        uint32_t item_end = (k + 1U < nitems)
                          ? (start_off + ((uint32_t)(rel_offs[k + 1U] & KHUSH_SLICE_OFF_MASK) << 2))
                          : end_off;
        int is_hid = (rel_offs[k] & KHUSH_SLICE_HID_BIT) != 0U;
        if (is_hid && removed < max_excise) {
            removed++;
            continue;
        }
        uint32_t item_len = item_end - cur_off;
        if (write_pos != cur_off) {
            if (khush_ro_memmove_left(data_uaddr + write_pos,
                                      data_uaddr + cur_off, item_len) != 0)
                return -1;
        }
        if (is_hid && sanitize_fn) {
            /* Budget exhausted (Android 14+): sanitize in-place to keep item count exact
             * and avoid BadParcelableException from dead_target. */
            sanitize_fn(data_uaddr + write_pos, item_len, wflags, self_key);
        }
        write_pos += item_len;
        survived++;
    }

    *new_end_out = write_pos;
    *survived_out = survived;
    *removed_out = removed;
    return 0;
}

__attribute__((__noinline__))
static int khush_null_single_resolveinfo(uint64_t data_uaddr, uint32_t data_size,
                                         uint32_t wflags, uint64_t self_key)
{
    if (!data_uaddr || data_size < 48U) return -1;
    uint32_t base_off = 0;
    if (khush_skip_reply_headers(data_uaddr, data_size, &base_off) != 0) return -1;
    uint32_t rem = data_size - base_off;
    if (rem < 48U) return -1;
    uint32_t scan = (rem > 384U) ? 384U : rem;
    uint8_t buf[384];
    if (khush_os_copy_from_user(buf, (const void *)(uintptr_t)(data_uaddr + base_off), scan) != 0)
        return -1;
    if (khush_read_u32(buf, 0) != 0U || khush_read_u32(buf, 4) == 0U) return 0;

    uint32_t po = 0, pl = 0;
    int is_u16 = 0;
    if (!slice_is_resolveinfo_start(buf, 4U, scan, &po, &pl, &is_u16)) return -1;
    int hit = is_u16 ? khush_is_pkg_hidden_for_u16(wflags, self_key, (const uint16_t *)(buf + po), pl)
                     : khush_is_pkg_hidden_for_u8(wflags, self_key, buf + po, pl);
    if (hit) {
        if (khush_ro_write_u32(data_uaddr + base_off + 4U, 0U) == 0) {
            __sync_fetch_and_add(&g_khush.stats.single_nulled, 1);
            return 0;
        }
        return -1;
    }
    return 0;
}

static uint32_t u32_to_dec(uint32_t val, char *out, uint32_t cap)
{
    char tmp[16];
    uint32_t n = 0;
    if (val == 0U) {
        tmp[n++] = '0';
    } else {
        while (val > 0U && n < 15U) {
            tmp[n++] = (char)('0' + (val % 10U));
            val /= 10U;
        }
    }
    uint32_t w = 0;
    while (n > 0U && w + 1U < cap) out[w++] = tmp[--n];
    out[w] = '\0';
    return w;
}

__attribute__((__noinline__))
static int replace_u16_ascii_token(uint64_t msg_uaddr, const uint8_t *buf, uint32_t mbase,
                                   uint32_t mchars, const char *needle, const char *repl,
                                   uint32_t tlen)
{
    if (tlen == 0 || tlen > KHUSH_MAX_PKG_LEN || mchars < tlen) return 0;
    uint16_t repl_u16[KHUSH_MAX_PKG_LEN];
    khush_ascii_to_u16(repl_u16, repl, tlen);
    int fixed = 0;
    for (uint32_t i = 0; i + tlen <= mchars; i++) {
        int match = 1;
        for (uint32_t k = 0; k < tlen; k++) {
            if (khush_read_u16(buf, mbase + (i + k) * 2U) != (uint16_t)(unsigned char)needle[k]) {
                match = 0;
                break;
            }
        }
        if (match) {
            if (khush_ro_write_bytes(msg_uaddr + i * 2U, repl_u16, tlen * 2U) == 0) fixed = 1;
            i += tlen - 1U;
        }
    }
    return fixed;
}

__attribute__((__noinline__))
static int khush_restore_exception_reply(uint64_t data_uaddr, uint32_t data_size,
                                         const struct khush_exc_fix *ef)
{
    if (!ef || !ef->active || !data_uaddr || data_size < 12U) return 0;
    uint32_t base_off = 0;
    if (khush_skip_reply_headers(data_uaddr, data_size, &base_off) != 0) return 0;
    uint32_t rem = data_size - base_off;
    if (rem < 12U) return 0;
    uint32_t scan = (rem > 320U) ? 320U : rem;
    uint8_t buf[320];
    if (khush_os_copy_from_user(buf, (const void *)(uintptr_t)(data_uaddr + base_off), scan) != 0)
        return 0;
    if (khush_read_u32(buf, 0) == 0U) return 0;

    struct khush_str_ref msg;
    if (khush_parcel_read_str16(buf, scan, 4U, &msg) != 0 || msg.count == 0) return 0;

    uint64_t msg_uaddr = data_uaddr + base_off + msg.data_offset;
    int fixed = 0;
    if (ef->has_str && ef->str_len > 0 && ef->str_len < KHUSH_MAX_PKG_LEN) {
        char dummy_ascii[KHUSH_MAX_PKG_LEN];
        khush_fill_dummy_utf8((uint8_t *)dummy_ascii, ef->str_len);
        fixed |= replace_u16_ascii_token(msg_uaddr, buf, msg.data_offset, msg.count,
                                         dummy_ascii, ef->orig_ascii, ef->str_len);
    }
    if (ef->has_uid) {
        char d_dec[16], o_dec[16];
        uint32_t dlen = u32_to_dec(ef->dummy_uid, d_dec, sizeof(d_dec));
        uint32_t olen = u32_to_dec(ef->orig_uid, o_dec, sizeof(o_dec));
        if (dlen > 0 && dlen == olen) {
            fixed |= replace_u16_ascii_token(msg_uaddr, buf, msg.data_offset, msg.count,
                                             d_dec, o_dec, dlen);
        }
    }
    if (fixed) __sync_fetch_and_add(&g_khush.stats.exc_restored, 1);
    return fixed;
}

__attribute__((__noinline__))
static int khush_restore_str16_array_reply(uint64_t data_uaddr, uint32_t data_size,
                                           const struct khush_exc_fix *ef)
{
    if (!ef || !ef->active || !data_uaddr || data_size < 12U) return 0;
    uint32_t base_off = 0;
    if (khush_skip_reply_headers(data_uaddr, data_size, &base_off) != 0) return 0;
    if (data_size - base_off < 12U) return 0;

    uint32_t exc = 0;
    if (khush_u_read_u32(data_uaddr, data_size, base_off, &exc) != 0) return 0;
    if (exc != 0U) return khush_restore_exception_reply(data_uaddr, data_size, ef);
    if (ef->arr_count == 0) return 0;

    uint32_t count = 0;
    if (khush_u_read_u32(data_uaddr, data_size, base_off + 4U, &count) != 0) return 0;
    if (count == 0 || count > 256U) return 0;

    uint32_t cur = base_off + 8U;
    int fixed = 0;
    uint32_t arr_n = (ef->arr_count > KHUSH_MAX_STR16_FIXES) ? KHUSH_MAX_STR16_FIXES : ef->arr_count;

    for (uint32_t i = 0; i < count && cur + 4U <= data_size; i++) {
        struct khush_str_ref ref;
        uint16_t sbuf[KHUSH_MAX_PKG_LEN];
        int rc = khush_u_skip_str16(data_uaddr, data_size, cur, &ref, sbuf, KHUSH_MAX_PKG_LEN);
        if (rc < 0) break;
        if (rc == 0 && ref.count > 0 && ref.count < KHUSH_MAX_PKG_LEN && khush_is_dummy_utf16(sbuf, ref.count)) {
            for (uint32_t j = 0; j < arr_n; j++) {
                if (ef->arr_items[j].elem_idx == (uint16_t)i &&
                    ef->arr_items[j].len == (uint8_t)ref.count) {
                    if (khush_get_hidden_or_iso_u16(ef->arr_items[j].pkg_idx,
                                                    ef->arr_items[j].iso_off,
                                                    ref.count, sbuf) == 0 &&
                        khush_ro_write_bytes(data_uaddr + ref.data_offset, sbuf,
                                             ref.count * 2U) == 0) {
                        fixed = 1;
                    }
                    break;
                }
            }
        }
        cur = ref.next_offset;
    }

    if (fixed) __sync_fetch_and_add(&g_khush.stats.exc_restored, 1);
    return fixed;
}

__attribute__((__noinline__))
static int khush_excise_str16_list(uint64_t data_uaddr, uint32_t data_size,
                                   uint32_t wflags, uint64_t self_key, int is_changed_pkgs)
{
    uint32_t hdr_sz = is_changed_pkgs ? 16U : 8U;
    uint32_t cnt_off = is_changed_pkgs ? 12U : 4U;
    if (data_size < hdr_sz + 4U || data_size > 262144U) return -1;
    uint32_t base_off = 0;
    if (khush_skip_reply_headers(data_uaddr, data_size, &base_off) != 0) return -1;
    if (data_size - base_off < hdr_sz) return -1;

    uint8_t hdr[16];
    if (khush_os_copy_from_user(hdr, (const void *)(uintptr_t)(data_uaddr + base_off), hdr_sz) != 0)
        return -1;
    if (khush_read_u32(hdr, 0) != 0U) return -1;
    if (is_changed_pkgs && khush_read_u32(hdr, 4) != 1U) return -1;
    int32_t raw_cnt = (int32_t)khush_read_u32(hdr, cnt_off);
    if (raw_cnt <= 0 || raw_cnt > 4096) return 0;
    uint32_t count = (uint32_t)raw_cnt;

    uint32_t cur = base_off + hdr_sz;
    uint32_t write_pos = cur;
    uint32_t removed = 0;

    for (uint32_t i = 0; i < count && cur + 4U <= data_size; i++) {
        uint8_t sbuf[4U + (KHUSH_MAX_PKG_LEN + 2U) * 2U];
        uint32_t to_read = data_size - cur;
        if (to_read > sizeof(sbuf)) to_read = sizeof(sbuf);
        if (khush_os_copy_from_user(sbuf, (const void *)(uintptr_t)(data_uaddr + cur), to_read) != 0)
            return -1;

        struct khush_str_ref ref;
        int rc = khush_parcel_read_str16(sbuf, to_read, 0, &ref);
        if (rc < 0) return -1;
        uint32_t elem_len = ref.next_offset;
        if (cur + elem_len > data_size) return -1;

        int is_hid = (rc == 0 &&
                      khush_is_pkg_hidden_for_u16(wflags, self_key,
                                                  (const uint16_t *)(sbuf + ref.data_offset),
                                                  ref.count));
        if (is_hid) {
            removed++;
        } else {
            if (write_pos != cur) {
                if (khush_ro_memmove_left(data_uaddr + write_pos, data_uaddr + cur, elem_len) != 0)
                    return -1;
            }
            write_pos += elem_len;
        }
        cur += elem_len;
    }

    if (removed > 0) {
        if (khush_ro_write_u32(data_uaddr + base_off + cnt_off, count - removed) != 0) return -1;
        __sync_fetch_and_add(&g_khush.stats.slice_excised, removed);
    }
    return 0;
}

#endif
