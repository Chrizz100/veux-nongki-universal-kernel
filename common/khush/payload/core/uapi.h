/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KHUSH_UAPI_H
#define KHUSH_UAPI_H

#if defined(KHUSH_KBUILD) || (defined(__KERNEL__) && !defined(KHUSH_KPM))
#include <linux/types.h>
#else
#include <stdint.h>
#endif

#define KHUSH_FLAG_BINDER         (1U << 0)
#define KHUSH_FLAG_VFS_STAT       (1U << 1)
#define KHUSH_FLAG_VFS            KHUSH_FLAG_VFS_STAT
#define KHUSH_FLAG_STRIP_BULK     (1U << 2)
#define KHUSH_FLAG_VFS_DENTS      (1U << 3)
#define KHUSH_FLAG_VFS_PRIO       (1U << 4)
#define KHUSH_FLAG_VFS_LOGV       (1U << 5)
#define KHUSH_FLAG_ALLOWLIST      (1U << 8)

#define KHUSH_FLAG_VFS_MASK       (KHUSH_FLAG_VFS_STAT | KHUSH_FLAG_VFS_DENTS | \
                                   KHUSH_FLAG_VFS_PRIO | KHUSH_FLAG_VFS_LOGV)
#define KHUSH_FLAG_LAYERS_MASK    (KHUSH_FLAG_BINDER | KHUSH_FLAG_STRIP_BULK | \
                                   KHUSH_FLAG_VFS_MASK)
#define KHUSH_FLAG_VALID_MASK     (KHUSH_FLAG_LAYERS_MASK | KHUSH_FLAG_ALLOWLIST)

#define KHUSH_PROFILE_IPC_ONLY    (KHUSH_FLAG_BINDER)
#define KHUSH_PROFILE_STANDARD    (KHUSH_FLAG_BINDER | KHUSH_FLAG_VFS_STAT | KHUSH_FLAG_VFS_DENTS)
#define KHUSH_PROFILE_STRICT      (KHUSH_FLAG_LAYERS_MASK)
#define KHUSH_FLAG_DEFAULT        KHUSH_PROFILE_STANDARD

#define KHUSH_GATE_BINDER         (1U << 0)
#define KHUSH_GATE_VFS_PATH       (1U << 1)
#define KHUSH_GATE_VFS_INO        (1U << 2)
#define KHUSH_GATE_VFS_DENTS      (1U << 3)
#define KHUSH_GATE_VFS_PRIO       (1U << 4)
#define KHUSH_GATE_VFS_LOGV       (1U << 5)
#define KHUSH_GATE_ALLOWLIST      (1U << 8)

#define KHUSH_TX_KIND_STR16_LIST  23

#define KHUSH_IOC_TYPE(cmd) (((cmd) >> 8) & 0xFFU)
#define KHUSH_IOC_SIZE(cmd) (((cmd) >> 16) & 0x3FFFU)

#define KHUSH_BINDER_WRITE_READ   0xC0306201U
#define KHUSH_BINDER_WRITE_READ32 0xC0186201U
#define KHUSH_BC_TRANSACTION      0x40406300U
#define KHUSH_BC_TRANSACTION32    0x40286300U
#define KHUSH_BC_TRANSACTION_SG   0x40486311U
#define KHUSH_BC_TRANSACTION_SG32 0x402C6311U
#define KHUSH_BR_TRANSACTION            0x80407202U
#define KHUSH_BR_TRANSACTION32          0x80287202U
#define KHUSH_BR_TRANSACTION_SEC_CTX    0x80487202U
#define KHUSH_BR_TRANSACTION_SEC_CTX32  0x802C7202U
#define KHUSH_BR_REPLY                  0x80407203U
#define KHUSH_BR_REPLY32                0x80287203U

#define KHUSH_PRIO_USER           2
#define KHUSH_IOPRIO_WHO_USER     3

#define KHUSH_CTL_MAGIC1          0x4B485331U
#define KHUSH_CTL_MAGIC2          0x4B485332U

struct khush_ctl_req {
    uint64_t cmd_ptr;
    uint64_t out_ptr;
    uint32_t out_len;
    uint32_t reserved;
};

struct khush_linux_dirent64 {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[];
};

struct khush_binder_write_read {
    uint64_t write_size;
    uint64_t write_consumed;
    uint64_t write_buffer;
    uint64_t read_size;
    uint64_t read_consumed;
    uint64_t read_buffer;
};

struct khush_binder_write_read32 {
    uint32_t write_size;
    uint32_t write_consumed;
    uint32_t write_buffer;
    uint32_t read_size;
    uint32_t read_consumed;
    uint32_t read_buffer;
};

struct khush_binder_tx_data {
    uint64_t target;
    uint64_t cookie;
    uint32_t code;
    uint32_t flags;
    int32_t  sender_pid;
    uint32_t sender_euid;
    uint64_t data_size;
    uint64_t offsets_size;
    uint64_t data_buffer;
    uint64_t data_offsets;
};

struct khush_binder_tx_data32 {
    uint32_t target;
    uint32_t cookie;
    uint32_t code;
    uint32_t flags;
    int32_t  sender_pid;
    uint32_t sender_euid;
    uint32_t data_size;
    uint32_t offsets_size;
    uint32_t data_buffer;
    uint32_t data_offsets;
};

struct khush_flat_binder_obj {
    uint32_t type;
    uint32_t flags;
    uint32_t handle;
    uint32_t pad;
    uint64_t cookie;
};

_Static_assert(sizeof(struct khush_binder_write_read) == 48, "binder_write_read size");
_Static_assert(sizeof(struct khush_binder_write_read32) == 24, "binder_write_read32 size");
_Static_assert(sizeof(struct khush_binder_tx_data) == 64, "binder_transaction_data size");
_Static_assert(sizeof(struct khush_binder_tx_data32) == 40, "binder_transaction_data32 size");
_Static_assert(sizeof(struct khush_flat_binder_obj) == 24, "flat_binder_object size");
_Static_assert(sizeof(struct khush_ctl_req) == 24, "khush_ctl_req size");

#endif
