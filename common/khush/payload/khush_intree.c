/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/path.h>
#include <linux/dcache.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/mm.h>
#ifdef CONFIG_COMPAT
#include <linux/compat.h>
#endif
#include <asm/memory.h>
#include <uapi/linux/android/binder.h>
#include <linux/khush.h>

#include "core.h"
#include "uapi.h"

extern int binder_alloc_copy_to_buffer(struct binder_alloc *alloc,
                                       struct binder_buffer *buffer,
                                       u64 buffer_offset,
                                       void *src, size_t bytes);

unsigned long khush_os_lock(khush_lock_t *l)
{
    unsigned long flags;
    spin_lock_irqsave((spinlock_t *)l, flags);
    return flags;
}

void khush_os_unlock(khush_lock_t *l, unsigned long flags)
{
    spin_unlock_irqrestore((spinlock_t *)l, flags);
}

int khush_os_copy_from_user(void *dst, const void *uaddr, size_t n)
{
    if (!dst || !uaddr || n == 0) return -1;
    return copy_from_user(dst, (const void __user *)uaddr, n) == 0 ? 0 : -1;
}

int khush_os_copy_to_user(void *uaddr, const void *src, size_t n)
{
    if (!uaddr || !src || n == 0) return -1;
    return copy_to_user((void __user *)uaddr, src, n) == 0 ? 0 : -1;
}

#ifdef CONFIG_ARM64
static inline long khush_intree_cfk(void *dst, const void *src, size_t n)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
    return copy_from_kernel_nofault(dst, src, n);
#else
    return probe_kernel_read(dst, src, n);
#endif
}

static inline long khush_intree_ctk(void *dst, const void *src, size_t n)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
    return copy_to_kernel_nofault(dst, src, n);
#else
    return probe_kernel_write(dst, src, n);
#endif
}

static int arm64_intree_at_s1e0r(unsigned long va, phys_addr_t *pa_out)
{
    if (!(va & (1UL << 55))) va &= 0x00FFFFFFFFFFFFFFUL;
    unsigned long par = 0;
    unsigned long flags;
    local_irq_save(flags);
    __asm__ volatile("at s1e0r, %1\n\tisb\n\tmrs %0, par_el1"
                     : "=&r"(par)
                     : "r"(va)
                     : "memory");
    local_irq_restore(flags);
    if (par & 1UL) return -1;
    phys_addr_t pa_page = (phys_addr_t)(par & 0x000FFFFFFFFFF000ULL) & ~(phys_addr_t)(PAGE_SIZE - 1UL);
    *pa_out = pa_page | (phys_addr_t)(va & (PAGE_SIZE - 1UL));
    return 0;
}

static noinline int khush_intree_verify_slice(unsigned long va, const void *kva,
                                              const u8 u_anc[16], const u8 *orig, size_t chunk)
{
    unsigned long anc_va = va & ~15UL;
    unsigned long delta = va - anc_va;
    u8 k_anc[16];
    if (khush_intree_cfk(k_anc, (const u8 *)kva - delta, sizeof(k_anc)) != 0) return -1;
    if (memcmp(u_anc, k_anc, sizeof(k_anc)) != 0) return -1;

    u8 check[64];
    size_t pos = 0;
    while (pos < chunk) {
        size_t take = chunk - pos;
        if (take > sizeof(check)) take = sizeof(check);
        if (khush_intree_cfk(check, (const u8 *)kva + pos, take) != 0) return -1;
        if (memcmp(check, orig + pos, take) != 0) return -1;
        pos += take;
    }
    return 0;
}

int khush_os_write_ro_user(void *uaddr, const void *orig, const void *patch, size_t n)
{
    if (!uaddr || !orig || !patch || n == 0 || n > KHUSH_MAX_PKG_LEN * 2) return -1;
    if (khush_os_copy_to_user(uaddr, patch, n) == 0) return 0;

    struct {
        unsigned long va;
        void         *kva;
        size_t        off;
        size_t        chunk;
        u8            u_anc[16];
    } slices[2];
    int nslices = 0;

    size_t done = 0;
    while (done < n) {
        if (nslices >= 2) return -1;
        unsigned long va = (unsigned long)uaddr + done;
        size_t page_rem = PAGE_SIZE - (va & (PAGE_SIZE - 1UL));
        size_t chunk = n - done;
        if (chunk > page_rem) chunk = page_rem;
        unsigned long anc_va = va & ~15UL;
        if (khush_os_copy_from_user(slices[nslices].u_anc, (const void *)anc_va, 16U) != 0)
            return -1;
        slices[nslices].va = va;
        slices[nslices].kva = NULL;
        slices[nslices].off = done;
        slices[nslices].chunk = chunk;
        nslices++;
        done += chunk;
    }

    int rc = 0;
    preempt_disable();
    for (int s = 0; s < nslices; s++) {
        phys_addr_t pa = 0;
        if (arm64_intree_at_s1e0r(slices[s].va, &pa) != 0 || !pfn_valid(pa >> PAGE_SHIFT)) {
            rc = -1;
            break;
        }
        void *kva = phys_to_virt(pa);
        if (khush_intree_verify_slice(slices[s].va, kva, slices[s].u_anc,
                                      (const u8 *)orig + slices[s].off, slices[s].chunk) != 0) {
            rc = -1;
            break;
        }
        slices[s].kva = kva;
    }
    if (rc == 0) {
        for (int s = 0; s < nslices; s++) {
            if (khush_intree_ctk(slices[s].kva, (const u8 *)patch + slices[s].off,
                                 slices[s].chunk) != 0) {
                rc = -1;
                break;
            }
        }
    }
    preempt_enable();
    return rc;
}
#else
int khush_os_write_ro_user(void *uaddr, const void *orig, const void *patch, size_t n)
{
    (void)orig;
    return khush_os_copy_to_user(uaddr, patch, n);
}
#endif

int khush_os_binder_copy_to(void *alloc, void *buffer, uint64_t off, const void *src, size_t n)
{
    if (!alloc || !buffer || !src || n == 0) return -1;
    return binder_alloc_copy_to_buffer((struct binder_alloc *)alloc,
                                       (struct binder_buffer *)buffer,
                                       (u64)off, (void *)src, n);
}

const char *khush_os_backend_name(void)
{
    return "in-tree";
}

static inline uint32_t cur_uid_u32(void)
{
    return (uint32_t)current_uid().val;
}

static inline uint32_t cur_tid_u32(void)
{
    return (uint32_t)task_pid_nr(current);
}

bool khush_vfs_should_hide_path(const struct path *path)
{
    if (likely(!khush_gate_open(KHUSH_GATE_VFS_PATH))) return false;
    uint32_t uid = cur_uid_u32();
    if (likely(!khush_fast_watch_possible(uid))) return false;
    if (!path || !path->mnt || !path->dentry) return false;
    uint32_t wflags = khush_get_watch_flags(uid);
    if ((wflags & KHUSH_FLAG_VFS_STAT) == 0U) return false;

    char buf[384];
    char *res = d_path(path, buf, sizeof(buf));
    if (IS_ERR(res)) return false;

    if (khush_match_resolved_path_for(uid, wflags, res)) {
        __sync_fetch_and_add(&g_khush.stats.vfs_filtered, 1);
        return true;
    }
    return false;
}

bool khush_vfs_should_hide_inode(const struct inode *inode)
{
    if (likely(!khush_gate_open(KHUSH_GATE_VFS_INO))) return false;
    uint32_t uid = cur_uid_u32();
    if (likely(!khush_fast_watch_possible(uid))) return false;
    if (!inode || !inode->i_sb || __atomic_load_n(&g_khush.hidden_ino_count, __ATOMIC_RELAXED) == 0)
        return false;
    uint32_t wflags = khush_get_watch_flags(uid);
    if ((wflags & KHUSH_FLAG_VFS_STAT) == 0U) return false;

    if (khush_is_hidden_ino_gen_for(uid, wflags, (uint32_t)inode->i_sb->s_dev,
                                    (uint64_t)inode->i_ino, (uint32_t)inode->i_generation)) {
        __sync_fetch_and_add(&g_khush.stats.ino_filtered, 1);
        return true;
    }
    return false;
}

void khush_vfs_enter_dir(struct file *file)
{
    if (likely(!khush_gate_open(KHUSH_GATE_VFS_DENTS))) return;
    uint32_t uid = cur_uid_u32();
    if (likely(!khush_fast_watch_possible(uid))) return;
    if (!file || (khush_get_watch_flags(uid) & KHUSH_FLAG_VFS_DENTS) == 0U) return;

    char buf[256];
    char *res = d_path(&file->f_path, buf, sizeof(buf));
    if (IS_ERR(res)) return;
    uint32_t dev = (file->f_inode && file->f_inode->i_sb) ? (uint32_t)file->f_inode->i_sb->s_dev : 0U;
    (void)khush_tid_set_dir_scope(cur_tid_u32(), res, dev);
}

void khush_vfs_exit_dir(void)
{
    if (likely(!khush_has_active_dir_scopes())) return;
    khush_tid_clear_dir_scope(cur_tid_u32());
}

bool khush_vfs_should_hide_dirent(u64 ino, const char *name, int namlen)
{
    if (likely(!khush_gate_open(KHUSH_GATE_VFS_DENTS) || !khush_has_active_dir_scopes()))
        return false;
    uint32_t uid = cur_uid_u32();
    if (likely(!khush_fast_watch_possible(uid))) return false;
    return khush_should_hide_filldir(uid, cur_tid_u32(), (uint64_t)ino, name, namlen) != 0;
}

void khush_binder_on_tx(struct binder_transaction_data *tr, int reply)
{
    if (likely(!khush_gate_open(KHUSH_GATE_BINDER))) return;
    if (reply || !tr) return;
    uint32_t uid = cur_uid_u32();
    if (likely(!khush_fast_watch_possible(uid))) return;

    int dead_target = 0;
    (void)khush_binder_plan_tx(uid, cur_tid_u32(), tr, &dead_target);
    if (dead_target) tr->target.handle = 0x7FFFFFFFU;
}

void khush_binder_on_tx_done(void)
{
    if (likely(!khush_has_armed_patches())) return;
    khush_binder_clear_kbuf_patches(cur_tid_u32());
}

void khush_binder_after_copy(struct binder_alloc *alloc, struct binder_buffer *buffer,
                             u64 offset, size_t bytes)
{
    if (likely(!khush_has_armed_patches())) return;
    uint32_t tid = cur_tid_u32();
    if (khush_binder_tid_has_patches(tid)) {
        khush_binder_apply_kbuf_patches(tid, alloc, buffer, (uint64_t)offset, (uint64_t)bytes);
    }
}

void khush_hook_binder_ioctl_enter(unsigned int cmd, unsigned long arg,
                                   unsigned long *ctx_buf, size_t ctx_cap)
{
    BUILD_BUG_ON(sizeof(struct khush_ioctl_ctx) > sizeof(unsigned long) * 8);
    if (!ctx_buf || ctx_cap < sizeof(struct khush_ioctl_ctx)) return;
    if (likely(!khush_gate_open(KHUSH_GATE_BINDER))) {
        ctx_buf[0] = 0;
        return;
    }
    uint32_t uid = cur_uid_u32();
    if (likely(!khush_fast_watch_possible(uid)) ||
        (cmd != KHUSH_BINDER_WRITE_READ && cmd != KHUSH_BINDER_WRITE_READ32)) {
        ctx_buf[0] = 0;
        return;
    }
    struct khush_ioctl_ctx *ctx = (struct khush_ioctl_ctx *)ctx_buf;
    if (!khush_binder_on_ioctl_enter(uid, cur_tid_u32(), (const void *)arg,
                                     (cmd == KHUSH_BINDER_WRITE_READ32), ctx)) {
        ctx_buf[0] = 0;
    }
}

void khush_hook_binder_ioctl_exit(const unsigned long *ctx_buf, size_t ctx_cap)
{
    if (!ctx_buf || ctx_cap < sizeof(struct khush_ioctl_ctx) || ctx_buf[0] == 0) return;
    khush_binder_on_ioctl_exit(cur_uid_u32(), (const struct khush_ioctl_ctx *)ctx_buf);
}

bool khush_prio_should_hide(int which, int who)
{
    if (likely(!khush_gate_open(KHUSH_GATE_VFS_PRIO))) return false;
    return khush_should_hide_prio(cur_uid_u32(), which, who, KHUSH_PRIO_USER) != 0;
}

bool khush_ioprio_should_hide(int which, int who)
{
    if (likely(!khush_gate_open(KHUSH_GATE_VFS_PRIO))) return false;
    return khush_should_hide_prio(cur_uid_u32(), which, who, KHUSH_IOPRIO_WHO_USER) != 0;
}

long khush_writev_should_suppress(unsigned long fd, const struct iovec __user *vec, unsigned long vlen)
{
    if (likely(!khush_gate_open(KHUSH_GATE_VFS_LOGV) ||
               __atomic_load_n(&g_khush.log_suppress_total, __ATOMIC_RELAXED) <= 0))
        return 0;
    if (vlen < 3UL || vlen > 8UL) return 0;
    uint32_t uid = cur_uid_u32();
    if (likely(!khush_fast_watch_possible(uid))) return 0;
    struct file *filp = fget_raw((unsigned int)fd);
    if (!filp) return 0;
    bool is_sock = file_inode(filp) && S_ISSOCK(file_inode(filp)->i_mode);
    fput(filp);
    if (!is_sock) return 0;
    int is_compat = 0;
#ifdef CONFIG_COMPAT
    is_compat = in_compat_syscall() ? 1 : 0;
#endif
    long fake_ret = 0;
    if (khush_should_suppress_writev_ex(uid, vec, (int)vlen, is_compat, &fake_ret))
        return fake_ret;
    return 0;
}

long khush_handle_prctl(unsigned long arg2, unsigned long arg3, unsigned long arg4)
{
    if (cur_uid_u32() != 0U) return -EINVAL;
    char cmd[256];
    if (strncpy_from_user(cmd, (const char __user *)arg2, sizeof(cmd) - 1) <= 0)
        return -EFAULT;
    cmd[sizeof(cmd) - 1] = '\0';

    char reply[512];
    reply[0] = '\0';
    long rc;
    if (strncmp(cmd, "calib2 ", 7) == 0 || strncmp(cmd, "calib_task ", 11) == 0) {
        strcpy(reply, "ok");
        rc = 0;
    } else {
        rc = khush_ctl_exec(cmd, reply, sizeof(reply));
    }
    if (arg3 && arg4 > 1 && reply[0]) {
        size_t n = strlen(reply);
        if (n >= arg4) { n = arg4 - 1; reply[n] = '\0'; }
        if (copy_to_user((void __user *)arg3, reply, n + 1) != 0)
            return -EFAULT;
    }
    return rc;
}

static int __init khush_intree_init(void)
{
    khush_policy_init();
    khush_binder_state_init();
    g_khush.binder_active = 3;
    g_khush.vfs_mode = 3;
    g_khush.dents_active = 1;
    g_khush.prio_mask = 15;
    g_khush.writev_active = 1;
    g_khush.ino_calib_ok = 1;
    g_khush.task_calib_ok = 1;
    g_khush.probes_armed = 0x3FU;
    KHUSH_TRACE(KHUSH_TEV_INIT, KHUSH_TACT_OK, 0U, 0x030301U, 0x0F01U, "in-tree", 7);
    return 0;
}
early_initcall(khush_intree_init);
