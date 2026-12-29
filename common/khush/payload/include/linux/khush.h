/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _LINUX_KHUSH_H
#define _LINUX_KHUSH_H

#include <linux/types.h>

struct path;
struct file;
struct inode;
struct binder_alloc;
struct binder_buffer;
struct binder_transaction_data;
struct iovec;

#ifdef CONFIG_KHUSH
bool khush_vfs_should_hide_path(const struct path *path);
bool khush_vfs_should_hide_inode(const struct inode *inode);
void khush_vfs_enter_dir(struct file *file);
void khush_vfs_exit_dir(void);
bool khush_vfs_should_hide_dirent(u64 ino, const char *name, int namlen);

void khush_binder_on_tx(struct binder_transaction_data *tr, int reply);
void khush_binder_on_tx_done(void);
void khush_binder_after_copy(struct binder_alloc *alloc, struct binder_buffer *buffer,
                             u64 offset, size_t bytes);
void khush_hook_binder_ioctl_enter(unsigned int cmd, unsigned long arg,
                                   unsigned long *ctx_buf, size_t ctx_cap);
void khush_hook_binder_ioctl_exit(const unsigned long *ctx_buf, size_t ctx_cap);

bool khush_prio_should_hide(int which, int who);
bool khush_ioprio_should_hide(int which, int who);
long khush_writev_should_suppress(unsigned long fd, const struct iovec __user *vec, unsigned long vlen);
long khush_handle_prctl(unsigned long arg2, unsigned long arg3, unsigned long arg4);
#else
static inline bool khush_vfs_should_hide_path(const struct path *path) { return false; }
static inline bool khush_vfs_should_hide_inode(const struct inode *inode) { return false; }
static inline void khush_vfs_enter_dir(struct file *file) {}
static inline void khush_vfs_exit_dir(void) {}
static inline bool khush_vfs_should_hide_dirent(u64 ino, const char *name, int namlen) { return false; }
static inline void khush_binder_on_tx(struct binder_transaction_data *tr, int reply) {}
static inline void khush_binder_on_tx_done(void) {}
static inline void khush_binder_after_copy(struct binder_alloc *alloc, struct binder_buffer *buffer,
                                           u64 offset, size_t bytes) {}
static inline void khush_hook_binder_ioctl_enter(unsigned int cmd, unsigned long arg,
                                                 unsigned long *ctx_buf, size_t ctx_cap) {}
static inline void khush_hook_binder_ioctl_exit(const unsigned long *ctx_buf, size_t ctx_cap) {}
static inline bool khush_prio_should_hide(int which, int who) { return false; }
static inline bool khush_ioprio_should_hide(int which, int who) { return false; }
static inline long khush_writev_should_suppress(unsigned long fd, const struct iovec __user *vec, unsigned long vlen) { return 0; }
static inline long khush_handle_prctl(unsigned long arg2, unsigned long arg3, unsigned long arg4) { return -EINVAL; }
#endif

#endif
