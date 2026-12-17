#!/usr/bin/env python3
# Wendet die KHush-Minimal-Hooks (App-/Ordner-Hiding + prctl-Steuerkanal) auf
# einen kit+R9b-Kernelbaum an. Reine String-Ersetzungen mit Trefferzahl-Pruefung.
import sys, io

# (relpath, old, new, expected_count)
PAIRS = [
 ("drivers/Kconfig",
  'source "drivers/fgetpriority/Kconfig"\n\nendmenu',
  'source "drivers/fgetpriority/Kconfig"\n\nsource "drivers/khush/Kconfig"\n\nendmenu', 1),
 ("drivers/Makefile",
  '# fgetpriority (getpriority hiding)\nobj-$(CONFIG_FGETPRIORITY) += fgetpriority/',
  '# fgetpriority (getpriority hiding)\nobj-$(CONFIG_FGETPRIORITY) += fgetpriority/\n\n# KHush (Binder IPC / VFS app & folder hiding)\nobj-$(CONFIG_KHUSH) += khush/', 1),
 ("fs/namei.c", '#include "internal.h"', '#include <linux/khush.h>\n#include "internal.h"', 1),
 ("fs/readdir.c", '#include <linux/uaccess.h>', '#include <linux/uaccess.h>\n#include <linux/khush.h>', 1),
 ("kernel/sys.c", '#include <linux/syscalls.h>', '#include <linux/syscalls.h>\n#include <linux/khush.h>', 1),
 ("drivers/android/binder.c", '#include "binder_internal.h"', '#include <linux/khush.h>\n#include "binder_internal.h"', 1),
 ("drivers/android/binder_alloc.c", '#include <linux/uaccess.h>', '#include <linux/uaccess.h>\n#include <linux/khush.h>', 1),
 ("fs/namei.c",
  'int inode_permission(struct inode *inode, int mask)\n{\n\tint retval;\n\n\tretval = sb_permission(inode->i_sb, inode, mask);',
  'int inode_permission(struct inode *inode, int mask)\n{\n\tint retval;\n\n#ifdef CONFIG_KHUSH\n\tif (khush_vfs_should_hide_inode(inode))\n\t\treturn -ENOENT;\n#endif\n\n\tretval = sb_permission(inode->i_sb, inode, mask);', 1),
 ("fs/namei.c",
  '\t\tif (unlikely(unlazy_walk(nd)))\n\t\t\treturn -ECHILD;\n\t}\n\n\tif (likely(!(nd->flags & LOOKUP_JUMPED))) {\n\t\tsuccess_walk_trace(nd);',
  '\t\tif (unlikely(unlazy_walk(nd)))\n\t\t\treturn -ECHILD;\n\t}\n\n#ifdef CONFIG_KHUSH\n\tif (khush_vfs_should_hide_path(&nd->path))\n\t\treturn -ENOENT;\n#endif\n\n\tif (likely(!(nd->flags & LOOKUP_JUMPED))) {\n\t\tsuccess_walk_trace(nd);', 1),
 ("fs/readdir.c",
  '\t\tctx->pos = file->f_pos;\n\t\tif (shared)\n\t\t\tres = file->f_op->iterate_shared(file, ctx);\n\t\telse\n\t\t\tres = file->f_op->iterate(file, ctx);\n\t\tfile->f_pos = ctx->pos;',
  '\t\tctx->pos = file->f_pos;\n#ifdef CONFIG_KHUSH\n\t\tkhush_vfs_enter_dir(file);\n#endif\n\t\tif (shared)\n\t\t\tres = file->f_op->iterate_shared(file, ctx);\n\t\telse\n\t\t\tres = file->f_op->iterate(file, ctx);\n#ifdef CONFIG_KHUSH\n\t\tkhush_vfs_exit_dir();\n#endif\n\t\tfile->f_pos = ctx->pos;', 1),
 ("fs/readdir.c",
  '#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n\tif (unlikely(susfs_should_hide_readdir_entry(buf->sb, ino)))\n\t\treturn 0;\n#endif',
  '#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n\tif (unlikely(susfs_should_hide_readdir_entry(buf->sb, ino)))\n\t\treturn 0;\n#endif\n#ifdef CONFIG_KHUSH\n\tif (unlikely(khush_vfs_should_hide_dirent(ino, name, namlen)))\n\t\treturn 0;\n#endif', 5),
 ("kernel/sys.c",
  '\tstruct task_struct *me = current;\n\tunsigned char comm[sizeof(me->comm)];\n\tlong error;\n\n\terror = security_task_prctl(option, arg2, arg3, arg4, arg5);',
  '\tstruct task_struct *me = current;\n\tunsigned char comm[sizeof(me->comm)];\n\tlong error;\n\n#ifdef CONFIG_KHUSH\n\tif (option == 0x4B485331)\n\t\treturn khush_handle_prctl(arg2, arg3, arg4);\n#endif\n\terror = security_task_prctl(option, arg2, arg3, arg4, arg5);', 1),
 ("drivers/android/binder.c",
  '\tINIT_LIST_HEAD(&sgc_head);\n\tINIT_LIST_HEAD(&pf_head);\n\n\te = binder_transaction_log_add(&binder_transaction_log);',
  '\tINIT_LIST_HEAD(&sgc_head);\n\tINIT_LIST_HEAD(&pf_head);\n#ifdef CONFIG_KHUSH\n\tkhush_binder_on_tx(tr, reply);\n#endif\n\n\te = binder_transaction_log_add(&binder_transaction_log);', 1),
 ("drivers/android/binder.c",
  '\tWRITE_ONCE(e->debug_id_done, t_debug_id);\n\treturn;',
  '\tWRITE_ONCE(e->debug_id_done, t_debug_id);\n#ifdef CONFIG_KHUSH\n\tkhush_binder_on_tx_done();\n#endif\n\treturn;', 1),
 ("drivers/android/binder.c",
  '\t} else {\n\t\tthread->return_error.cmd = return_error;\n\t\tbinder_enqueue_thread_work(thread, &thread->return_error.work);\n\t}\n}',
  '\t} else {\n\t\tthread->return_error.cmd = return_error;\n\t\tbinder_enqueue_thread_work(thread, &thread->return_error.work);\n\t}\n#ifdef CONFIG_KHUSH\n\tkhush_binder_on_tx_done();\n#endif\n}', 1),
 ("drivers/android/binder.c",
  'static long binder_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)\n{\n\tint ret;\n\tstruct binder_proc *proc = filp->private_data;\n\tstruct binder_thread *thread;\n\tunsigned int size = _IOC_SIZE(cmd);\n\tvoid __user *ubuf = (void __user *)arg;',
  'static long binder_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)\n{\n\tint ret;\n\tstruct binder_proc *proc = filp->private_data;\n\tstruct binder_thread *thread;\n\tunsigned int size = _IOC_SIZE(cmd);\n\tvoid __user *ubuf = (void __user *)arg;\n#ifdef CONFIG_KHUSH\n\tunsigned long khush_ctx[8] = { 0 };\n#endif', 1),
 ("drivers/android/binder.c",
  '\tthread = binder_get_thread(proc);\n\tif (thread == NULL) {\n\t\tret = -ENOMEM;\n\t\tgoto err;\n\t}\n\n\tswitch (cmd) {',
  '\tthread = binder_get_thread(proc);\n\tif (thread == NULL) {\n\t\tret = -ENOMEM;\n\t\tgoto err;\n\t}\n\n#ifdef CONFIG_KHUSH\n\tkhush_hook_binder_ioctl_enter(cmd, arg, khush_ctx, sizeof(khush_ctx));\n#endif\n\tswitch (cmd) {', 1),
 ("drivers/android/binder.c",
  'err_unlocked:\n\ttrace_binder_ioctl_done(ret);\n\treturn ret;',
  'err_unlocked:\n#ifdef CONFIG_KHUSH\n\tkhush_hook_binder_ioctl_exit(khush_ctx, sizeof(khush_ctx));\n#endif\n\ttrace_binder_ioctl_done(ret);\n\treturn ret;', 1),
 ("drivers/android/binder_alloc.c",
  '\t\t\t\t const void __user *from,\n\t\t\t\t size_t bytes)\n{\n\tif (!check_buffer(alloc, buffer, buffer_offset, bytes))\n\t\treturn bytes;',
  '\t\t\t\t const void __user *from,\n\t\t\t\t size_t bytes)\n{\n#ifdef CONFIG_KHUSH\n\tbinder_size_t khush_off = buffer_offset;\n\tsize_t khush_bytes = bytes;\n#endif\n\tif (!check_buffer(alloc, buffer, buffer_offset, bytes))\n\t\treturn bytes;', 1),
 ("drivers/android/binder_alloc.c",
  '\t\tfrom += size;\n\t\tbuffer_offset += size;\n\t}\n\treturn 0;\n}',
  '\t\tfrom += size;\n\t\tbuffer_offset += size;\n\t}\n#ifdef CONFIG_KHUSH\n\tkhush_binder_after_copy(alloc, buffer, khush_off, khush_bytes);\n#endif\n\treturn 0;\n}', 1),
]

def apply(root):
    for rel, old, new, n in PAIRS:
        p = root + "/" + rel
        t = io.open(p, encoding="utf-8").read()
        c = t.count(old)
        if c != n:
            raise SystemExit("ANKER-FEHLER %s: '%s...' %dx statt %d" % (rel, old[:40], c, n))
        t = t.replace(old, new)
        io.open(p, "w", encoding="utf-8").write(t)
    print("KHush-Hooks angewendet: %d Ersetzungen ueber %d Dateien" %
          (len(PAIRS), len({x[0] for x in PAIRS})))

if __name__ == "__main__":
    apply(sys.argv[1])
