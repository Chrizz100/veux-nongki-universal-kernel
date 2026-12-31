#!/usr/bin/env python3
# KHush in-tree hook inserter for the sweet (MiCode 4.14, MIUI-patched) kernel.
# Applies the KHush hook points (see RabehX/KHush patches/README.md) at the
# exact 4.14 anchors. Fail-loud: every patch must match its expected count or
# the script aborts, so a wrong anchor is reported precisely in the build log.
#
# Env KHUSH_PRIO=1 inserts the getpriority/setpriority + ioprio hooks
# (replacement for fgetpriority). KHUSH_PRIO=0 omits them (leaner variant).
import os, re, sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else "."
PRIO = os.environ.get("KHUSH_PRIO", "1") == "1"
T = "\t"

# (relpath, anchor, replacement, expected_count, needs_prio)
PATCHES = []

def add(rel, anchor, repl, count=1, needs_prio=False):
    PATCHES.append((rel, anchor, repl, count, needs_prio))

INC = "#include <linux/khush.h>\n"

# KHush v0.2 added the fd as first argument of khush_writev_should_suppress().
# Follow whatever the copied header declares, so both versions build.
def writev_args():
    path = os.path.join(ROOT, "include/linux/khush.h")
    with open(path, "r") as f:
        decls = re.findall(r"khush_writev_should_suppress\(([^)]*)\)", f.read())
    counts = {d.count(",") + 1 for d in decls}
    if counts == {3}:
        return "fd, vec, vlen"
    if counts == {2}:
        return "vec, vlen"
    print(f"[FAIL] {path}: unknown khush_writev_should_suppress() signature: {decls}")
    sys.exit(1)

# ---- block/ioprio.c (prio variant only) ----
add("block/ioprio.c", "#include <linux/syscalls.h>\n",
    "#include <linux/syscalls.h>\n" + INC, 1, True)
add("block/ioprio.c",
    "SYSCALL_DEFINE3(ioprio_set, int, which, int, who, int, ioprio)\n{\n"
    "\tint class = IOPRIO_PRIO_CLASS(ioprio);\n"
    "\tint data = IOPRIO_PRIO_DATA(ioprio);\n"
    "\tstruct task_struct *p, *g;\n"
    "\tstruct user_struct *user;\n"
    "\tstruct pid *pgrp;\n"
    "\tkuid_t uid;\n"
    "\tint ret;\n",
    "SYSCALL_DEFINE3(ioprio_set, int, which, int, who, int, ioprio)\n{\n"
    "\tint class = IOPRIO_PRIO_CLASS(ioprio);\n"
    "\tint data = IOPRIO_PRIO_DATA(ioprio);\n"
    "\tstruct task_struct *p, *g;\n"
    "\tstruct user_struct *user;\n"
    "\tstruct pid *pgrp;\n"
    "\tkuid_t uid;\n"
    "\tint ret;\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tif (khush_ioprio_should_hide(which, who))\n"
    "\t\treturn -ESRCH;\n"
    "#endif\n", 1, True)
add("block/ioprio.c",
    "SYSCALL_DEFINE2(ioprio_get, int, which, int, who)\n{\n"
    "\tstruct task_struct *g, *p;\n"
    "\tstruct user_struct *user;\n"
    "\tstruct pid *pgrp;\n"
    "\tkuid_t uid;\n"
    "\tint ret = -ESRCH;\n"
    "\tint tmpio;\n",
    "SYSCALL_DEFINE2(ioprio_get, int, which, int, who)\n{\n"
    "\tstruct task_struct *g, *p;\n"
    "\tstruct user_struct *user;\n"
    "\tstruct pid *pgrp;\n"
    "\tkuid_t uid;\n"
    "\tint ret = -ESRCH;\n"
    "\tint tmpio;\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tif (khush_ioprio_should_hide(which, who))\n"
    "\t\treturn -ESRCH;\n"
    "#endif\n", 1, True)

# ---- kernel/sys.c ----
add("kernel/sys.c", "#include <linux/syscalls.h>\n",
    "#include <linux/syscalls.h>\n" + INC, 1, False)
# setpriority / getpriority -> prio variant only
add("kernel/sys.c",
    "SYSCALL_DEFINE3(setpriority, int, which, int, who, int, niceval)\n{\n"
    "\tstruct task_struct *g, *p;\n"
    "\tstruct user_struct *user;\n"
    "\tconst struct cred *cred = current_cred();\n"
    "\tint error = -EINVAL;\n"
    "\tstruct pid *pgrp;\n"
    "\tkuid_t uid;\n",
    "SYSCALL_DEFINE3(setpriority, int, which, int, who, int, niceval)\n{\n"
    "\tstruct task_struct *g, *p;\n"
    "\tstruct user_struct *user;\n"
    "\tconst struct cred *cred = current_cred();\n"
    "\tint error = -EINVAL;\n"
    "\tstruct pid *pgrp;\n"
    "\tkuid_t uid;\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tif (khush_prio_should_hide(which, who))\n"
    "\t\treturn -ESRCH;\n"
    "#endif\n", 1, True)
add("kernel/sys.c",
    "SYSCALL_DEFINE2(getpriority, int, which, int, who)\n{\n"
    "\tstruct task_struct *g, *p;\n"
    "\tstruct user_struct *user;\n"
    "\tconst struct cred *cred = current_cred();\n"
    "\tlong niceval, retval = -ESRCH;\n"
    "\tstruct pid *pgrp;\n"
    "\tkuid_t uid;\n",
    "SYSCALL_DEFINE2(getpriority, int, which, int, who)\n{\n"
    "\tstruct task_struct *g, *p;\n"
    "\tstruct user_struct *user;\n"
    "\tconst struct cred *cred = current_cred();\n"
    "\tlong niceval, retval = -ESRCH;\n"
    "\tstruct pid *pgrp;\n"
    "\tkuid_t uid;\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tif (khush_prio_should_hide(which, who))\n"
    "\t\treturn -ESRCH;\n"
    "#endif\n", 1, True)
# prctl control channel -> always
add("kernel/sys.c",
    "\tunsigned char comm[sizeof(me->comm)];\n"
    "\tlong error;\n"
    "\n"
    "\terror = security_task_prctl(option, arg2, arg3, arg4, arg5);\n",
    "\tunsigned char comm[sizeof(me->comm)];\n"
    "\tlong error;\n"
    "\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tif (option == 0x4B485331)\n"
    "\t\treturn khush_handle_prctl(arg2, arg3, arg4);\n"
    "#endif\n"
    "\terror = security_task_prctl(option, arg2, arg3, arg4, arg5);\n", 1, False)

# ---- fs/namei.c ----
add("fs/namei.c", '#include "internal.h"\n',
    INC + '#include "internal.h"\n', 1, False)
add("fs/namei.c",
    "int inode_permission2(struct vfsmount *mnt, struct inode *inode, int mask)\n{\n\tint retval;\n",
    "int inode_permission2(struct vfsmount *mnt, struct inode *inode, int mask)\n{\n\tint retval;\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tif (khush_vfs_should_hide_inode(inode))\n"
    "\t\treturn -ENOENT;\n"
    "#endif\n", 1, False)
add("fs/namei.c",
    "\tif (likely(!(nd->flags & LOOKUP_JUMPED))) {\n"
    "\t\tsuccess_walk_trace(nd);\n"
    "\t\treturn 0;\n"
    "\t}\n",
    "#ifdef CONFIG_KHUSH\n"
    "\tif (khush_vfs_should_hide_path(&nd->path))\n"
    "\t\treturn -ENOENT;\n"
    "#endif\n"
    "\tif (likely(!(nd->flags & LOOKUP_JUMPED))) {\n"
    "\t\tsuccess_walk_trace(nd);\n"
    "\t\treturn 0;\n"
    "\t}\n", 1, False)

# ---- fs/readdir.c ----
add("fs/readdir.c", "#include <linux/uaccess.h>\n",
    "#include <linux/uaccess.h>\n" + INC, 1, False)
add("fs/readdir.c",
    "\t\tctx->pos = file->f_pos;\n"
    "\t\tif (shared)\n"
    "\t\t\tres = file->f_op->iterate_shared(file, ctx);\n"
    "\t\telse\n"
    "\t\t\tres = file->f_op->iterate(file, ctx);\n"
    "\t\tfile->f_pos = ctx->pos;\n",
    "\t\tctx->pos = file->f_pos;\n"
    "#ifdef CONFIG_KHUSH\n"
    "\t\tkhush_vfs_enter_dir(file);\n"
    "#endif\n"
    "\t\tif (shared)\n"
    "\t\t\tres = file->f_op->iterate_shared(file, ctx);\n"
    "\t\telse\n"
    "\t\t\tres = file->f_op->iterate(file, ctx);\n"
    "#ifdef CONFIG_KHUSH\n"
    "\t\tkhush_vfs_exit_dir();\n"
    "#endif\n"
    "\t\tfile->f_pos = ctx->pos;\n", 1, False)
# filldir + filldir64 share this exact block -> count 2
add("fs/readdir.c",
    "\tbuf->error = verify_dirent_name(name, namlen);\n"
    "\tif (unlikely(buf->error))\n"
    "\t\treturn buf->error;\n",
    "\tbuf->error = verify_dirent_name(name, namlen);\n"
    "\tif (unlikely(buf->error))\n"
    "\t\treturn buf->error;\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tif (khush_vfs_should_hide_dirent(ino, name, namlen))\n"
    "\t\treturn 0;\n"
    "#endif\n", 2, False)

# ---- fs/read_write.c ----
add("fs/read_write.c", "#include <linux/uaccess.h>\n",
    "#include <linux/uaccess.h>\n" + INC, 1, False)
add("fs/read_write.c",
    "\t\t\t unsigned long vlen, rwf_t flags)\n{\n\tstruct fd f = fdget_pos(fd);\n",
    "\t\t\t unsigned long vlen, rwf_t flags)\n{\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tlong khush_ret = khush_writev_should_suppress(" + writev_args() + ");\n"
    "\tif (khush_ret > 0)\n"
    "\t\treturn khush_ret;\n"
    "#endif\n"
    "\tstruct fd f = fdget_pos(fd);\n", 1, False)

# ---- drivers/android/binder_alloc.c ----
add("drivers/android/binder_alloc.c", "#include <linux/highmem.h>\n",
    "#include <linux/highmem.h>\n" + INC, 1, False)
add("drivers/android/binder_alloc.c",
    "\t\t\t\t const void __user *from,\n"
    "\t\t\t\t size_t bytes)\n{\n"
    "\tif (!check_buffer(alloc, buffer, buffer_offset, bytes))\n",
    "\t\t\t\t const void __user *from,\n"
    "\t\t\t\t size_t bytes)\n{\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tbinder_size_t khush_off = buffer_offset;\n"
    "\tsize_t khush_bytes = bytes;\n"
    "#endif\n"
    "\tif (!check_buffer(alloc, buffer, buffer_offset, bytes))\n", 1, False)
add("drivers/android/binder_alloc.c",
    "\t\tfrom += size;\n"
    "\t\tbuffer_offset += size;\n"
    "\t}\n"
    "\treturn 0;\n"
    "}\n",
    "\t\tfrom += size;\n"
    "\t\tbuffer_offset += size;\n"
    "\t}\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tkhush_binder_after_copy(alloc, buffer, khush_off, khush_bytes);\n"
    "#endif\n"
    "\treturn 0;\n"
    "}\n", 1, False)

# ---- drivers/android/binder.c ----
add("drivers/android/binder.c", "#include <linux/uaccess.h>\n",
    "#include <linux/uaccess.h>\n" + INC, 1, False)
# binder_transaction entry
add("drivers/android/binder.c",
    "\tu32 secctx_sz = 0;\n\n\te = binder_transaction_log_add(&binder_transaction_log);\n",
    "\tu32 secctx_sz = 0;\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tkhush_binder_on_tx(tr, reply);\n"
    "#endif\n"
    "\n\te = binder_transaction_log_add(&binder_transaction_log);\n", 1, False)
# binder_transaction normal return
add("drivers/android/binder.c",
    "\tWRITE_ONCE(e->debug_id_done, t_debug_id);\n\treturn;\n\nerr_dead_proc_or_thread:\n",
    "\tWRITE_ONCE(e->debug_id_done, t_debug_id);\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tkhush_binder_on_tx_done();\n"
    "#endif\n"
    "\treturn;\n\nerr_dead_proc_or_thread:\n", 1, False)
# binder_transaction error convergence (end of function)
add("drivers/android/binder.c",
    "\t} else {\n"
    "\t\tthread->return_error.cmd = return_error;\n"
    "\t\tbinder_enqueue_thread_work(thread, &thread->return_error.work);\n"
    "\t}\n"
    "}\n",
    "\t} else {\n"
    "\t\tthread->return_error.cmd = return_error;\n"
    "\t\tbinder_enqueue_thread_work(thread, &thread->return_error.work);\n"
    "\t}\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tkhush_binder_on_tx_done();\n"
    "#endif\n"
    "}\n", 1, False)
# binder_ioctl: ctx decl (anchor on full function opening to stay unique)
add("drivers/android/binder.c",
    "static long binder_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)\n"
    "{\n"
    "\tint ret;\n"
    "\tstruct binder_proc *proc = filp->private_data;\n"
    "\tstruct binder_thread *thread;\n"
    "\tunsigned int size = _IOC_SIZE(cmd);\n"
    "\tvoid __user *ubuf = (void __user *)arg;\n",
    "static long binder_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)\n"
    "{\n"
    "\tint ret;\n"
    "\tstruct binder_proc *proc = filp->private_data;\n"
    "\tstruct binder_thread *thread;\n"
    "\tunsigned int size = _IOC_SIZE(cmd);\n"
    "\tvoid __user *ubuf = (void __user *)arg;\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tunsigned long khush_ctx[8] = { 0 };\n"
    "#endif\n", 1, False)
# binder_ioctl: enter before switch
add("drivers/android/binder.c",
    "\tthread = binder_get_thread(proc);\n"
    "\tif (thread == NULL) {\n"
    "\t\tret = -ENOMEM;\n"
    "\t\tgoto err;\n"
    "\t}\n"
    "\n"
    "\tswitch (cmd) {\n",
    "\tthread = binder_get_thread(proc);\n"
    "\tif (thread == NULL) {\n"
    "\t\tret = -ENOMEM;\n"
    "\t\tgoto err;\n"
    "\t}\n"
    "\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tkhush_hook_binder_ioctl_enter(cmd, arg, khush_ctx, sizeof(khush_ctx));\n"
    "#endif\n"
    "\tswitch (cmd) {\n", 1, False)
# binder_ioctl: exit at err_unlocked
add("drivers/android/binder.c",
    "err_unlocked:\n\ttrace_binder_ioctl_done(ret);\n",
    "err_unlocked:\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tkhush_hook_binder_ioctl_exit(khush_ctx, sizeof(khush_ctx));\n"
    "#endif\n"
    "\ttrace_binder_ioctl_done(ret);\n", 1, False)


def main():
    fail = 0
    for rel, anchor, repl, count, needs_prio in PATCHES:
        if needs_prio and not PRIO:
            print(f"[skip prio] {rel}")
            continue
        path = os.path.join(ROOT, rel)
        with open(path, "r") as f:
            src = f.read()
        n = src.count(anchor)
        if n != count:
            print(f"[FAIL] {rel}: anchor matched {n}x, expected {count}x")
            print("       anchor head: " + repr(anchor[:70]))
            fail += 1
            continue
        src = src.replace(anchor, repl, count)
        with open(path, "w") as f:
            f.write(src)
        print(f"[ok]   {rel} ({count}x)")
    if fail:
        print(f"\n{fail} hook(s) failed to apply — aborting.")
        sys.exit(1)
    print("\nAll KHush hooks applied.")

if __name__ == "__main__":
    main()
