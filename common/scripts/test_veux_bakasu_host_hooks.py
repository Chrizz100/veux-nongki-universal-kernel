#!/usr/bin/env python3
"""Tests for the automatic BakaSU host hook adaptations (synthetic 5.4 trees)."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import veux_bakasu_host_hooks as hooks
from veux_update_engine import Blocked

HOOK_CHECK = """\
$(eval $(call check_ksu_hook_incompatible,ksu_vfs_read_hook,$(srctree)/fs/read_write.c))
$(eval $(call check_ksu_hook,ksu_handle_execveat,$(srctree)/fs/exec.c))
$(eval $(call check_ksu_hook,ksu_handle_stat,$(srctree)/fs/stat.c))
$(eval $(call check_ksu_hook,ksu_handle_vfs_fstat,$(srctree)/fs/stat.c))
$(eval $(call check_ksu_hook,ksu_handle_input_handle_event,$(srctree)/drivers/input/input.c))
"""

STAT_C = """\
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
extern bool susfs_is_inode_sus_kstat(struct inode *inode, bool *out_is_fuse);
#endif
ksu_handle_stat(&dfd, &filename, &flags);

int vfs_statx_fd(unsigned int fd, struct kstat *stat,
\t\t u32 request_mask, unsigned int query_flags)
{
\tstruct fd f;
\tint error = -EBADF;

\tf = fdget_raw(fd);
\tif (f.file) {
\t\terror = vfs_getattr(&f.file->f_path, stat,
\t\t\t\t    request_mask, query_flags);
\t\tfdput(f);
\t}
\treturn error;
}
EXPORT_SYMBOL(vfs_statx_fd);
"""

EXEC_C = """\
\tsecurity_bprm_committed_creds(bprm);
#ifdef CONFIG_KSU_SUSFS
\tksu_handle_post_execve(NULL, NULL, NULL, NULL, NULL, NULL);
#endif
\tmutex_unlock(&current->signal->cred_guard_mutex);
ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);
"""

HOOKS_C = """\
static int inode_doinit_with_dentry(struct inode *inode, struct dentry *opt_dentry);
static int inode_doinit_with_dentry(struct inode *inode, struct dentry *opt_dentry)
{
}
"""


def write(root, rel, text):
    path = Path(root, rel)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


class Fixture(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.src = Path(self._tmp.name, "src")
        self.kernel = Path(self._tmp.name, "kernel")
        write(self.src, "fs/stat.c", STAT_C)
        write(self.src, "fs/exec.c", EXEC_C)
        write(self.src, "fs/read_write.c", "int ok;\n")
        write(self.src, "security/selinux/hooks.c", HOOKS_C)
        write(self.src, "drivers/input/input.c", "ksu_handle_input_handle_event();\n")
        write(self.kernel, "tools/inline_hook_check.mk", HOOK_CHECK)
        write(self.kernel, "tools/kernel_compat.mk", "ccflags-y += -DKSU_COMPAT_NO_POST_EXECVE_HOOK\n")
        write(self.kernel, "hook/lsm_hooks.c", "static void ksu_handle_bprm_committed_creds(void);\n")
        write(self.kernel, "runtime/ksud_integration.c",
              "DEFINE_STATIC_KEY_TRUE(ksu_is_init_rc_hook_enabled);\nvoid ksu_handle_vfs_fstat(int fd, loff_t *p)\n{\n}\n")
        write(self.kernel, "feature/selinux_hide/selinux_hide_auto.c",
              "extern int inode_doinit_with_dentry(struct inode * inode, struct dentry * opt_dentry);\n")

    def text(self, rel):
        return Path(self.src, rel).read_text()


class RuleTests(Fixture):
    def test_rules_come_from_the_donor_makefile(self):
        required, forbidden = hooks.hook_rules(self.kernel)
        self.assertIn(("ksu_handle_vfs_fstat", "fs/stat.c"), required)
        self.assertEqual(forbidden, [("ksu_vfs_read_hook", "fs/read_write.c")])

    def test_missing_rule_file_blocks(self):
        Path(self.kernel, "tools/inline_hook_check.mk").write_text("# nothing\n")
        with self.assertRaises(Blocked):
            hooks.hook_rules(self.kernel)

    def test_required_hook_is_substring_forbidden_is_whole_word(self):
        write(self.src, "fs/read_write.c", "ksu_vfs_read_hook_v2();\n")
        self.assertIn("missing hook ksu_handle_vfs_fstat in fs/stat.c", hooks.check_hooks(self.src, self.kernel))
        self.assertFalse([p for p in hooks.check_hooks(self.src, self.kernel) if "incompatible" in p])
        write(self.src, "fs/read_write.c", "ksu_vfs_read_hook();\n")
        self.assertTrue([p for p in hooks.check_hooks(self.src, self.kernel) if "incompatible" in p])


class AdaptationTests(Fixture):
    def test_all_three_adaptations_make_the_contract_hold(self):
        actions = hooks.adapt_and_verify(self.src, self.kernel)
        self.assertEqual(len(actions), 3)
        self.assertEqual(hooks.check_hooks(self.src, self.kernel), [])
        stat = self.text("fs/stat.c")
        self.assertIn("ksu_handle_vfs_fstat(fd, &stat->size);", stat)
        self.assertLess(stat.index("ksu_handle_vfs_fstat(fd"), stat.index("fdput(f);"))
        self.assertLess(stat.index("extern void ksu_handle_vfs_fstat"), stat.index("extern bool susfs_is_inode_sus_kstat"))
        self.assertNotIn("ksu_handle_post_execve", self.text("fs/exec.c"))
        self.assertIn("ksu_handle_execveat", self.text("fs/exec.c"))
        self.assertNotIn("static int inode_doinit_with_dentry", self.text("security/selinux/hooks.c"))
        self.assertEqual(self.text("security/selinux/hooks.c").count("int inode_doinit_with_dentry"), 2)

    def test_second_run_changes_nothing(self):
        hooks.adapt_and_verify(self.src, self.kernel)
        before = {p: self.text(p) for p in ("fs/stat.c", "fs/exec.c", "security/selinux/hooks.c")}
        self.assertEqual(hooks.adapt_and_verify(self.src, self.kernel), [])
        self.assertEqual(before, {p: self.text(p) for p in before})

    def test_old_donor_that_still_defines_post_execve_keeps_the_host_call(self):
        write(self.kernel, "feature/sucompat.c", "int ksu_handle_post_execve(int *fd, const char *filename)\n{\n}\n")
        write(self.kernel, "tools/inline_hook_check.mk", HOOK_CHECK.replace(
            "$(eval $(call check_ksu_hook,ksu_handle_vfs_fstat,$(srctree)/fs/stat.c))\n", ""))
        self.assertEqual(hooks.adapt_and_verify(self.src, self.kernel), [
            "security/selinux/hooks.c: inode_doinit_with_dentry is no longer static"])
        self.assertIn("ksu_handle_post_execve", self.text("fs/exec.c"))
        self.assertNotIn("ksu_handle_vfs_fstat", self.text("fs/stat.c"))

    def test_unexpected_stat_shape_blocks_without_writing(self):
        write(self.src, "fs/stat.c", STAT_C.replace("fdput(f);", "fdput(f); /* changed */").replace(
            "\t\t\t\t    request_mask, query_flags);\n\t\tfdput(f);", "\t\t\t\t    request_mask, query_flags | 1);\n\t\tfdput(f);"))
        before = self.text("fs/stat.c")
        with self.assertRaises(Blocked):
            hooks.adapt_and_verify(self.src, self.kernel)
        self.assertEqual(before, self.text("fs/stat.c"))

    def test_unexpected_exec_call_blocks(self):
        write(self.src, "fs/exec.c", EXEC_C.replace("#ifdef CONFIG_KSU_SUSFS\n", "#ifdef CONFIG_OTHER\n"))
        with self.assertRaises(Blocked):
            hooks.adapt_and_verify(self.src, self.kernel)

    def test_unexpected_selinux_layout_blocks(self):
        write(self.src, "security/selinux/hooks.c", HOOKS_C.split("\n", 1)[1])
        with self.assertRaises(Blocked):
            hooks.adapt_and_verify(self.src, self.kernel)

    def test_donor_without_the_fstat_symbols_blocks(self):
        Path(self.kernel, "runtime/ksud_integration.c").write_text("int nothing;\n")
        with self.assertRaises(Blocked):
            hooks.adapt_and_verify(self.src, self.kernel)

    def test_missing_required_hook_in_host_blocks_with_a_precise_message(self):
        write(self.src, "drivers/input/input.c", "int plain;\n")
        with self.assertRaises(Blocked) as raised:
            hooks.adapt_and_verify(self.src, self.kernel)
        self.assertIn("missing hook ksu_handle_input_handle_event in drivers/input/input.c", str(raised.exception))

    def test_donor_that_does_not_need_the_export_leaves_selinux_alone(self):
        Path(self.kernel, "feature/selinux_hide/selinux_hide_auto.c").write_text("int none;\n")
        hooks.adapt_and_verify(self.src, self.kernel)
        self.assertIn("static int inode_doinit_with_dentry", self.text("security/selinux/hooks.c"))


EXPORT_MK = r"""define check_symbol_export
  $(eval _ARG1 := $(strip $(1)))
  $(eval _ARG2 := $(strip $(2)))
  $(eval _ARG3 := $(strip $(3)))
  $(eval _ARG4 := $(strip $(4)))

  ifneq ($$(shell grep -q -F "$$(_ARG1)" $$(_ARG2); echo $$$$?),0)
      $$(info -- $$(REPO_NAME)/symbol_export: export $$(_ARG3) found)
  else
      $$(info -- You disabled CONFIG_KALLSYMS_ALL and haven't export $$(_ARG3) in your kernel's $$(notdir $$(_ARG2)) file)
      $$(error You should integrate $$(REPO_NAME) in your kernel. $$(_ARG4))
  endif
endef

# Reason: selinux_hide
$(eval $(call check_symbol_export, static void security_dump_masked_av, $(srctree)/security/selinux/ss/services.c, security_dump_masked_av func))
$(eval $(call check_symbol_export, static void context_struct_compute_av, $(srctree)/security/selinux/ss/services.c, context_struct_compute_av func))

# only before 4.2
ifeq ($(shell test $(VERSION) -lt 4 && echo y),y)
    $(eval $(call check_symbol_export, static struct security_operations selinux_ops, $(srctree)/security/selinux/missing.c, selinux_ops))
endif
"""
SERVICES_C = ("static void context_struct_compute_av(struct policydb *policydb,\n\t\t\t\t      struct context *scontext);\n\n"
              "static void security_dump_masked_av(struct policydb *policydb,\n\t\t\t\t    struct context *scontext)\n{\n}\n\n"
              "static void context_struct_compute_av(struct policydb *policydb,\n\t\t\t\t      struct context *scontext)\n{\n}\n")


class StaticExportTests(Fixture):
    def setUp(self):
        super().setUp()
        write(self.src, "Makefile", "VERSION = 5\nPATCHLEVEL = 4\n")
        write(self.src, "security/selinux/ss/services.c", SERVICES_C)
        write(self.kernel, "tools/static_export_check.mk", EXPORT_MK)

    def test_symbols_the_bakasu_check_names_lose_their_static(self):
        action = hooks.export_checked_statics(self.src, self.kernel)
        services = self.text("security/selinux/ss/services.c")
        self.assertNotIn("static", services)
        self.assertEqual(services.count("void context_struct_compute_av("), 2)
        self.assertIn("security_dump_masked_av, context_struct_compute_av", action)
        self.assertEqual(hooks.make_check(EXPORT_MK, self.src).returncode, 0)

    def test_second_run_changes_nothing(self):
        hooks.export_checked_statics(self.src, self.kernel)
        before = self.text("security/selinux/ss/services.c")
        self.assertIsNone(hooks.export_checked_statics(self.src, self.kernel))
        self.assertEqual(self.text("security/selinux/ss/services.c"), before)

    def test_checks_that_do_not_apply_to_this_kernel_are_not_touched(self):
        # the 4.2 check names a file that does not exist: it must neither run nor block on 5.4
        hooks.export_checked_statics(self.src, self.kernel)
        self.assertFalse(Path(self.src, "security/selinux/missing.c").exists())

    def test_donor_without_the_check_file_leaves_the_host_alone(self):
        Path(self.kernel, "tools/static_export_check.mk").unlink()
        self.assertIsNone(hooks.export_checked_statics(self.src, self.kernel))
        self.assertIn("static void security_dump_masked_av", self.text("security/selinux/ss/services.c"))

    def test_changed_macro_blocks(self):
        Path(self.kernel, "tools/static_export_check.mk").write_text("# no macro here\n")
        with self.assertRaises(Blocked):
            hooks.export_checked_statics(self.src, self.kernel)

    def test_an_unexpected_layout_blocks_without_writing(self):
        text = "int x; static void security_dump_masked_av(void);\n" + SERVICES_C.replace(
            "static void security_dump_masked_av", "  /* */ static void security_dump_masked_av", 1)
        write(self.src, "security/selinux/ss/services.c", text)
        with self.assertRaises(Blocked):
            hooks.export_checked_statics(self.src, self.kernel)
        self.assertEqual(self.text("security/selinux/ss/services.c"), text)

    def test_part_of_the_whole_contract(self):
        actions = hooks.adapt_and_verify(self.src, self.kernel)
        self.assertEqual(len(actions), 4)
        self.assertTrue(any("no longer static" in a and "services.c" in a for a in actions))


if __name__ == "__main__":
    unittest.main(verbosity=2)
