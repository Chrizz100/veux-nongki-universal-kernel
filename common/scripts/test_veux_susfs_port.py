#!/usr/bin/env python3
"""Tests for the SUSFS port conversion helpers (synthetic trees, no network)."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import veux_susfs_port as port
from veux_update_engine import Blocked


class ConditionTests(unittest.TestCase):
    def test_decided_and_undecided_conditions(self):
        self.assertIs(port.evaluate("defined(CONFIG_KSU_SUSFS_SUS_PATH)"), False)
        self.assertIs(port.evaluate("!defined(CONFIG_KSU_SUSFS)"), True)
        self.assertIs(port.evaluate("defined(CONFIG_KSU) && defined(CONFIG_FOO)"), False)
        self.assertIsNone(port.evaluate("defined(CONFIG_KSU) || defined(CONFIG_FOO)"))
        self.assertIs(port.evaluate("defined(KSU_SOURCE_INLINE_HOOK) || defined(CONFIG_KSU_SUSFS_X)"), False)

    def test_unbalanced_condition_blocks(self):
        with self.assertRaises(Blocked):
            port.evaluate("(defined(CONFIG_KSU)")


class StripTests(unittest.TestCase):
    def test_guarded_blocks_go_and_else_branches_stay(self):
        text = ("a\n#ifdef CONFIG_KSU_SUSFS_X\nsus\n#else\norig\n#endif\n"
                "#if defined(CONFIG_KSU) || defined(CONFIG_KSU_SUSFS)\nhook\n#endif\n"
                "#ifndef CONFIG_KSU\nneg\n#endif\n"
                "#ifdef CONFIG_FOO\nfoo\n#ifdef CONFIG_KSU\ninner\n#endif\nbar\n#endif\nz\n")
        self.assertEqual(port.strip_text(text), "a\norig\nneg\n#ifdef CONFIG_FOO\nfoo\nbar\n#endif\nz\n")

    def test_elif_chain_picks_the_first_true_branch(self):
        text = "#ifdef CONFIG_KSU_A\na\n#elif defined(KSU_SOURCE_INLINE_HOOK)\nb\n#else\nc\n#endif\n"
        self.assertEqual(port.strip_text(text), "c\n")

    def test_mixed_condition_blocks_with_the_condition(self):
        with self.assertRaises(Blocked) as raised:
            port.strip_text("#if defined(CONFIG_KSU) || defined(CONFIG_FOO)\nx\n#endif\n", "fs/x.c")
        self.assertIn("fs/x.c", str(raised.exception))

    def test_unrelated_conditionals_are_kept_verbatim(self):
        text = "#ifdef CONFIG_FOO\nx\n#else\ny\n#endif\n"
        self.assertEqual(port.strip_text(text), text)

    def test_unterminated_block_blocks(self):
        with self.assertRaises(Blocked):
            port.strip_text("#ifdef CONFIG_KSU\nx\n")


class TreeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.src = Path(self._tmp.name, "src")
        self.src.mkdir()
        subprocess.run(["git", "init", "-q", str(self.src)], check=True)

    def write(self, rel, text):
        path = self.src / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_strip_tree_removes_old_sources_and_reports_leftovers(self):
        self.write("fs/a.c", "int x;\n#ifdef CONFIG_KSU_SUSFS\nsusfs_hook();\n#endif\nint y; /* susfs */\n")
        self.write("fs/susfs.c", "old\n")
        self.write("include/linux/susfs.h", "old\n")
        self.write("fs/Makefile", "obj-y += a.o\nobj-$(CONFIG_KSU_SUSFS) += susfs.o\n")
        self.write("KernelSU/kernel/x.c", "#ifdef CONFIG_KSU\nkept\n#endif\n")
        changed, leftovers = port.strip_tree(self.src)
        self.assertEqual((self.src / "fs/a.c").read_text(), "int x;\nint y; /* susfs */\n")
        self.assertFalse((self.src / "fs/susfs.c").exists())
        self.assertEqual((self.src / "fs/Makefile").read_text(), "obj-y += a.o\n")
        self.assertIn("#ifdef CONFIG_KSU", (self.src / "KernelSU/kernel/x.c").read_text())
        self.assertEqual(leftovers, ["fs/a.c:2: int y; /* susfs */"])
        self.assertIn("fs/a.c", changed)

    def test_port_patch_applies_and_a_context_drift_falls_back_to_fuzz(self):
        self.write("a.c", "#include <a.h>\n#include <b.h>\n#include <c.h>\n\nint main(void)\n{\n\treturn 0;\n}\n")
        self.write("b.c", "int one;\nint two;\nint three;\n")
        subprocess.run(["git", "-C", str(self.src), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(self.src), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "b"],
                       check=True)
        # The port was made against a.c with an extra include the vendor does not have.
        patch = Path(self._tmp.name, "port.patch")
        patch.write_text(
            "diff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n@@ -1,5 +1,6 @@\n #include <missing.h>\n #include <b.h>\n"
            " #include <c.h>\n+#include <susfs_def.h>\n \n int main(void)\n"
            "diff --git a/b.c b/b.c\n--- a/b.c\n+++ b/b.c\n@@ -1,3 +1,4 @@\n int one;\n int two;\n+int susfs;\n int three;\n")
        fuzzed = port.apply_port(self.src, patch, Path(self._tmp.name))
        self.assertEqual(len(fuzzed), 1)
        self.assertTrue(fuzzed[0].startswith("a.c"), fuzzed)
        self.assertIn("#include <susfs_def.h>", (self.src / "a.c").read_text())
        self.assertIn("int susfs;", (self.src / "b.c").read_text())

    def test_port_hunk_with_an_extra_line_inside_its_context_applies_with_reduced_context(self):
        self.write("k.c", "int a(void)\n{\n\tint tmp;\n\n\tdown();\n\textra_device_call();\n\tcopy();\n\tup();\n}\n"
                          "int z;\n")
        subprocess.run(["git", "-C", str(self.src), "add", "-A"], check=True)
        patch = Path(self._tmp.name, "port.patch")
        patch.write_text(
            "diff --git a/k.c b/k.c\n--- a/k.c\n+++ b/k.c\n@@ -1,8 +1,14 @@\n int a(void)\n {\n \tint tmp;\n \n"
            "+#ifdef CONFIG_KSU_SUSFS_X\n+\tprepare();\n+#endif\n \tdown();\n \tcopy();\n"
            "+#ifdef CONFIG_KSU_SUSFS_X\n+\tspoof();\n+#endif\n \tup();\n }\n")
        result = port.apply_port(self.src, patch, Path(self._tmp.name))
        text = (self.src / "k.c").read_text()
        self.assertEqual(len(result), 1)
        self.assertIn("reduced_context", result[0])
        self.assertIn("\tprepare();", text)
        self.assertIn("\tspoof();", text)
        self.assertIn("extra_device_call();", text)

    def test_reduce_context_cuts_change_groups_with_correct_counts(self):
        reject = ("@@ -10,9 +20,11 @@ fn\n a\n b\n c\n+x\n d\n e\n f\n g\n h\n+y\n i\n")
        reduced = port.reduce_context(reject, "f.c", context=1)
        self.assertIn("@@ -12,2 +22,3 @@\n c\n+x\n d\n", reduced)
        self.assertIn("@@ -17,2 +28,3 @@\n h\n+y\n i\n", reduced)
        adjacent = port.reduce_context("@@ -1,4 +1,5 @@\n a\n+x\n b\n+y\n c\n", "f.c", context=1)
        self.assertEqual(adjacent.count("@@ -"), 2)

    def test_reduced_context_can_be_one_sided(self):
        reject = "@@ -10,5 +20,6 @@\n a\n b\n+x\n c\n d\n"
        cut = port.reduce_context(reject, "f.c", before=0, after=2)
        self.assertIn("@@ -12,2 +22,3 @@\n+x\n c\n d\n", cut)

    def test_port_hunk_whose_leading_context_is_missing_applies_with_trailing_context(self):
        self.write("h.c", "#include <p.h>\n\n#include <asm/e.h>\n#include <asm/t.h>\n\nint z;\n")
        subprocess.run(["git", "-C", str(self.src), "add", "-A"], check=True)
        patch = Path(self._tmp.name, "port.patch")
        patch.write_text("diff --git a/h.c b/h.c\n--- a/h.c\n+++ b/h.c\n@@ -1,6 +1,7 @@\n #include <p.h>\n #include <m.h>\n"
                         " #include <c.h>\n+#include <susfs_def.h>\n \n #include <asm/e.h>\n #include <asm/t.h>\n")
        result = port.apply_port(self.src, patch, Path(self._tmp.name))
        self.assertIn("reduced_context 0+2", result[0])
        self.assertEqual((self.src / "h.c").read_text().split("\n")[:5],
                         ["#include <p.h>", "#include <susfs_def.h>", "", "#include <asm/e.h>", "#include <asm/t.h>"])

    def test_near_rule_skips_include_only_hunks(self):
        hunks = [{"new_start": 10, "new_count": 1, "old": [], "new": ["x"], "no_newline": False},
                 {"new_start": 12, "new_count": 1, "old": [], "new": ["#include <linux/fs_parser.h>"],
                  "no_newline": False},
                 {"new_start": 14, "new_count": 1, "old": ["a"], "new": ["b"], "no_newline": False}]
        self.assertEqual(port.near_hunks(hunks, {0}, 12), {2})

    def test_port_hunk_whose_line_next_to_the_insertion_differs_is_refused_not_guessed(self):
        self.write("a.c", "#include <a.h>\n#include <b.h>\n#include <c.h>\n\nint main(void)\n{\n\treturn 0;\n}\n")
        subprocess.run(["git", "-C", str(self.src), "add", "-A"], check=True)
        patch = Path(self._tmp.name, "port.patch")
        patch.write_text("diff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n@@ -1,5 +1,6 @@\n #include <a.h>\n #include <b.h>\n"
                         " #include <missing.h>\n+#include <susfs_def.h>\n \n int other(void)\n")
        with self.assertRaises(Blocked):
            port.apply_port(self.src, patch, Path(self._tmp.name))
        self.assertNotIn("susfs_def", (self.src / "a.c").read_text())

    def test_port_patch_that_cannot_apply_blocks(self):
        self.write("a.c", "int x;\n")
        subprocess.run(["git", "-C", str(self.src), "add", "-A"], check=True)
        patch = Path(self._tmp.name, "port.patch")
        patch.write_text("diff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n@@ -1,3 +1,4 @@\n one\n two\n+three\n four\n")
        with self.assertRaises(Blocked) as raised:
            port.apply_port(self.src, patch, Path(self._tmp.name))
        self.assertIn("anchors in tree", str(raised.exception))
        self.assertIn("a.c", str(raised.exception))

    def test_strip_tree_names_every_unparseable_file_and_the_opening_line(self):
        self.write("fs/ok.c", "#ifdef CONFIG_KSU\nx\n#endif\n")
        self.write("fs/bad1.c", "#ifdef CONFIG_KSU\nint a;\n#endif\n#if FOO\nint b;\n")
        self.write("fs/bad2.h", "#ifdef CONFIG_KSU\n#endif\n#endif\n")
        with self.assertRaises(Blocked) as raised:
            port.strip_tree(self.src)
        message = str(raised.exception)
        self.assertIn("2 file(s)", message)
        self.assertIn("fs/bad1.c", message)
        self.assertIn("line(s) 4", message)
        self.assertIn("fs/bad2.h", message)

    def test_files_without_a_ksu_condition_are_left_alone_even_if_odd(self):
        odd = "/* KSU register */\n#if 0\nint a;\n"
        self.write("drivers/scsi/odd.c", odd)
        changed, _ = port.strip_tree(self.src)
        self.assertEqual((self.src / "drivers/scsi/odd.c").read_text(), odd)
        self.assertEqual(changed, [])

    def commit_vendor(self):
        subprocess.run(["git", "-C", str(self.src), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(self.src), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "v"],
                       check=True)

    def test_restore_reverses_only_susfs_hunks_against_the_vendor_commit(self):
        vendor = "".join(f"line{i}\n" for i in range(1, 41)) + "end\f\n"
        self.write("fs/namei.c", vendor)
        self.write("fs/clean.c", "a\nb\n")
        self.commit_vendor()
        lines = vendor.split("\n")
        lines[4] = "line5 changed by a stable update"            # legitimate change, no marker
        lines[24] = "\treturn susfs_wrap(line25);"               # replacement (SUSFS)
        lines.insert(10, "\tif (susfs_is_sus_path(x))")          # pure insertion (SUSFS)
        lines.insert(36, "#ifdef CONFIG_KSU_SUSFS")               # pure insertion (SUSFS)
        del lines[31]                                             # plain deletion, no marker: stays
        self.write("fs/namei.c", "\n".join(lines))
        stats = port.restore_tree(self.src, (), (), base="HEAD")
        text = (self.src / "fs/namei.c").read_text()
        self.assertIn("line5 changed by a stable update", text)
        self.assertNotIn("susfs", text)
        self.assertNotIn("CONFIG_KSU", text)
        self.assertIn("\nline25\n", text)
        self.assertNotIn("\nline31\n", text)
        self.assertTrue(text.endswith("end\f\n"))
        self.assertEqual(stats["files"]["fs/namei.c"]["restored"], 3)
        self.assertEqual(stats["kept_hunks"], 2)

    def test_brace_delta_ignores_comments_strings_and_characters(self):
        text = 'int a = 1; /* { */ // }\nchar *s = "}{{"; char c = \'{\'; char d = \'\\\'\';\nvoid f(void) {\n}\n'
        self.assertEqual(port.brace_delta(text), 0)
        self.assertEqual(port.brace_delta("void f(void) {\n if (x) {\n"), 2)
        self.assertEqual(port.brace_delta("}\n"), -1)

    def test_restore_takes_back_the_brace_and_indent_leftovers_of_a_wrapped_block(self):
        vendor = ("void f(void)\n{\n\tif (file) {\n\t\tchar *buf;\n\t\tuse(buf);\n\n"
                  "\t\t/* tail */\n\t\tdone();\n\t\treturn;\n\t}\n}\n")
        self.write("fs/proc/task_mmu.c", vendor)
        self.commit_vendor()
        old = ("void f(void)\n{\n\tif (file) {\n#ifdef CONFIG_KSU_SUSFS\n\t\tif (susfs_x)\n\t\t\treturn;\n#endif\n"
               "\t\t{\n\t\t\tchar *buf;\n\t\t\tuse(buf);\n\n\t\t\t/* tail */\n\t\t\tdone();\n\t\t\treturn;\n"
               "\t\t}\n\t}\n}\n")
        self.write("fs/proc/task_mmu.c", old)
        stats = port.restore_tree(self.src, (), (), base="HEAD")
        self.assertEqual((self.src / "fs/proc/task_mmu.c").read_text(), vendor)
        shape = stats["files"]["fs/proc/task_mmu.c"]["shape"]
        self.assertEqual((shape["restored"], shape["imbalance"], shape["remaining"]), (1, -1, 0))

    def test_restore_takes_back_lone_closing_braces_left_behind(self):
        vendor = ("int g(int mode)\n{\n\tif (mode)\n\t\treturn -EINVAL;\n\n\tx = prep();\n\tif (!x)\n"
                  "\t\treturn -ENOMEM;\n\treturn 0;\n}\n")
        self.write("fs/open.c", vendor)
        self.commit_vendor()
        old = ("int g(int mode)\n{\n#ifdef CONFIG_KSU_SUSFS\n\tstruct filename *fname = NULL;\n#endif\n"
               "\tif (mode)\n\t\treturn -EINVAL;\n\t}\n\n\tx = prep();\n\tif (!x)\n\t\treturn -ENOMEM;\n\t}\n"
               "\treturn 0;\n}\n")
        self.write("fs/open.c", old)
        stats = port.restore_tree(self.src, (), (), base="HEAD")
        self.assertEqual((self.src / "fs/open.c").read_text(), vendor)
        self.assertEqual(stats["files"]["fs/open.c"]["shape"]["remaining"], 0)

    def test_balanced_files_keep_their_own_reindent(self):
        vendor = "void f(void)\n{\n\ta();\n\n\tb();\n}\n"
        self.write("fs/a.c", vendor)
        self.commit_vendor()
        self.write("fs/a.c", "void f(void)\n{\n#ifdef CONFIG_KSU_SUSFS\n\tsusfs();\n#endif\n\ta();\n\n\t\tb();\n}\n")
        stats = port.restore_tree(self.src, (), (), base="HEAD")
        self.assertEqual((self.src / "fs/a.c").read_text(), "void f(void)\n{\n\ta();\n\n\t\tb();\n}\n")
        self.assertNotIn("shape", stats["files"]["fs/a.c"])

    def test_an_imbalance_that_cannot_be_repaired_is_reported(self):
        vendor = "int g(void)\n{\n\ta();\n\n\treturn 0;\n}\n"
        self.write("fs/a.c", vendor)
        self.commit_vendor()
        self.write("fs/a.c", "int g(void)\n{\n#ifdef CONFIG_KSU_SUSFS\n\tsusfs();\n#endif\n\ta();\n\t}\n\tmore();\n\treturn 0;\n}\n")
        stats = port.restore_tree(self.src, (), (), base="HEAD")
        shape = stats["files"]["fs/a.c"]["shape"]
        self.assertEqual((shape["restored"], shape["remaining"]), (0, -1))

    def test_restore_leaves_files_without_susfs_hunks_and_new_files_alone(self):
        self.write("fs/clean.c", "a\nb\n")
        self.commit_vendor()
        self.write("fs/clean.c", "a\nb changed\n")
        self.write("fs/susfs.c", "new file\n")
        subprocess.run(["git", "-C", str(self.src), "add", "-A"], check=True)
        stats = port.restore_tree(self.src, (), (), base="HEAD")
        self.assertEqual(stats["files"], {})
        self.assertEqual((self.src / "fs/clean.c").read_text(), "a\nb changed\n")

    def test_restore_blocks_without_a_vendor_commit(self):
        self.write("fs/a.c", "x\n")
        with self.assertRaises(Blocked):
            port.restore_tree(self.src, (), ("a.c",))

    def test_restore_finds_the_susfs_free_ancestor_and_keeps_later_non_susfs_changes(self):
        vendor = "".join(f"line{i}\n" for i in range(1, 21))
        self.write("fs/a.c", vendor)
        self.commit_vendor()
        self.write("fs/a.c", vendor.replace("line3\n", "line3 stable fix\n"))
        self.commit_vendor()
        self.write("fs/a.c", vendor.replace("line3\n", "line3 stable fix\n").replace("line9\n", "line9\nsusfs_hook();\n"))
        self.commit_vendor()
        stats = port.restore_tree(self.src, (), ("fs/a.c",))
        self.assertEqual(stats["base_depth"], 1)
        text = (self.src / "fs/a.c").read_text()
        self.assertNotIn("susfs", text)
        self.assertIn("line3 stable fix", text)

    def test_restore_takes_the_endif_of_a_restored_conditional_too(self):
        vendor = "".join(f"line{i}\n" for i in range(1, 21))
        self.write("fs/a.c", vendor)
        self.commit_vendor()
        lines = vendor.split("\n")
        lines.insert(12, "#endif")                                 # no marker on this line
        lines[9] = "line10\n#ifdef CONFIG_KSU_SUSFS\nsusfs_call();"  # marked opener
        lines[4] = "line5 stable fix"                              # unrelated, stays
        self.write("fs/a.c", "\n".join(lines))
        stats = port.restore_tree(self.src, (), (), base="HEAD")
        text = (self.src / "fs/a.c").read_text()
        self.assertEqual(text, vendor.replace("line5\n", "line5 stable fix\n"))
        self.assertEqual(stats["files"]["fs/a.c"]["restored"], 2)

    def test_restore_near_rule_takes_unmarked_neighbours_of_a_susfs_hunk_only_when_asked(self):
        vendor = "".join(f"line{i}\n" for i in range(1, 61))
        self.write("fs/a.c", vendor)
        self.commit_vendor()
        lines = vendor.split("\n")
        lines[19] = "restructured line20"                       # unmarked, 3 lines from the marked hunk
        lines[22] = "bool sus_redirected = false;"             # marked
        lines[49] = "line50 stable fix"                        # unmarked and far away
        self.write("fs/a.c", "\n".join(lines))
        strict = port.restore_tree(self.src, (), (), base="HEAD", near_files=())
        self.assertEqual(strict["files"]["fs/a.c"]["restored"], 1)
        self.write("fs/a.c", "\n".join(lines))
        near = port.restore_tree(self.src, (), (), base="HEAD", near_files={"fs/a.c"})
        text = (self.src / "fs/a.c").read_text()
        self.assertEqual(near["files"]["fs/a.c"]["restored"], 2)
        self.assertEqual([n for _, n in near["files"]["fs/a.c"]["near"]], ["line20"])
        self.assertNotIn("restructured", text)
        self.assertIn("line50 stable fix", text)

    def test_near_rule_follows_a_run_of_restructured_hunks_but_not_a_distant_fix(self):
        vendor = "".join(f"line{i}\n" for i in range(1, 81))
        self.write("fs/a.c", vendor)
        self.commit_vendor()
        lines = vendor.split("\n")
        lines[9] = "struct clean_gen1_open_state state;"          # marked by the integration's own name
        for index in (20, 30, 40, 50):                             # each 10 lines from the next: one run
            lines[index] = f"state->line{index + 1}"
        lines[75] = "line76 stable fix"                            # 25 lines from the run: not part of it
        self.write("fs/a.c", "\n".join(lines))
        stats = port.restore_tree(self.src, (), (), base="HEAD", near_files={"fs/a.c"})
        text = (self.src / "fs/a.c").read_text()
        self.assertEqual(stats["files"]["fs/a.c"]["restored"], 5)
        self.assertNotIn("state->", text)
        self.assertNotIn("clean_gen1", text)
        self.assertIn("line76 stable fix", text)

    def test_the_integrations_own_name_marks_a_hunk(self):
        self.assertTrue(port.is_susfs_hunk({"old": [], "new": ["enum CLEAN_GEN1_OPEN_PHASE_FINAL;"]}))
        self.assertFalse(port.is_susfs_hunk({"old": [], "new": ["enum clean_phase;"]}))

    def test_restore_ignores_files_missing_in_the_base(self):
        self.write("fs/a.c", "x\n")
        self.commit_vendor()
        self.write("fs/new.c", "#ifdef CONFIG_KSU\nint a;\n#endif\n")
        subprocess.run(["git", "-C", str(self.src), "add", "-A"], check=True)
        stats = port.restore_tree(self.src, (), (), base="HEAD")
        self.assertEqual(stats["files"], {})

    def test_convert_removes_the_old_layer_applies_the_port_and_runs_the_hook_script(self):
        self.write("fs/namei.c", "int a;\nint b;\nint c;\n")
        self.commit_vendor()
        self.write("fs/namei.c", "int a;\nint susfs_old;\nint b;\n#ifdef CONFIG_KSU_SUSFS\nold();\n#endif\nint c;\n")
        self.write("fs/susfs.c", "old\n")
        port_repo = Path(self._tmp.name, "portrepo")
        (port_repo / "Patches/Patch").mkdir(parents=True)
        (port_repo / "Patches/Patch/susfs_patch_to_5.4.patch").write_text(
            "diff --git a/fs/namei.c b/fs/namei.c\n--- a/fs/namei.c\n+++ b/fs/namei.c\n@@ -1,3 +1,4 @@\n int a;\n int b;\n"
            "+int susfs_new;\n int c;\n"
            "diff --git a/fs/susfs.c b/fs/susfs.c\nnew file mode 100644\n--- /dev/null\n+++ b/fs/susfs.c\n@@ -0,0 +1 @@\n+new\n"
            "diff --git a/include/linux/susfs.h b/include/linux/susfs.h\nnew file mode 100644\n--- /dev/null\n"
            "+++ b/include/linux/susfs.h\n@@ -0,0 +1 @@\n+h\n"
            "diff --git a/include/linux/susfs_def.h b/include/linux/susfs_def.h\nnew file mode 100644\n--- /dev/null\n"
            "+++ b/include/linux/susfs_def.h\n@@ -0,0 +1 @@\n+#define SUSFS_VERSION \"v9.9.9\"\n")
        (port_repo / "Patches/susfs_inline_hook_patches.sh").write_text('#!/bin/bash\necho "[+] fs/exec.c Patched!"\n')
        self.assertEqual(port.port_version(port_repo / "Patches/Patch/susfs_patch_to_5.4.patch"), "9.9.9")
        report = port.convert(self.src, (), port_repo, Path(self._tmp.name, "work"))
        self.assertEqual((self.src / "fs/namei.c").read_text(), "int a;\nint b;\nint susfs_new;\nint c;\n")
        self.assertEqual((self.src / "fs/susfs.c").read_text(), "new\n")
        self.assertEqual(report["hooks"], ["[+] fs/exec.c Patched!"])
        self.assertEqual(report["restore"]["restored_hunks"], 2)

    JUNK = ("diff --git a/drivers/x/fts_lib/Makefile.rej b/drivers/x/fts_lib/Makefile.rej\ndeleted file mode 100644\n"
            "--- a/drivers/x/fts_lib/Makefile.rej\n+++ /dev/null\n@@ -1,2 +0,0 @@\n--- a/other\n+++ b/other\n")

    def test_usable_patch_drops_patch_leftover_sections_and_keeps_the_rest_byte_for_byte(self):
        real = "diff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n@@ -1 +1,2 @@\n int one;\n+int two;\r\n"
        orig = "diff --git a/a.c.orig b/a.c.orig\nnew file mode 100644\n--- /dev/null\n+++ b/a.c.orig\n@@ -0,0 +1 @@\n+x\n"
        patch = Path(self._tmp.name, "port.patch")
        patch.write_bytes((real + self.JUNK + orig + "diff --git a/b.c b/b.c\n--- a/b.c\n+++ b/b.c\n").encode())
        cleaned, dropped = port.usable_patch(patch, Path(self._tmp.name, "w"))
        self.assertEqual(dropped, ["drivers/x/fts_lib/Makefile.rej", "a.c.orig"])
        self.assertEqual(cleaned.read_bytes(),
                         (real + "diff --git a/b.c b/b.c\n--- a/b.c\n+++ b/b.c\n").encode())
        self.assertEqual(patch.read_bytes()[:len(real)], real.encode(), "the original is not touched")

    def test_usable_patch_returns_the_same_file_when_there_is_nothing_to_drop(self):
        patch = Path(self._tmp.name, "port.patch")
        patch.write_text("diff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n@@ -1 +1,2 @@\n int one;\n+int two;\n")
        self.assertEqual(port.usable_patch(patch, Path(self._tmp.name, "w")), (patch, []))
        self.assertFalse(Path(self._tmp.name, "w").exists())

    def test_a_port_with_leftover_sections_converts_and_reports_what_it_ignored(self):
        self.write("fs/namei.c", "int a;\nint b;\nint c;\n")
        self.commit_vendor()
        port_repo = Path(self._tmp.name, "portrepo")
        (port_repo / "Patches/Patch").mkdir(parents=True)
        (port_repo / "Patches/Patch/susfs_patch_to_5.4.patch").write_text(
            self.JUNK + "diff --git a/fs/namei.c b/fs/namei.c\n--- a/fs/namei.c\n+++ b/fs/namei.c\n@@ -1,3 +1,4 @@\n"
            " int a;\n int b;\n+int susfs_new;\n int c;\n"
            "diff --git a/fs/susfs.c b/fs/susfs.c\nnew file mode 100644\n--- /dev/null\n+++ b/fs/susfs.c\n@@ -0,0 +1 @@\n+new\n"
            "diff --git a/include/linux/susfs.h b/include/linux/susfs.h\nnew file mode 100644\n--- /dev/null\n"
            "+++ b/include/linux/susfs.h\n@@ -0,0 +1 @@\n+h\n"
            "diff --git a/include/linux/susfs_def.h b/include/linux/susfs_def.h\nnew file mode 100644\n--- /dev/null\n"
            "+++ b/include/linux/susfs_def.h\n@@ -0,0 +1 @@\n+#define SUSFS_VERSION \"v9.9.9\"\n")
        (port_repo / "Patches/susfs_inline_hook_patches.sh").write_text('#!/bin/bash\necho "[+] fs/exec.c Patched!"\n')
        report = port.convert(self.src, (), port_repo, Path(self._tmp.name, "work"))
        self.assertEqual(report["ignored_leftovers"], ["drivers/x/fts_lib/Makefile.rej"])
        self.assertEqual((self.src / "fs/namei.c").read_text(), "int a;\nint b;\nint susfs_new;\nint c;\n")
        self.assertFalse(list(self.src.rglob("*.rej")))

    def test_marker_ignores_suspend_and_checksum_style_names(self):
        for line in ("if (dev->power.is_suspended)", "csum = checksum(buf);", "resume_suspended_devices();"):
            self.assertFalse(port.is_susfs_hunk({"old": [line], "new": []}), line)
        for line in ("susfs_add_sus_path(p);", "#ifdef CONFIG_KSU_SUSFS", "ksu_handle_stat(x);", "AS_FLAGS_SUS_MAP",
                     "bool sus_redirected = false;", "bool found_sus_path = false;", "goto sus_path_check;"):
            self.assertTrue(port.is_susfs_hunk({"old": [], "new": [line]}), line)

    def test_patch_targets_lists_existing_files_only(self):
        patch = Path(self._tmp.name, "p.patch")
        patch.write_text("diff --git a/fs/namei.c b/fs/namei.c\n--- a/fs/namei.c\n+++ b/fs/namei.c\n"
                         "diff --git a/fs/susfs.c b/fs/susfs.c\nnew file mode 100644\n--- /dev/null\n+++ b/fs/susfs.c\n")
        self.assertEqual(port.patch_targets(patch), ["fs/namei.c"])

    def test_hook_script_runs_in_the_tree_and_is_removed_afterwards(self):
        script = Path(self._tmp.name, "hooks.sh")
        script.write_text('#!/bin/bash\necho "[+] fs/exec.c Patched!"\necho hooked > hooked.txt\n')
        self.assertEqual(port.run_hook_script(self.src, script), ["[+] fs/exec.c Patched!"])
        self.assertTrue((self.src / "hooked.txt").is_file())
        self.assertFalse((self.src / ".veux-susfs-inline-hooks.sh").exists())

    def test_hook_script_failure_report_blocks(self):
        script = Path(self._tmp.name, "hooks.sh")
        script.write_text('#!/bin/bash\necho "[-] fs/open.c patch failed for unknown reasons"\n')
        with self.assertRaises(Blocked):
            port.run_hook_script(self.src, script)


if __name__ == "__main__":
    unittest.main(verbosity=2)
