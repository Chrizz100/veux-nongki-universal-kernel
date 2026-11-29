#!/usr/bin/env python3
"""Automatic upstream following: UAPI extension rule, SUSFS topology verdict, report."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import veux_auto_follow as a
import veux_current_components as c
import veux_update_engine as e

REVIEWED = c.REPO / "common/upstream/resukisu/uapi5"


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                          check=True, capture_output=True, text=True).stdout.strip()


class UapiExtensionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "uapi").mkdir()
        (self.root / "kernel/supercall").mkdir(parents=True)
        shutil.copy2(REVIEWED / "supercall.h", self.root / "uapi/supercall.h")
        (self.root / "uapi/feature.h").write_text("enum ksu_feature_id {\n    KSU_FEATURE_A = 1,\n    KSU_FEATURE_MAX\n};\n")
        (self.root / "kernel/supercall/dispatch.c").write_text(
            (REVIEWED / "report_event.c").read_text() + "\nstatic int do_set_sepolicy(void *arg)\n{}\n")
        git(self.root, "init", "-q")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "base")
        self.base = git(self.root, "rev-parse", "HEAD")

    def tearDown(self):
        self.tmp.cleanup()

    def header(self):
        return self.root / "uapi/supercall.h"

    def bump(self, text):
        self.header().write_text(text.replace("UAPI_VERSION = 5;", "UAPI_VERSION = 6;"))

    def test_extension_with_comment_edit_is_accepted(self):
        text = self.header().read_text()
        text = text.replace("__u8 supported; /* Output: true if feature is supported, false otherwise */",
                            "__u8 supported; /* Output: flag bits */")
        self.bump(text + "\n#define KSU_FEATURE_FLAG_SUPPORTED (1 << 0)\n"
                         "struct ksu_lookup_symbols_cmd { __u32 count; };\n")
        (self.root / "uapi/feature.h").write_text(
            "enum ksu_feature_id {\n    KSU_FEATURE_A = 1,\n    // new\n    KSU_FEATURE_B = 6,\n    KSU_FEATURE_MAX\n};\n")
        self.assertEqual(c.checked_uapi(self.root, self.base), 6)

    def test_changed_constant_is_refused(self):
        self.bump(self.header().read_text().replace("EVENT_SERVICES, 4)", "EVENT_SERVICES, 99)"))
        with self.assertRaisesRegex(c.Blocked, "pure extension"):
            c.checked_uapi(self.root, self.base)

    def test_removed_line_in_second_header_is_refused(self):
        self.bump(self.header().read_text())
        (self.root / "uapi/feature.h").write_text("enum ksu_feature_id {\n    KSU_FEATURE_MAX\n};\n")
        with self.assertRaisesRegex(c.Blocked, "feature.h"):
            c.checked_uapi(self.root, self.base)

    def test_removed_header_is_refused(self):
        self.bump(self.header().read_text())
        (self.root / "uapi/feature.h").unlink()
        with self.assertRaisesRegex(c.Blocked, "removed"):
            c.checked_uapi(self.root, self.base)

    def test_newer_uapi_needs_the_integrated_base(self):
        self.bump(self.header().read_text())
        with self.assertRaisesRegex(c.Blocked, "integrated base"):
            c.checked_uapi(self.root)

    def test_event_handler_regression_is_refused(self):
        self.bump(self.header().read_text())
        event = self.root / "kernel/supercall/dispatch.c"
        event.write_text(event.read_text().replace("return 1;", "return 2;"))
        with self.assertRaises((c.Blocked, subprocess.CalledProcessError)):
            c.checked_uapi(self.root, self.base)

    def test_missing_event_handler_is_refused(self):
        self.bump(self.header().read_text())
        (self.root / "kernel/supercall/dispatch.c").write_text("int other(void) { return 0; }\n")
        with self.assertRaisesRegex(c.Blocked, "event handler"):
            c.checked_uapi(self.root, self.base)


HOST_OLD = """diff --git a/fs/exec.c b/fs/exec.c
--- a/fs/exec.c
+++ b/fs/exec.c
@@ -1,3 +1,4 @@
 int a;
+int susfs_a;
 int b;
 int c;
diff --git a/kernel/sys.c b/kernel/sys.c
--- a/kernel/sys.c
+++ b/kernel/sys.c
@@ -1,3 +1,4 @@
 int x;
+int susfs_x;
 int y;
 int z;
"""


class SusfsTopologyTests(unittest.TestCase):
    def test_content_edit_of_same_topology_is_mergeable(self):
        new = HOST_OLD.replace("susfs_a", "susfs_a2")
        self.assertEqual(a.susfs_topology_problems(HOST_OLD, new), [])

    def test_new_host_file_is_reported(self):
        new = HOST_OLD + """diff --git a/block/ioprio.c b/block/ioprio.c
--- a/block/ioprio.c
+++ b/block/ioprio.c
@@ -1,2 +1,3 @@
 int p;
+int susfs_p;
 int q;
"""
        problems = a.susfs_topology_problems(HOST_OLD, new)
        self.assertEqual(len(problems), 1)
        self.assertIn("block/ioprio.c", problems[0])

    def test_hunk_count_and_context_changes_are_reported(self):
        more = HOST_OLD + """@@ -20,3 +21,4 @@
 int m;
+int susfs_m;
 int n;
 int o;
"""
        self.assertIn("kernel/sys.c: 1 -> 2 hunks", " ".join(a.susfs_topology_problems(HOST_OLD, more)))
        moved = HOST_OLD.replace(" int a;\n", " int a_changed;\n")
        self.assertIn("fs/exec.c: upstream context changed", " ".join(a.susfs_topology_problems(HOST_OLD, moved)))


class ReportTests(unittest.TestCase):
    def test_summary_lists_every_blocker_and_note(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary.md"
            old = os.environ.get("GITHUB_STEP_SUMMARY")
            os.environ["GITHUB_STEP_SUMMARY"] = str(summary)
            try:
                a.report_upstream(["susfs: x", "nomount: y"], ["note one"])
                text = summary.read_text()
                for needle in ("Not updatable automatically", "susfs: x", "nomount: y", "note one"):
                    self.assertIn(needle, text)
                summary.unlink()
                a.report_upstream([], [])
                self.assertIn("Updatable", summary.read_text())
            finally:
                if old is None:
                    os.environ.pop("GITHUB_STEP_SUMMARY")
                else:
                    os.environ["GITHUB_STEP_SUMMARY"] = old


if __name__ == "__main__":
    unittest.main()
