#!/usr/bin/env python3
"""Automatic upstream following: UAPI extension rule, SUSFS topology verdict, report."""
import contextlib
import io
import os
import sys
import types
from pathlib import Path
import shutil
import subprocess
import tempfile
import json
import unittest
from unittest import mock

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


class WorkerWiringTests(unittest.TestCase):
    """The frozen worker is reused; host hooks run after both of its source entry points."""

    def setUp(self):
        import veux_release as release
        self.release, self.engine = release, e
        saved = (e.apply_update, release.replay_current)
        self.addCleanup(lambda: (setattr(e, "apply_update", saved[0]), setattr(release, "replay_current", saved[1])))
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.src = Path(self.tmp.name)
        self.calls = []
        e.apply_update = lambda src, state, bundle, work: self.calls.append("apply") or "targets"
        release.replay_current = lambda src, label, targets: self.calls.append("replay") or self.replayed
        self.replayed = True

    def install(self):
        patches = (mock.patch.object(e, "topology", lambda src: (self.src / "vendor", [])),
                   mock.patch("veux_bakasu_host_hooks.adapt_and_verify",
                              lambda src, kernel: self.calls.append(("hooks", str(kernel))) or ["x"]))
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        return a.install_host_hooks()

    def test_fresh_update_adapts_after_the_engine(self):
        self.install()
        work = self.src / "work"
        work.mkdir()
        self.assertEqual(e.apply_update(self.src, {}, Path("b"), work), "targets")
        self.assertEqual(self.calls, ["apply", ("hooks", str(self.src / "vendor/kernel"))])
        self.assertIn('"status": "PASS"', (work / "HOST-HOOKS.json").read_text())

    def test_replayed_state_is_adapted_too(self):
        self.install()
        self.assertTrue(self.release.replay_current(self.src, "5.4.274", {}))
        self.assertEqual(self.calls, ["replay", ("hooks", str(self.src / "vendor/kernel"))])

    def test_no_replay_means_no_adaptation(self):
        self.install()
        self.replayed = False
        self.assertFalse(self.release.replay_current(self.src, "5.4.274", {}))
        self.assertEqual(self.calls, ["replay"])

    def test_blocked_hooks_stop_the_worker(self):
        def refuse(src, kernel):
            raise e.Blocked("missing hook")
        self.install()
        with mock.patch("veux_bakasu_host_hooks.adapt_and_verify", refuse):
            with self.assertRaises(e.Blocked):
                e.apply_update(self.src, {}, Path("b"), self.src)


class SusfsPortWiringTests(unittest.TestCase):
    def make_bundle(self, root, version="v2.4.0"):
        repo = Path(root, "susfs-port")
        (repo / "Patches/Patch").mkdir(parents=True)
        (repo / "Patches/Patch/susfs_patch_to_5.4.patch").write_text(
            f'diff --git a/include/linux/susfs_def.h b/include/linux/susfs_def.h\nnew file mode 100644\n'
            f'--- /dev/null\n+++ b/include/linux/susfs_def.h\n@@ -0,0 +1,1 @@\n+#define SUSFS_VERSION "{version}"\n')
        (repo / "Patches/susfs_inline_hook_patches.sh").write_text("#!/bin/bash\n")
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "p"],
                       check=True)
        import veux_susfs_port as port
        manifest = {"repository": "x", "commit": a.git(repo, "rev-parse", "HEAD"),
                    "patch": port.PORT_PATCH_PATH, "patch_sha256": a.sha256_of(repo / port.PORT_PATCH_PATH),
                    "script": port.PORT_SCRIPT_PATH, "script_sha256": a.sha256_of(repo / port.PORT_SCRIPT_PATH),
                    "version": version.lstrip("v")}
        Path(root, a.PORT_FILE).write_text(json.dumps(manifest))
        return repo, manifest

    def test_verified_port_accepts_the_pinned_checkout_and_blocks_on_drift(self):
        with tempfile.TemporaryDirectory() as root:
            repo, manifest = self.make_bundle(root)
            self.assertEqual(a.verified_port(root)[0]["version"], "2.4.0")
            (repo / "Patches/susfs_inline_hook_patches.sh").write_text("#!/bin/bash\necho changed\n")
            with self.assertRaises(a.Blocked):
                a.verified_port(root)

    def test_install_swaps_only_the_two_engine_names_used_by_apply_update(self):
        import veux_update_engine as engine
        with mock.patch.object(engine, "validate_susfs_base"), mock.patch.object(engine, "integrate_susfs"):
            a.install_susfs_port()
            self.assertEqual(engine.integrate_susfs.__module__, "veux_auto_follow")
            self.assertEqual(engine.validate_susfs_base.__module__, "veux_auto_follow")
            with tempfile.TemporaryDirectory() as root:
                self.make_bundle(root)
                self.assertEqual(engine.validate_susfs_base(Path("src"), Path(root, "susfs"), "b", "t"), "port")

    def test_worker_installs_the_port_before_the_device_worker_runs(self):
        source = Path(a.__file__).read_text()
        worker = source.index('sys.argv[1] == "worker"')
        order = [source.index(name, worker) for name in ("install_susfs_port()\n", "install_bakasu_normalizer()\n",
                                                         "device = install_host_hooks()", "return run_worker(device)")]
        self.assertEqual(order, sorted(order))
        self.assertGreater(source.index("def main"), source.index("def install_susfs_port"))


class RunWorkerTests(unittest.TestCase):
    """A worker that failed on a cut-off download is started again; every other failure ends the run."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.builds = Path(self._tmp.name, "veux-builds")
        self.work = self.builds / "5.4.292"
        self.public = Path(self._tmp.name, "public", "5.4.292")
        argv = ["veux_release_device.py", "worker", "--kernel", "5.4.292", "--bundle", "b", "--work", str(self.work),
                "--public", str(self.public), "--overlays", "o"]
        patcher = mock.patch.object(a.sys, "argv", argv)
        patcher.start()
        self.addCleanup(patcher.stop)

    def device(self, outcomes):
        """A device whose main() leaves the diagnostics a failed worker leaves, one outcome per call."""
        calls = []
        diag = self.builds / "diagnostics" / "5.4.292"

        def main():
            calls.append(1)
            self.assertFalse(self.work.exists() or self.public.exists(), "each attempt starts clean")
            self.work.mkdir(parents=True)
            self.public.mkdir(parents=True)
            kind = outcomes[len(calls) - 1]
            if kind == "ok":
                return 0
            diag.mkdir(parents=True, exist_ok=True)
            (diag / "source-6.log").write_text(kind)
            print(f"BLOCKED: source step failed: Compile; log={self.work}/source-6.log", file=sys.stderr)
            shutil.rmtree(self.work)
            return 1
        return types.SimpleNamespace(main=main), calls

    def run_worker(self, outcomes, attempts=3):
        device, calls = self.device(outcomes)
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            status = a.run_worker(device, attempts=attempts, pause=0)
        return status, len(calls)

    CUT = "100 298M\ngzip: stdin: unexpected end of file\ntar: Unexpected EOF in archive\n"

    def test_a_cut_off_download_is_repeated_and_the_first_diagnostics_are_kept(self):
        self.assertEqual(self.run_worker([self.CUT, "ok"]), (0, 2))
        kept = self.builds / "diagnostics" / "5.4.292.attempt1" / "source-6.log"
        self.assertEqual(kept.read_text(), self.CUT)
        self.assertFalse((self.builds / "diagnostics" / "5.4.292").exists())

    def test_a_real_compile_error_is_not_repeated(self):
        self.assertEqual(self.run_worker(["fs/open.c:9:1: error: expected ';'\nmake: *** [Makefile] Error 2\n", "ok"]), (1, 1))

    def test_repeating_stops_after_the_attempt_limit(self):
        self.assertEqual(self.run_worker([self.CUT, self.CUT, self.CUT, "ok"]), (1, 3))
        self.assertTrue((self.builds / "diagnostics" / "5.4.292.attempt2").is_dir())

    def test_success_runs_once(self):
        self.assertEqual(self.run_worker(["ok"]), (0, 1))

    def test_stderr_is_restored_afterwards(self):
        before = sys.stderr
        self.run_worker([self.CUT, "ok"])
        self.assertIs(sys.stderr, before)


class PromoteWiringTests(unittest.TestCase):
    def test_promote_installs_the_staging_wrapper_then_runs_the_device_entry_point(self):
        import veux_release_device as device
        order = []
        with mock.patch.object(a, "install_git_retry", lambda: order.append("retry")), \
                mock.patch.object(a, "install_bakasu_normalizer", lambda: order.append("normalizer")), \
                mock.patch.object(device, "main", lambda: order.append(tuple(a.sys.argv)) or 0), \
                mock.patch.object(a.sys, "argv", ["veux_auto_follow.py", "promote", "--bundle", "b"]):
            self.assertEqual(a.main(), 0)
        self.assertEqual(order, ["retry", "normalizer", ("veux_release_device.py", "promote", "--bundle", "b")])

    def test_the_updater_workflow_promotes_through_the_wrapper(self):
        text = (Path(__file__).resolve().parents[2] / ".github/workflows/veux-all-in-one-updater-v4.yml").read_text()
        self.assertEqual(text.count("veux_auto_follow.py promote"), 1)
        self.assertNotIn("veux_release_device.py promote", text)


class GitRetryTests(unittest.TestCase):
    DROPPED = "git failed (128): error: 53427 bytes of body are still expected\nfatal: early EOF\n"

    def install(self, calls, outcomes):
        def fake(argv, cwd=None, env=None, log=None, timeout=1800):
            calls.append(list(argv))
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        patcher = mock.patch.object(e, "run", fake)
        patcher.start()
        self.addCleanup(patcher.stop)
        with mock.patch("time.sleep"):
            return a.install_git_retry(attempts=4, pause=0)

    def test_a_dropped_fetch_is_retried_until_it_works(self):
        calls = []
        run = self.install(calls, [e.Blocked(self.DROPPED), e.Blocked(self.DROPPED), "ok"])
        with mock.patch("time.sleep"):
            self.assertEqual(run(["git", "-C", "x", "fetch", "origin", "abc"]), "ok")
        self.assertEqual(len(calls), 3)

    def test_gives_up_after_the_last_attempt(self):
        calls = []
        run = self.install(calls, [e.Blocked(self.DROPPED)] * 4)
        with mock.patch("time.sleep"), self.assertRaises(e.Blocked):
            run(["git", "clone", "url", "dest"])
        self.assertEqual(len(calls), 4)

    def test_real_refusals_and_local_commands_are_not_retried(self):
        calls = []
        run = self.install(calls, [e.Blocked("git failed (128): fatal: couldn't find remote ref abc"),
                                   e.Blocked(self.DROPPED)])
        with mock.patch("time.sleep"):
            with self.assertRaises(e.Blocked):
                run(["git", "-C", "x", "fetch", "origin", "abc"])
            with self.assertRaises(e.Blocked):
                run(["git", "-C", "x", "checkout", "abc"])
        self.assertEqual(len(calls), 2)


class FailedSourcesTests(unittest.TestCase):
    def build_dir(self, root, log_text):
        work = Path(root, "work")
        (work / "source-work/kernel/fs/proc").mkdir(parents=True)
        (work / "source-work/kernel/fs/proc/task_mmu.c").write_text(
            "".join(f"line {n}\n" for n in range(1, 201)))
        (work / "compile.log").write_text(log_text.replace("@", str(work)))
        return work

    def test_keeps_the_file_and_an_excerpt_around_the_first_error(self):
        with tempfile.TemporaryDirectory() as root:
            work = self.build_dir(root, "@/source-work/kernel/fs/proc/task_mmu.c:100:2: error: expected identifier\n"
                                        "@/source-work/kernel/fs/proc/task_mmu.c:150:2: error: other\n")
            diag = Path(root, "diag")
            kept = a.failed_sources(work, diag)
            self.assertEqual(kept, ["fs__proc__task_mmu.c.excerpt.txt"])
            text = (diag / "failed-sources" / kept[0]).read_text()
            self.assertIn("first error at line 100", text)
            self.assertIn("  100  line 100", text)
            self.assertIn("   55  line 55", text)
            self.assertNotIn("line 146", text)
            self.assertTrue((diag / "failed-sources" / "fs__proc__task_mmu.c").is_file())

    def test_ignores_files_outside_the_build_directory_and_missing_logs(self):
        with tempfile.TemporaryDirectory() as root:
            outside = Path(root, "outside.c")
            outside.write_text("x\n")
            work = self.build_dir(root, f"{outside}:1:1: error: nope\n")
            self.assertEqual(a.failed_sources(work, Path(root, "diag")), [])
            (work / "compile.log").unlink()
            self.assertEqual(a.failed_sources(work, Path(root, "diag")), [])

    def test_wrapper_keeps_the_original_diagnostics_and_never_raises(self):
        calls = []

        class Device:
            @staticmethod
            def preserve_device_diagnostics(work, public, diag):
                calls.append((work, public, diag))
                return "original"

        a.install_failure_sources(Device)
        with mock.patch.object(a, "failed_sources", side_effect=RuntimeError("boom")):
            self.assertEqual(Device.preserve_device_diagnostics("w", "p", "d"), "original")
        self.assertEqual(calls, [("w", "p", "d")])


class BakasuNormalizerTests(unittest.TestCase):
    START = '$(shell cd $(KSU_SRC); [ -f ../.git/shallow ] && $(GIT_BIN) fetch --unshallow)\n'
    END = 'KSU_BRANCH_NAME := $(shell cd $(KSU_SRC); $(GIT_BIN) branch --show-current 2>/dev/null || echo "unknown")\n'
    ENTRY = {"local_version": 7, "version": "30707", "tag": "v1", "commit": "a" * 40, "ref": "refs/heads/main"}

    def donor(self, root, feature):
        donor = Path(root, "donor")
        (donor / "kernel").mkdir(parents=True)
        (donor / "uapi").mkdir()
        (donor / "LICENSE").write_text("x")
        (donor / "kernel/Kbuild").write_text(
            f"a := 1\n{self.START}junk := 1\n{self.END}kernelsu-objs += feature/{feature}.o\n")
        return donor

    def test_renamed_module_feature_keeps_the_feature_and_sets_the_identity(self):
        import veux_update_engine as engine
        with mock.patch.object(engine, "normalized_resukisu", engine.normalized_resukisu), \
                tempfile.TemporaryDirectory() as root:
            a.install_bakasu_normalizer()
            stage = engine.normalized_resukisu(self.donor(root, "module_blacklist"), self.ENTRY, Path(root, "stage"))
            text = (stage / "kernel/Kbuild").read_text()
            self.assertIn("KSU_VERSION := 30707\n", text)
            self.assertIn("feature/module_blacklist.o", text)
            self.assertNotIn("junk", text)

    def test_old_module_filter_layout_still_goes_through_the_engine_normalizer(self):
        import veux_update_engine as engine
        calls = []
        with mock.patch.object(engine, "normalized_resukisu", lambda *args: calls.append(args) or args[2]), \
                tempfile.TemporaryDirectory() as root:
            a.install_bakasu_normalizer()
            engine.normalized_resukisu(self.donor(root, "module_load_filter"), self.ENTRY, Path(root, "stage"))
            self.assertEqual(len(calls), 1)

    def test_layout_without_any_module_feature_blocks(self):
        import veux_update_engine as engine
        with mock.patch.object(engine, "normalized_resukisu", engine.normalized_resukisu), \
                tempfile.TemporaryDirectory() as root:
            a.install_bakasu_normalizer()
            with self.assertRaises(a.Blocked):
                engine.normalized_resukisu(self.donor(root, "something_else"), self.ENTRY, Path(root, "stage"))


class SharedFixTests(unittest.TestCase):
    def test_every_lineage_gets_and_must_prove_the_fixes_of_the_tested_kernel(self):
        import veux_release_device as device
        saved = {(m, f): getattr(getattr(device, m), f) for m, fs in a.SHARED_FIXES for f in fs}
        saved["wakeup", "load"] = device.wakeup.load
        try:
            wanted = {m: getattr(device, m).expected("5.4.274") for m in ("fixes", "rpm", "wakeup")}
            a.install_shared_fixes(device)
            a.install_shared_fixes(device)   # twice changes nothing
            for label in e.config()["lineages"]:
                for m, proof in wanted.items():
                    self.assertTrue(proof)
                    got = getattr(device, m).expected(label)
                    if m == "wakeup":   # one file has its own checksum from 5.4.292 on
                        main = "drivers/base/power/main.c"
                        same = got[0]["source_sha256"][main] == proof[0]["source_sha256"][main]
                        self.assertEqual(same, int(label.split(".")[2]) < 292, label)
                        got[0]["source_sha256"][main] = proof[0]["source_sha256"][main]
                    self.assertEqual(got, proof)
                for m in ("rpm", "rpm24", "wakeup"):
                    with self.assertRaises(Exception):
                        getattr(device, m).verify_result(label, {})
            with self.assertRaises(a.Blocked):
                device.rpm.expected("5.4.999")
            with tempfile.TemporaryDirectory() as tmp:
                other = Path(tmp) / "src/drivers/rpmsg/rpm-smd.c"
                other.parent.mkdir(parents=True)
                other.write_text("another driver\n")
                with self.assertRaisesRegex(Exception, "RPM source drift"):
                    device.rpm.apply(Path(tmp) / "src", "5.4.289", Path(tmp))
        finally:
            for (m, f), function in saved.items():
                setattr(getattr(device, m), f, function)


class NewLineageTests(unittest.TestCase):
    def test_a_new_or_changed_source_starts_the_weekly_build(self):
        import veux_upstream_news as news
        with tempfile.TemporaryDirectory() as tmp:
            for label, blob in (("5.4.1", "a"), ("5.4.2", "old")):
                (Path(tmp) / label).mkdir()
                (Path(tmp) / label / "overlay.json").write_text(json.dumps({"recipe_blob": blob}))
            recipes = {"5.4.1": {"blob": "a"}, "5.4.2": {"blob": "b"}, "5.4.3": {"blob": "c"}}
            current = {"lineages": {"5.4.1": {}, "5.4.2": {}}}
            self.assertEqual(news.waiting(current, recipes, Path(tmp)), ["5.4.2", "5.4.3"])
        self.assertEqual(news.decide("schedule", [], ["5.4.3"])[0], True)
        self.assertEqual(news.decide("schedule", [], [])[0], False)

    def test_every_fixed_list_names_the_whole_fleet(self):
        import veux_khush as khush
        labels = set(e.config()["lineages"])
        self.assertEqual(khush.KERNELS, labels)
        v4 = (e.REPO / ".github/workflows/veux-all-in-one-updater-v4.yml").read_text()
        images = (e.REPO / ".github/workflows/veux-boot-images.yml").read_text()
        readme = (e.REPO / "README.md").read_text()
        for label in labels:
            for variant in ("nofgp", "fgp"):
                self.assertEqual(v4.count(f"worker --variant {variant} --kernel {label} "), 1)
            self.assertIn(f"'{label}'", images)
            self.assertIn(label, readme)


if __name__ == "__main__":
    unittest.main()
