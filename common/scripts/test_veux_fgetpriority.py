#!/usr/bin/env python3
"""fgetpriority as the "fgp" variant of every V4 kernel: payload, source, build and wiring."""
import json
import re
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import veux_auto_follow as a  # noqa: E402
import veux_compat_gate as gate  # noqa: E402
import veux_emulator_boot as emulator
import veux_fgetpriority as fgp  # noqa: E402
import veux_release as release  # noqa: E402
import veux_update_engine as e  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
V4 = (ROOT / ".github/workflows/veux-all-in-one-updater-v4.yml").read_text()
KERNELS = ["5.4.274", "5.4.292", "5.4.293", "5.4.300", "5.4.301", "5.4.302"]


def khush_tree(root):
    """A source tree as KHush leaves it: the two anchors fgetpriority hooks behind."""
    (root / "drivers").mkdir(parents=True)
    (root / "drivers/Kconfig").write_text(
        'menu "Device Drivers"\nsource "drivers/android/Kconfig"\nsource "drivers/khush/Kconfig"\nendmenu\n')
    (root / "drivers/Makefile").write_text(
        "obj-$(CONFIG_ANDROID)\t\t+= android/\nobj-$(CONFIG_KHUSH)\t\t+= khush/\n")
    return root


class PayloadTests(unittest.TestCase):
    def test_payload_is_complete_and_pinned(self):
        fgp.verify_payload()
        self.assertRegex(fgp.pin(), r"^[0-9a-f]{40}$")
        self.assertEqual(fgp.short(), fgp.pin()[:7])

    def test_upstream_kconfig_is_a_module_that_we_turn_into_built_in(self):
        text = (e.REPO / fgp.PAYLOAD / "Kconfig").read_text()
        self.assertEqual(text.count(fgp.KCONFIG_DEFAULT[0]), 1)


class SourceTests(unittest.TestCase):
    def test_fgp_puts_the_driver_in_behind_khush_and_builds_it_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, work = khush_tree(Path(tmp) / "src"), Path(tmp) / "work"
            work.mkdir()
            proof = fgp.apply(src, "5.4.292", work, "fgp")
            self.assertEqual(proof, {"id": "fgetpriority-builtin", "rev": fgp.pin(),
                                     "kernel": "5.4.292", "variant": "fgp"})
            self.assertIn('source "drivers/khush/Kconfig"\nsource "drivers/fgetpriority/Kconfig"',
                          (src / "drivers/Kconfig").read_text())
            self.assertIn("obj-$(CONFIG_FGETPRIORITY)\t+= fgetpriority/", (src / "drivers/Makefile").read_text())
            self.assertIn("\tdefault y\n", (src / "drivers/fgetpriority/Kconfig").read_text())
            self.assertTrue((src / "drivers/fgetpriority/main.c").is_file())
            self.assertEqual(json.loads((work / "FGETPRIORITY.json").read_text()), proof)
            fgp.verify_source(src, "5.4.292", "fgp", proof)

    def test_nofgp_leaves_the_tree_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = khush_tree(Path(tmp) / "src")
            before = (src / "drivers/Kconfig").read_text()
            proof = fgp.apply(src, "5.4.274", tmp, "nofgp")
            self.assertEqual(proof["id"], "fgetpriority-absent")
            self.assertEqual((src / "drivers/Kconfig").read_text(), before)
            self.assertFalse((src / "drivers/fgetpriority").exists())

    def test_without_the_khush_anchor_the_build_stops(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = khush_tree(Path(tmp) / "src")
            (src / "drivers/Kconfig").write_text('source "drivers/android/Kconfig"\nendmenu\n')
            with self.assertRaises(e.Blocked):
                fgp.apply(src, "5.4.274", tmp, "fgp")

    def test_unknown_variant_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(e.Blocked):
                fgp.apply(khush_tree(Path(tmp) / "src"), "5.4.274", tmp, "maybe")


class BuildTests(unittest.TestCase):
    def build(self, tmp, config, image, log):
        work = Path(tmp)
        (work / "build/drivers/fgetpriority").mkdir(parents=True)
        (work / "build/.config").write_text(config)
        (work / "build/drivers/fgetpriority/built-in.a").write_bytes(b"!<arch>\n")
        (work / "compile.log").write_text(log)
        (work / "Image").write_bytes(image)
        return work, work / "Image"

    def test_fgp_needs_config_objects_and_image_marker(self):
        log = ("/w/src/drivers/fgetpriority/main.c:10:2: warning: x\n" * 7 +
               "/w/src/fs/namei.c:5:1: warning: y\n" * 2)
        with tempfile.TemporaryDirectory() as tmp:
            work, image = self.build(tmp, "CONFIG_FGETPRIORITY=y\n", b"x" + fgp.IMAGE_MARKER, log)
            got = fgp.verify_build("5.4.274", "fgp", work, image, limit=2)
            self.assertEqual(got["config"], "y")
            self.assertEqual(got["warnings"], 7)
            with self.assertRaises(e.Blocked):   # 2 warnings elsewhere, limit 1
                fgp.verify_build("5.4.274", "fgp", work, image, limit=1)

    def test_fgp_without_marker_or_as_module_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            work, image = self.build(tmp, "CONFIG_FGETPRIORITY=y\n", b"no marker", "")
            with self.assertRaises(e.Blocked):
                fgp.verify_build("5.4.274", "fgp", work, image, limit=0)
        with tempfile.TemporaryDirectory() as tmp:
            work, image = self.build(tmp, "CONFIG_FGETPRIORITY=m\n", fgp.IMAGE_MARKER, "")
            with self.assertRaises(e.Blocked):
                fgp.verify_build("5.4.274", "fgp", work, image, limit=0)

    def test_nofgp_must_not_contain_fgetpriority(self):
        with tempfile.TemporaryDirectory() as tmp:
            work, image = self.build(tmp, "# CONFIG_FGETPRIORITY is not set\n", b"clean", "")
            self.assertEqual(fgp.verify_build("5.4.274", "nofgp", work, image, 0)["config"], "absent")
        with tempfile.TemporaryDirectory() as tmp:
            work, image = self.build(tmp, "", fgp.IMAGE_MARKER, "")
            with self.assertRaises(e.Blocked):
                fgp.verify_build("5.4.274", "nofgp", work, image, 0)

    def test_result_proof(self):
        row = {"fgetpriority": {"source": fgp.expected("5.4.300", "nofgp"), "build": {"config": "absent"}}}
        fgp.verify_result("5.4.300", "nofgp", row)
        with self.assertRaises(e.Blocked):
            fgp.verify_result("5.4.300", "fgp", row)
        with self.assertRaises(e.Blocked):
            fgp.verify_result("5.4.300", "nofgp", {})


class NamingTests(unittest.TestCase):
    COMPONENTS = {"resukisu": {"version": "35351"}, "susfs": {"version": "2.4.0"}, "nomount": {"version": "24"}}

    def test_both_variants_carry_every_component_version(self):
        kh = a.khush_version()
        self.assertEqual(a.release_name("5.4.274", self.COMPONENTS, "nofgp"),
                         f"VEUX_5.4.274-BakaSU35351-SUSFS2.4.0-NoMount24-KHush{kh}-Nofgetpriority")
        self.assertEqual(a.release_name("5.4.274", self.COMPONENTS, "fgp"),
                         f"VEUX_5.4.274-BakaSU35351-SUSFS2.4.0-NoMount24-KHush{kh}-fgetPriority{fgp.short()}")

    def test_unsafe_versions_are_refused(self):
        bad = dict(self.COMPONENTS, nomount={"version": "../x"})
        with self.assertRaises(e.Blocked):
            a.release_name("5.4.274", bad, "fgp")


class WiringTests(unittest.TestCase):
    def test_take_variant(self):
        self.assertEqual(a.take_variant(["--kernel", "5.4.274", "--variant", "fgp", "--jobs", "4"]),
                         ("fgp", ["--kernel", "5.4.274", "--jobs", "4"]))
        self.assertEqual(a.take_variant(["--kernel", "5.4.274"]), ("nofgp", ["--kernel", "5.4.274"]))

    def test_install_variant_applies_checks_and_records(self):
        calls = []

        def fake_compile(label, state, targets, work, jobs):
            calls.append(label)
            return Path(work) / "Image", {"kernel": label}
        device = types.SimpleNamespace(compat=types.SimpleNamespace(compile_kernel=fake_compile))
        saved = release.identity, e.config, release.replay_current, e.package_kernel, e.static_boot
        try:
            with mock.patch.object(gate, "compile_checked", side_effect=lambda f: f) as checked, \
                    mock.patch.object(fgp, "apply", return_value={"p": 1}) as apply, \
                    mock.patch.object(fgp, "verify_source") as verify_source, \
                    mock.patch.object(fgp, "verify_build", return_value={"config": "y"}) as verify_build:
                a.install_variant(device, "fgp")
                limit = saved[1]()["lineages"]["5.4.292"]["warning_limit"]
                self.assertEqual(e.config()["lineages"]["5.4.292"]["warning_limit"], limit + fgp.WARNING_ALLOWANCE)
                image, result = device.compat.compile_kernel("5.4.292", {"source": "/s"}, {}, "/w", 2)
            self.assertEqual(calls, ["5.4.292"])
            checked.assert_called_once_with(fake_compile)
            apply.assert_called_once_with(Path("/s"), "5.4.292", "/w", "fgp")
            verify_source.assert_called_once()
            self.assertEqual(verify_build.call_args.args[-1], limit)   # exact limit outside fgetpriority
            self.assertEqual(result["fgetpriority"], {"source": {"p": 1}, "build": {"config": "y"}})
            self.assertEqual(result["variant"], "fgp")
            self.assertTrue(release.identity("5.4.274", NamingTests.COMPONENTS).endswith("-fgetPriority" + fgp.short()))
            self.assertFalse(release.replay_current("/s", "5.4.292", {}))   # always fresh integration
        finally:
            release.identity, e.config, release.replay_current, e.package_kernel, e.static_boot = saved

    def test_promotion_accepts_only_nofgp_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle, artifacts = Path(tmp) / "b", Path(tmp) / "a"
            bundle.mkdir()
            (bundle / "targets.json").write_text(json.dumps({"lineages": ["5.4.274"]}))
            (artifacts / "5.4.274").mkdir(parents=True)
            good = {"variant": "nofgp", "fgetpriority": {"source": fgp.expected("5.4.274", "nofgp"),
                                                         "build": {"config": "absent"}},
                    "compat_gate": {"kernel": "5.4.274", "gates": dict.fromkeys(gate.GATES, {}),
                                    "bases": {"stock": "PASS", "custom": "PASS"},
                                    "hardware": {"stock": 1, "custom": 1}},
                    "android_versions": gate.ANDROID_VERSIONS, "devices": gate.DEVICES, "static_boot_sha256": "x",
                    "emulator": {"status": "PASS", "kernel": "5.4.274", "boot_sha256": "x",
                                 "tests": sorted(emulator.TESTS)}}
            device = types.SimpleNamespace(verify_results=lambda args: None)
            a.install_promotion_check(device)
            args = types.SimpleNamespace(bundle=bundle, artifacts=artifacts)
            (artifacts / "5.4.274/RESULT.json").write_text(json.dumps(good))
            device.verify_results(args)
            (artifacts / "5.4.274/RESULT.json").write_text(json.dumps(dict(good, variant="fgp")))
            with self.assertRaises(e.Blocked):
                device.verify_results(args)
            for missing in ("compat_gate", "emulator"):
                (artifacts / "5.4.274/RESULT.json").write_text(json.dumps(dict(good, **{missing: None})))
                with self.assertRaises(e.Blocked):
                    device.verify_results(args)

    def test_same_upstreams_guard(self):
        current = json.loads((e.REPO / "common/contracts/CURRENT_BUILD.json").read_text())["targets"]
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "targets.json").write_text(json.dumps({"components": current}))
            fgp.same_upstreams(tmp)
            # Real case 2026-12-27: promoted record says ahead=2 from the old base, the fresh resolve
            # measures from the promoted commit. Same upstreams, so the fgp variants must still build.
            fresh = json.loads(json.dumps(current))
            for row in fresh.values():
                row.update(base=row["commit"], integrated_commit=row["commit"], ahead=0, kernel_paths_changed=[])
            (Path(tmp) / "targets.json").write_text(json.dumps({"components": fresh}))
            fgp.same_upstreams(tmp)
            moved = json.loads(json.dumps(current))
            moved["resukisu"]["commit"] = "0" * 40
            (Path(tmp) / "targets.json").write_text(json.dumps({"components": moved}))
            with self.assertRaises(e.Blocked):
                fgp.same_upstreams(tmp)


class WorkflowTests(unittest.TestCase):
    def job(self, name):
        start = V4.index(f"\n  {name}:\n")
        nxt = re.search(r"\n  [a-z]+:\n", V4[start + 1:])
        return V4[start: start + 1 + nxt.start()] if nxt else V4[start:]

    def test_update_job_builds_and_promotes_nofgp(self):
        job = self.job("update")
        for k in KERNELS:
            self.assertEqual(job.count(f"worker --variant nofgp --kernel {k} "), 1, k)
        self.assertNotIn("--variant fgp", job)
        self.assertEqual(job.count("veux_auto_follow.py promote"), 1)
        self.assertIn("test_veux_fgetpriority.py", job)

    def test_variants_job_builds_fgp_after_the_promotion_and_promotes_nothing(self):
        job = self.job("variants")
        self.assertIn("    needs: update\n", job)
        self.assertIn("      contents: read\n", job)
        self.assertIn("        ref: main\n", job)
        self.assertNotIn("promote", job.replace("promoted", ""))
        guard = job.index("same-upstreams")
        for k in KERNELS:
            at = job.index(f"worker --variant fgp --kernel {k} ")
            self.assertLess(guard, at)
            self.assertIn(f'--overlays "$RUNNER_TEMP/veux-overlays-fgp"', job[at: at + 400])
            self.assertIn(f"steps.fgp_{k.replace('.', '_')}.outputs.artifact_name", job)



class LabelTests(unittest.TestCase):
    def test_readme_shows_khush_and_both_variants(self):
        import veux_readme_labels as labels
        current = json.loads((e.REPO / "common/contracts/CURRENT_BUILD.json").read_text())
        table = labels.table(current, {})
        self.assertIn("|KHush|Variants|", table)
        self.assertIn(f"fgetPriority `{fgp.short()}` / Nofgetpriority", table)
        rev = {f["rev"] for r in current["lineages"].values() for f in r["khush_fixes"]}.pop()
        self.assertIn(f"`{rev[:8]}`", labels.khush_text(current))


if __name__ == "__main__":
    unittest.main()
