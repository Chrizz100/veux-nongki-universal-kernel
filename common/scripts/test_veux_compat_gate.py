#!/usr/bin/env python3
"""Stock + custom ROM config gate: rules, exceptions, alignment and wiring."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import veux_compat_gate as g  # noqa: E402
import veux_update_engine as e  # noqa: E402


def fitting():
    """The device-tested config plus everything the rules ask for."""
    values = g.options((g.DIAG / "diag09-actual.config").read_bytes())
    for _ in range(3):   # conditional rules can switch on further rules
        text = "".join(f"{k}={v}\n" for k, v in values.items()).encode()
        for _, unmet in g.differences("5.4.300", text).values():
            for key, want in unmet:
                values[key] = f'"{want}"' if "," in want and not want.startswith('"') else want
    return values


def encode(values):
    return "".join(f"{k}={v}\n" for k, v in values.items()).encode()


class GateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.values = fitting()

    def test_a_fitting_config_passes_both_bases(self):
        report = g.evaluate("5.4.300", encode(self.values))
        self.assertEqual(report["bases"], {"stock": "PASS", "custom": "PASS"})
        self.assertEqual(set(report["gates"]), set(g.GATES))
        self.assertFalse(report["device"])

    def test_each_base_catches_a_lost_option(self):
        for key, gate in (("CONFIG_USERFAULTFD", "google_s"), ("CONFIG_NET_ACT_BPF", "custom"),
                          ("CONFIG_AUDIT", "google_r"), ("CONFIG_ANDROID_BINDERFS", "stock_rom"),
                          ("CONFIG_IKCONFIG", "stock_tested")):
            with self.subTest(key), self.assertRaises(e.Blocked) as stop:
                g.evaluate("5.4.300", encode(dict(self.values, **{key: "n"})))
            self.assertIn(f"{gate}: {key} is n", str(stop.exception))

    def test_cfi_is_open_only_for_the_uedestroyer_kernels(self):
        data = encode(dict(self.values, CONFIG_CFI_CLANG="n", CONFIG_CFI_CLANG_SHADOW="n"))
        self.assertEqual(g.evaluate("5.4.293", data)["bases"], {"stock": "OPEN", "custom": "PASS"})
        with self.assertRaises(e.Blocked):
            g.evaluate("5.4.302", data)

    def test_modules_are_refused(self):
        with self.assertRaises(e.Blocked):
            g.evaluate("5.4.300", encode(dict(self.values, CONFIG_NEW_DRIVER="m")))

    def test_page_size_and_binder_devices_have_to_match(self):
        with self.assertRaises(e.Blocked):
            g.evaluate("5.4.300", encode(dict(self.values, CONFIG_ANDROID_BINDER_DEVICES='"binder"')))

    def test_every_exception_has_a_reason_and_is_not_a_catch_all(self):
        for row in json.loads((g.DATA / "exceptions.json").read_text())["exceptions"]:
            self.assertIn(row["status"], ("accepted", "open"))
            self.assertGreater(len(row["reason"]), 20)
            self.assertTrue(set(row["gates"]) <= set(g.GATES))
            self.assertIsNone(g.exception("5.4.274", row["gates"][0], "CONFIG_KSU", [row]))

    def test_changed_reference_data_is_refused(self):
        with mock.patch.object(g.hashlib, "sha256") as sha:
            sha.return_value.hexdigest.return_value = "0" * 64
            with self.assertRaises(e.Blocked):
                g.authenticate()


class HookTests(unittest.TestCase):
    def compile(self, config, change_later=False):
        """Run the wrapped compile with a fake engine; returns (calls, result)."""
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "build").mkdir()
            (work / "build/.config").write_bytes(config)
            (work / "kernel/sched").mkdir(parents=True)
            (work / "kernel/sched/debug.c").write_text("int x;\n")

            def fake_run(argv, *args, **kwargs):
                calls.append(([str(x) for x in argv], kwargs.get("log")))

            def engine(label, state, targets, w, jobs):
                e.run(["make", "olddefconfig"], env={}, log=w / "configure.log")
                if change_later:
                    (w / "build/.config").write_bytes(config + b"CONFIG_X=y\n")
                e.run(["make", "Image"], env={}, log=w / "compile.log")
                return w / "Image", {}
            with mock.patch.object(e, "run", fake_run):
                _, result = g.compile_checked(engine)("5.4.300", {"source": tmp}, {}, work, 2)
                self.assertIs(e.run, fake_run)
        return calls, result

    def test_aligns_after_olddefconfig_and_before_the_compile(self):
        calls, result = self.compile(encode(fitting()))
        self.assertEqual([c[0][0].split("/")[-1] for c in calls], ["make", "config", "make", "make"])
        align = calls[1][0]
        self.assertIn("USERFAULTFD", align)
        self.assertIn("CFI_CLANG", align)
        self.assertEqual(calls[2][0], ["make", "olddefconfig"])
        self.assertEqual(result["compat_gate"]["bases"]["stock"], "PASS")
        g.verify_result("5.4.300", result)

    def test_config_that_changes_during_the_build_is_refused(self):
        with self.assertRaises(e.Blocked):
            self.compile(encode(fitting()), change_later=True)

    def test_sched_debug_correction_is_the_one_of_the_tested_274(self):
        patch = (g.DIAG / "sched-debug-pm.patch").read_text()
        for sign, line in zip("-+", g.SCHED_DEBUG_FIX):
            self.assertIn(f"\n{sign}{line}\n", patch)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "kernel/sched/debug.c"
            path.parent.mkdir(parents=True)
            path.write_text(g.SCHED_DEBUG_FIX[0] + "\n")
            self.assertTrue(g.fix_sched_debug(tmp))
            self.assertEqual(path.read_text(), g.SCHED_DEBUG_FIX[1] + "\n")
            self.assertFalse(g.fix_sched_debug(tmp))

    def test_cfi_is_only_requested_with_lto(self):
        self.assertNotIn("CFI_CLANG", g.align_argv("/s", "/c", {"CONFIG_LTO_CLANG": "n"}))

    def test_promotion_needs_the_gate_result(self):
        for bad in ({}, {"compat_gate": None}, {"compat_gate": {"kernel": "5.4.300", "gates": {}, "bases": {}}}):
            with self.assertRaises(e.Blocked):
                g.verify_result("5.4.300", bad)


if __name__ == "__main__":
    unittest.main()
