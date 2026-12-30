#!/usr/bin/env python3
"""Stock + custom ROM config gate: rules, exceptions, alignment and wiring."""
import json
import sys
import tempfile
import unittest
import zipfile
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

    def test_no_kernel_may_lose_cfi(self):
        data = encode(dict(self.values, CONFIG_CFI_CLANG="n", CONFIG_CFI_CLANG_SHADOW="n"))
        for kernel in e.config()["lineages"]:
            with self.subTest(kernel), self.assertRaises(e.Blocked):
                g.evaluate(kernel, data)

    def test_all_kernels_share_the_device_tested_vendor_source(self):
        for kernel, row in e.config()["lineages"].items():
            with self.subTest(kernel):
                recipe = (e.REPO / row["workflow"]).read_text()
                self.assertIn("dereference23/kernel_xiaomi_sm6375", recipe)
                self.assertNotIn("UEDestroyer", recipe)
                self.assertIn("clang-r416183b", recipe)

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

    def test_later_stable_options_are_only_excused_where_the_source_lacks_them(self):
        rows = json.loads((g.DATA / "exceptions.json").read_text())["exceptions"]
        for option, last in (("ARM64_ERRATUM_3194386", 280), ("PROC_MEM_ALWAYS_FORCE", 284)):
            for kernel in e.config()["lineages"]:
                excused = g.exception(kernel, "custom", "CONFIG_" + option, rows) is not None
                self.assertEqual(excused, int(kernel.split(".")[2]) <= last, (option, kernel))

    def test_changed_reference_data_is_refused(self):
        with mock.patch.object(g.hashlib, "sha256") as sha:
            sha.return_value.hexdigest.return_value = "0" * 64
            with self.assertRaises(e.Blocked):
                g.authenticate()


def ir_source(root, newer):
    folder = Path(root) / g.IR
    folder.mkdir(parents=True)
    old, led = '\t{ .compatible = "ir-spi" },\n', '\t{ .compatible = "ir-spi-led" },\n'
    if newer:
        (folder / "ir-spi.c").write_text('#define IR_SPI_DRIVER_NAME\t\t"ir-spi"\n' + led)
        (folder / "ir-spi-xiaomi.c").write_text(old.replace("ir-spi", "ir-spi-xiaomi"))
        (folder / "Makefile").write_text("obj-$(CONFIG_IR_SPI) += ir-spi.o ir-spi-xiaomi.o\n")
    else:
        (folder / "ir-spi.c").write_text(old)
        (folder / "Makefile").write_text("obj-$(CONFIG_IR_SPI) += ir-spi.o\n")
    return folder


def image_with_all_drivers(without=""):
    names = {n for b in g.BASES for n in (g.DATA / f"hardware-{b}.txt").read_text().split()} - {without}
    return b"\0" + b"".join(n.encode() + b"\0" for n in sorted(names))


class HardwareTests(unittest.TestCase):
    def test_a_missing_driver_is_named(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "Image"
            image.write_bytes(image_with_all_drivers())
            self.assertGreater(g.check_hardware("5.4.300", image)["stock"], 200)
            image.write_bytes(image_with_all_drivers("ir-spi-led"))
            with self.assertRaisesRegex(e.Blocked, "custom ROM hardware: ir-spi-led$"):
                g.check_hardware("5.4.300", image)

    def test_both_infrared_drivers_in_the_2024_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = ir_source(tmp, newer=False)
            g.add_ir_drivers(tmp)
            self.assertIn('"ir-spi" }', (folder / "ir-spi.c").read_text())
            self.assertIn("ir-spi.o ir-spi-led.o\n", (folder / "Makefile").read_text())
            self.assertIn('IR_SPI_DRIVER_NAME\t\t"ir-spi-led"', (folder / "ir-spi-led.c").read_text())

    def test_stock_name_goes_to_the_xiaomi_driver_in_newer_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = ir_source(tmp, newer=True)
            g.add_ir_drivers(tmp)
            self.assertIn('"ir-spi" }', (folder / "ir-spi-xiaomi.c").read_text())
            self.assertNotIn('"ir-spi"\n', (folder / "ir-spi.c").read_text())


class PackageTests(unittest.TestCase):
    def package(self, lock="13", device="veux"):
        with tempfile.TemporaryDirectory() as tmp:
            image, target = Path(tmp) / "Image", Path(tmp) / "k.zip"
            image.write_bytes(b"kernel")

            def frozen(*_):
                with zipfile.ZipFile(target, "w") as z:
                    z.writestr("Image", b"kernel")
                    z.writestr("anykernel.sh", f"a\ndevice.name1={device}\nsupported.versions={lock}\nb\n")
                return target
            result = {"kernel": "5.4.300"}
            g.open_versions(frozen)(image, {}, result, tmp, tmp)
            self.assertEqual(result["package_sha256"], e.digest(target))
            with zipfile.ZipFile(target) as z:
                return z.read("anykernel.sh").decode()

    def test_zip_accepts_both_models_and_android_13_to_17(self):
        self.assertEqual(self.package(), "a\ndevice.name1=veux\ndevice.name2=peux\nsupported.versions=13-17\nb\n")

    def test_changed_packager_is_noticed(self):
        with self.assertRaises(e.Blocked):
            self.package(lock="12")
        with self.assertRaises(e.Blocked):
            self.package(device="sweet")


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

            ir_source(work, newer=False)
            (work / "Image").write_bytes(image_with_all_drivers())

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
        g.verify_result("5.4.300", dict(result, android_versions="13-17", devices=["veux", "peux"]))
        with self.assertRaises(e.Blocked):   # a zip that is still locked to Android 13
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
