#!/usr/bin/env python3
"""Rules of the emulator start: what counts as booted, and that nothing slips through."""
import struct, sys, unittest

sys.dont_write_bytecode = True
import veux_emulator_boot as m
import veux_update_engine as e


def system_rows():
    return ["[ 1.0] <6> Linux", *(f"[ 2.0] <5> VEUXTEST PASS {t}" for t in sorted(m.TESTS)),
            "[ 3.0] <5> VEUXTEST INFO bakasu=35354 uapi=7", "[ 3.1] <5> VEUXTEST INFO susfs=v2.4.0", "[ 3.2] <5> VEUXTEST INFO khush_ver=0.2-beta.4", "[ 9.0] <5> VEUXTEST END"]


class EmulatorTests(unittest.TestCase):
    def test_good_start(self):
        faults, info, passed = m.judge_system(system_rows(), "35354", "2.4.0")
        self.assertEqual((faults, info["uapi"], set(passed)), ([], "7", m.TESTS))

    def test_every_problem_is_a_fault(self):
        good = system_rows()
        cases = [good[:-1], good[:3] + good[4:], good + ["[ 9.1] <0> Kernel panic - not syncing: x"],
                 good + ["[ 9.1] <4> WARNING: CPU: 1 PID: 1 at x"], good + ["[ 9.1] <2> CFI failure (target: x)"], [],
                 [r.replace("PASS memory", "FAIL memory: x") if r.endswith("PASS memory") else r for r in good]]
        for rows in cases:
            with self.subTest(len(rows)):
                self.assertTrue(m.judge_system(rows, "35354", "2.4.0")[0])
        self.assertTrue(m.judge_system(good, "35355", "2.4.0")[0])
        self.assertTrue(m.judge_system(good, "35354", "2.3.0")[0])
        self.assertTrue(m.judge_system(good, "35354", "2.4.0", "0.2-tests.2")[0])
        self.assertEqual(m.judge_system(good, "35354", "2.4.0", "0.2-beta.4")[0], [])

    def test_stock_init_has_to_get_through_all_steps(self):
        rows = [f"[ 1.0] <6> init: {s}" for s in m.STOCK_STEPS]
        self.assertEqual(m.judge_stock(rows), [])
        for i in range(len(rows)):
            self.assertTrue(m.judge_stock(rows[:i] + rows[i + 1:]))

    def test_messages_are_read_from_memory(self):
        def record(stamp, text):
            body = text + b"\0" * (-len(text) % 4)
            return struct.pack("<QHHHBB", stamp, 16 + len(body), len(text), 0, 0, 6 << 5) + body
        ram = b"\x55" * 4096 + b"Booting Linux on physical CPU %d" + b"\x55" * 100
        ram += b"\0" * (-len(ram) % 8) + record(0, b"Booting Linux on physical CPU 0x0") + record(1500000000, b"second") + b"\0" * 64
        self.assertEqual(m.read_messages(ram), ["[   0.000000] <6> Booting Linux on physical CPU 0x0", "[   1.500000] <6> second"])

    def test_script_and_rules_name_the_same_tests(self):
        script = (m.DATA / "init.sh").read_text()
        for name in m.TESTS:
            self.assertTrue(name in script or name.split("_", 1)[1] in script, name)

    def test_promotion_needs_the_start_of_this_very_image(self):
        report = {"status": "PASS", "kernel": "5.4.300", "boot_sha256": "a", "tests": sorted(m.TESTS)}
        m.verify_result("5.4.300", {"emulator": report, "static_boot_sha256": "a"})
        for bad in ({}, {"emulator": report, "static_boot_sha256": "b"},
                    {"emulator": dict(report, tests=["memory"]), "static_boot_sha256": "a"}):
            with self.assertRaises(e.Blocked):
                m.verify_result("5.4.300", bad)


if __name__ == "__main__":
    unittest.main()
