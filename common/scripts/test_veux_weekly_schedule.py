import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import veux_readme_labels as labels
import veux_upstream_news as news

ROOT = Path(__file__).resolve().parents[2]
V4 = (ROOT / ".github/workflows/veux-all-in-one-updater-v4.yml").read_text()
BOT = (ROOT / ".github/workflows/VEUX_V4_Daily_Upstream_Candidate_R4.yml").read_text()
KHUSH = (ROOT / ".github/workflows/KHUSH_AUTO_TRACKER.yml").read_text()


def targets(**moved):
    base = {"resukisu": {"url": "https://x/r.git", "ref": "refs/heads/main", "commit": "a" * 40},
            "susfs": {"url": "https://x/s.git", "ref": "refs/heads/gki", "commit": "b" * 40},
            "nomount": {"url": "https://x/n.git", "ref": "refs/heads/master", "commit": "c" * 40}}
    return base


def current_build(status="compile-package-static-validated"):
    return {"status": status,
            "lineages": {k: {} for k in ("5.4.302", "5.4.274", "5.4.292")},
            "targets": {"resukisu": {"version": 35203, "uapi": 5, "commit": "8770c7e324a22895703c4916b8a16520e0b81c79"},
                        "susfs": {"version": "2.3.0"}, "nomount": {"version": 20}}}


class UpstreamNewsTests(unittest.TestCase):
    def rows(self, now):
        t = targets()
        return news.compare(t, lambda url, ref: now.get(url))

    def test_nothing_moved_means_no_weekly_build(self):
        rows = self.rows({"https://x/r.git": "a" * 40, "https://x/s.git": "b" * 40, "https://x/n.git": "c" * 40})
        self.assertEqual(news.decide("schedule", rows)[0], False)

    def test_one_moved_upstream_builds_and_is_named(self):
        rows = self.rows({"https://x/r.git": "d" * 40, "https://x/s.git": "b" * 40, "https://x/n.git": "c" * 40})
        build, reason = news.decide("schedule", rows)
        self.assertTrue(build)
        self.assertIn("resukisu", reason)
        self.assertNotIn("susfs", reason)

    def test_an_unreadable_upstream_counts_as_moved(self):
        rows = self.rows({"https://x/r.git": "a" * 40, "https://x/s.git": "b" * 40})
        self.assertTrue(rows[2]["unreadable"])
        self.assertTrue(news.decide("schedule", rows)[0])

    def test_a_manual_start_always_builds(self):
        rows = self.rows({"https://x/r.git": "a" * 40, "https://x/s.git": "b" * 40, "https://x/n.git": "c" * 40})
        self.assertTrue(news.decide("workflow_dispatch", rows)[0])

    def test_summary_names_every_upstream(self):
        rows = self.rows({"https://x/r.git": "d" * 40})
        text = news.summary(rows, True, "moved")
        for name in ("resukisu", "susfs", "nomount", "unreadable"):
            self.assertIn(name, text)

    def test_remote_commit_retries_and_gives_up(self):
        results = [mock.Mock(returncode=128, stdout=""), mock.Mock(returncode=0, stdout="e" * 40 + "\trefs/heads/main\n")]
        sleeps = []
        got = news.remote_commit("u", "r", run=lambda *a, **k: results.pop(0), sleep=sleeps.append, pause=7)
        self.assertEqual((got, sleeps), ("e" * 40, [7]))
        bad = mock.Mock(returncode=128, stdout="")
        self.assertIsNone(news.remote_commit("u", "r", attempts=2, run=lambda *a, **k: bad, sleep=lambda s: None))


class ReadmeLabelTests(unittest.TestCase):
    README = ("intro\n<!-- veux:auto platform -->\nold\n<!-- /veux:auto -->\nmiddle\n"
              "<!-- veux:auto table -->\nold\n<!-- /veux:auto -->\nmid2\n<!-- veux:auto checks -->\nold\n<!-- /veux:auto -->\nend\n")

    def test_only_the_marked_regions_change(self):
        out = labels.render(self.README, current_build(), {})
        self.assertTrue(out.startswith("intro\n") and out.endswith("end\n"))
        self.assertIn("\nmiddle\n", out)
        self.assertIn("\nmid2\n", out)
        self.assertIn("* **BakaSU:** **35203** / `8770c7e3`", out)
        self.assertIn("* UAPI 5 checks", out)
        self.assertNotIn("old", out)

    def test_a_new_build_is_static_even_when_the_old_one_passed_on_a_device(self):
        validated = {"5.4.274": {"resukisu": 35157, "uapi": 4, "susfs": "2.3.0"}}
        self.assertEqual(labels.label("5.4.274", current_build(), validated), "STATIC BOOT PASS")

    def test_device_pass_needs_exactly_the_validated_versions(self):
        validated = {"5.4.274": {"resukisu": 35203, "uapi": 5, "susfs": "2.3.0"}}
        self.assertEqual(labels.label("5.4.274", current_build(), validated), "DEVICE PASS")
        self.assertEqual(labels.label("5.4.292", current_build(), validated), "STATIC BOOT PASS")

    def test_device_pass_names_its_scope_and_ends_with_the_other_components(self):
        row = {"resukisu": 35203, "uapi": 5, "susfs": "2.3.0", "scope": "fgetPriority, stock"}
        self.assertEqual(labels.label("5.4.274", current_build(), {"5.4.274": row}), "DEVICE PASS (fgetPriority, stock)")
        for other in ({"nomount": "x"}, {"khush": "x"}):
            self.assertEqual(labels.label("5.4.274", current_build(), {"5.4.274": dict(row, **other)}), "STATIC BOOT PASS")

    def test_an_unvalidated_build_status_is_not_called_a_pass(self):
        self.assertEqual(labels.label("5.4.274", current_build("compile-only"), {}), "NOT VALIDATED")

    def test_table_lists_kernels_in_version_order(self):
        rows = re.findall(r"\*\*(5\.4\.\d+)\*\*", labels.table(current_build(), {}))
        self.assertEqual(rows, ["5.4.274", "5.4.292", "5.4.302"])

    def test_rendering_twice_changes_nothing(self):
        once = labels.render(self.README, current_build(), {})
        self.assertEqual(labels.render(once, current_build(), {}), once)

    def test_a_readme_without_the_regions_is_refused(self):
        with self.assertRaises(ValueError):
            labels.render("# nothing marked\n", current_build(), {})
        with self.assertRaises(ValueError):
            labels.render(self.README.replace("table", "tabel"), current_build(), {})

    def test_the_real_readme_matches_the_real_current_build(self):
        readme = (ROOT / "README.md").read_text()
        current = json.loads((ROOT / "common/contracts/CURRENT_BUILD.json").read_text())
        validated = json.loads((ROOT / "common/contracts/DEVICE_VALIDATED.json").read_text())
        self.assertEqual(labels.render(readme, current, validated), readme)

    def test_cli_writes_once_then_reports_current(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "README.md").write_text(self.README)
            (tmp / "cb.json").write_text(json.dumps(current_build()))
            argv = ["--readme", str(tmp / "README.md"), "--current-build", str(tmp / "cb.json"),
                    "--validated", str(tmp / "none.json")]
            self.assertEqual(labels.main(argv), 0)
            first = (tmp / "README.md").read_text()
            self.assertIn("35203", first)
            self.assertEqual(labels.main(argv), 0)
            self.assertEqual((tmp / "README.md").read_text(), first)


class WorkflowWiringTests(unittest.TestCase):
    def test_the_full_build_is_scheduled_once_a_week_at_night(self):
        crons = re.findall(r"- cron: '([^']+)'", V4)
        self.assertEqual(len(crons), 1)
        minute, hour, dom, month, dow = crons[0].split()
        self.assertEqual((dom, month, dow), ("*", "*", "0"))
        self.assertTrue(0 <= int(hour) <= 3 and minute not in ("0", "30"))

    def test_the_build_job_waits_for_the_news_check(self):
        self.assertIn("    needs: news\n    if: needs.news.outputs.build == 'true'\n", V4)
        self.assertIn("python3 common/scripts/veux_upstream_news.py", V4)

    def test_labels_are_updated_after_the_promotion_and_before_failure_reporting(self):
        promote = V4.index("veux_auto_follow.py promote")
        labels_step = V4.index("veux_readme_labels.py")
        self.assertLess(promote, labels_step)
        self.assertLess(labels_step, V4.index("- name: Show what failed"))

    def test_the_daily_bot_and_the_full_build_share_one_lock(self):
        group = re.compile(r"concurrency:\n(?:  #.*\n)?  group: (\S+)\n  cancel-in-progress: (\w+)")
        self.assertEqual(group.search(V4).groups(), group.search(BOT).groups())
        self.assertEqual(group.search(BOT).group(2), "false")

    def test_the_khush_tracker_shares_the_same_lock(self):
        # KHush commits to main and feeds the V4 device release; it once blocked a V4 promotion.
        group = re.compile(r"concurrency:\n(?:  #.*\n)?  group: (\S+)\n  cancel-in-progress: (\w+)")
        self.assertEqual(group.search(KHUSH).groups(), group.search(V4).groups())

    def test_the_bot_still_runs_daily(self):
        self.assertEqual(len(re.findall(r"cron: '[^']+'", BOT)), 1)
        self.assertRegex(BOT, r"cron: '\d+ \d+ \* \* \*'")


    def test_daily_bot_does_not_pin_a_single_uapi(self):
        # The bot once blocked itself the day the updater promoted UAPI 6.
        self.assertNotIn("== 5", BOT)
        self.assertNotIn("!= 5", BOT)
        self.assertNotIn("UAPI5", BOT)
        self.assertIn("integrated_commit", BOT)


    def test_daily_bot_leaves_kernel_integration_to_the_weekly_build(self):
        self.assertIn("SOURCE_PREFLIGHT = False", BOT)
        self.assertIn("if SOURCE_PREFLIGHT and report['component_gate']:", BOT)


if __name__ == "__main__":
    unittest.main()
