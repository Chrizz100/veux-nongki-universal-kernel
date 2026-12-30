#!/usr/bin/env python3
"""Has an upstream moved since the last build? A cheap check for the weekly scheduled full build.

Compares the commits recorded in CURRENT_BUILD.json (what was last built and promoted) with what the upstream
branches point to now. A manual start always builds; a scheduled start builds only when something moved. An
upstream that cannot be read counts as moved: building once too often is better than silently never building.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

COMPONENTS = ("resukisu", "susfs", "nomount")


def remote_commit(url, ref, attempts=3, pause=10.0, run=subprocess.run, sleep=time.sleep):
    for attempt in range(attempts):
        done = run(["git", "ls-remote", "--exit-code", url, ref], capture_output=True, text=True, timeout=90)
        if done.returncode == 0 and done.stdout.split():
            return done.stdout.split()[0]
        if attempt + 1 < attempts:
            sleep(pause)
    return None


def compare(targets, lookup):
    """One row per component: what was built, what upstream has now, whether that is a change."""
    rows = []
    for name in COMPONENTS:
        target = targets[name]
        now = lookup(target["url"], target["ref"])
        rows.append({"component": name, "built": target["commit"], "upstream": now,
                     "moved": now != target["commit"], "unreadable": now is None})
    return rows


def waiting(current, recipes, folder):
    """Lineages whose source was added or changed since the last full build."""
    result = []
    for label, recipe in recipes.items():
        overlay = folder / label / "overlay.json"
        if label not in current["lineages"] or not overlay.is_file() \
                or json.loads(overlay.read_text()).get("recipe_blob") != recipe["blob"]:
            result.append(label)
    return result


def decide(event, rows, new_sources=()):
    if event != "schedule":
        return True, "started by hand: always builds"
    moved = [row["component"] for row in rows if row["moved"]]
    if moved:
        return True, "moved since the last build: " + ", ".join(moved)
    if new_sources:
        return True, "new kernel source, not built yet: " + ", ".join(new_sources)
    return False, "no upstream moved since the last build: nothing to build this week"


def summary(rows, build, reason):
    lines = [f"**Weekly build: {'yes' if build else 'no'}** - {reason}", "",
             "|Upstream|Built|Now|", "|-|-|-|"]
    for row in rows:
        now = row["upstream"][:10] if row["upstream"] else "unreadable"
        lines.append(f"|{row['component']}|`{row['built'][:10]}`|`{now}`|")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--current-build", type=Path, default=Path("common/contracts/CURRENT_BUILD.json"))
    parser.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME", "workflow_dispatch"))
    args = parser.parse_args(argv)
    current = json.loads(args.current_build.read_text())
    rows = compare(current["targets"], remote_commit)
    repo = Path(__file__).resolve().parents[2]
    recipes = json.loads((repo / "common/update/source-recipes.json").read_text())["lineages"]
    build, reason = decide(args.event, rows, waiting(current, recipes, repo / "common/update/current"))
    text = summary(rows, build, reason)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            out.write(text)
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            out.write(f"build={'true' if build else 'false'}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
