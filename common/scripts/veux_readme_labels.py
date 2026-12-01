#!/usr/bin/env python3
"""Keep the version labels of README.md in step with the last promoted build.

Only the three regions between `<!-- veux:auto NAME -->` and `<!-- /veux:auto -->` are written; everything else
in the README is the author's own text. The labels come from common/contracts/CURRENT_BUILD.json.

A kernel is labelled DEVICE PASS only when DEVICE_VALIDATED.json (kept by hand after a real flash and boot)
lists exactly the ReSukiSU, UAPI and SUSFS versions of the current build for it. Every other built kernel is
STATIC BOOT PASS: a new build is not a device-tested build, whatever its predecessor was.
"""
import argparse
import json
import re
import sys
from pathlib import Path

REGION = re.compile(r"(<!-- veux:auto (?P<name>[a-z-]+) -->\n)(?P<body>.*?)(<!-- /veux:auto -->)", re.S)
REGIONS = ("platform", "table", "checks")
STATIC_OK = "compile-package-static-validated"


def components(current):
    targets = current["targets"]
    return {"resukisu": targets["resukisu"], "susfs": targets["susfs"], "nomount": targets["nomount"]}


def label(kernel, current, validated):
    if current.get("status") != STATIC_OK:
        return "NOT VALIDATED"
    c = components(current)
    want = validated.get(kernel)
    if want and (want.get("resukisu"), want.get("uapi"), want.get("susfs")) == (
            c["resukisu"]["version"], c["resukisu"]["uapi"], c["susfs"]["version"]):
        return "DEVICE PASS"
    return "STATIC BOOT PASS"


def resukisu_text(c):
    return f"{c['resukisu']['version']} / `{c['resukisu']['commit'][:8]}`"


def platform(current):
    c = components(current)
    return (f"* **ReSukiSU:** **{c['resukisu']['version']}** / `{c['resukisu']['commit'][:8]}`\n"
            f"* **UAPI:** **{c['resukisu']['uapi']}**\n"
            f"* **SUSFS:** **{c['susfs']['version']}**\n"
            f"* **NoMount:** **{c['nomount']['version']}**\n")


def table(current, validated):
    c = components(current)
    rows = ["|Kernel|ReSukiSU|UAPI|SUSFS|NoMount|Target|Validation|", "|-|-|-:|-:|-:|-|-|"]
    for kernel in sorted(current["lineages"], key=lambda k: [int(p) for p in k.split(".")]):
        rows.append(f"|**{kernel}**|{resukisu_text(c)}|{c['resukisu']['uapi']}|{c['susfs']['version']}|"
                    f"{c['nomount']['version']}|A13 stock vendor|**{label(kernel, current, validated)}**|")
    return "\n".join(rows) + "\n"


def checks(current):
    c = components(current)
    return (f"* ReSukiSU {c['resukisu']['version']} integration checks\n"
            f"* UAPI {c['resukisu']['uapi']} checks\n"
            f"* SUSFS {c['susfs']['version']} integration checks\n")


def render(readme, current, validated):
    found = [m.group("name") for m in REGION.finditer(readme)]
    if sorted(found) != sorted(REGIONS):
        raise ValueError(f"README needs exactly the regions {', '.join(REGIONS)}; found: {', '.join(found) or 'none'}")
    bodies = {"platform": platform(current), "table": table(current, validated), "checks": checks(current)}
    return REGION.sub(lambda m: m.group(1) + bodies[m.group("name")] + m.group(4), readme)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--readme", type=Path, default=Path("README.md"))
    parser.add_argument("--current-build", type=Path, default=Path("common/contracts/CURRENT_BUILD.json"))
    parser.add_argument("--validated", type=Path, default=Path("common/contracts/DEVICE_VALIDATED.json"))
    args = parser.parse_args(argv)
    current = json.loads(args.current_build.read_text())
    validated = json.loads(args.validated.read_text()) if args.validated.is_file() else {}
    old = args.readme.read_text()
    new = render(old, current, validated)
    if new == old:
        print("README labels: already current")
        return 0
    args.readme.write_text(new)
    print("README labels: updated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
