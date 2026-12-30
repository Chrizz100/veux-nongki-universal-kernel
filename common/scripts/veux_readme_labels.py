#!/usr/bin/env python3
"""Keep the version labels of README.md in step with the last promoted build.

Only the three regions between `<!-- veux:auto NAME -->` and `<!-- /veux:auto -->` are written; everything else
in the README is the author's own text. The labels come from common/contracts/CURRENT_BUILD.json.

A kernel is labelled DEVICE PASS only when DEVICE_VALIDATED.json (kept by hand after a real flash and boot)
lists exactly the BakaSU, UAPI and SUSFS versions of the current build for it. Every other built kernel is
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
TEST_VERSION = "TEST VERSION – never started on a phone (STATIC BOOT PASS)"
OLDER_PASS = "STATIC BOOT PASS – an earlier build of this kernel runs on a phone"
REPO = Path(__file__).resolve().parents[2]
KHUSH_PAYLOAD = REPO / "common/khush/payload"
FGP_PIN = REPO / "common/fgetpriority/payload/PIN.txt"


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
        if "nomount" in want and want["nomount"] != c["nomount"]["version"]:
            return OLDER_PASS
        if "khush" in want and want["khush"] != (khush(current) or {}).get("version"):
            return OLDER_PASS
        # Say what was on the phone: one variant on one ROM is no proof for the others.
        return "DEVICE PASS" + (f" ({want['scope']})" if want.get("scope") else "")
    return OLDER_PASS if want else TEST_VERSION


def resukisu_text(c):
    return f"{c['resukisu']['version']} / `{c['resukisu']['commit'][:8]}`"


def khush(current):
    """KHush as the promoted builds recorded it: its version when the payload still is that commit."""
    revs = {fix["rev"] for row in current["lineages"].values() for fix in row.get("khush_fixes", [])}
    if len(revs) != 1:
        return None
    rev = revs.pop()
    version = None
    pin = (KHUSH_PAYLOAD / "PIN.txt").read_text() if (KHUSH_PAYLOAD / "PIN.txt").is_file() else ""
    if re.search(r"^rev:\s+" + rev + "$", pin, re.M):
        found = re.findall(r'^#define KHUSH_VERSION\s+"([^"]+)"', (KHUSH_PAYLOAD / "core/core.h").read_text(), re.M)
        version = found[0] if len(found) == 1 else None
    return {"rev": rev, "version": version}


def khush_text(current):
    k = khush(current)
    if k is None:
        return "–"
    return f"{k['version']} / `{k['rev'][:8]}`" if k["version"] else f"`{k['rev'][:8]}`"


def fgetpriority_rev():
    found = re.findall(r"^rev:\s+([0-9a-f]{40})$", FGP_PIN.read_text(), re.M) if FGP_PIN.is_file() else []
    return found[0] if len(found) == 1 else None


def variants_text():
    rev = fgetpriority_rev()
    return f"fgetPriority `{rev[:7]}` / Nofgetpriority" if rev else "Nofgetpriority"


def platform(current):
    c = components(current)
    rev = fgetpriority_rev()
    lines = (f"* **BakaSU:** **{c['resukisu']['version']}** / `{c['resukisu']['commit'][:8]}`\n"
             f"* **UAPI:** **{c['resukisu']['uapi']}**\n"
             f"* **SUSFS:** **{c['susfs']['version']}**\n"
             f"* **NoMount:** **{c['nomount']['version']}**\n"
             f"* **KHush:** {khush_text(current)} (built into every kernel)\n")
    if rev:
        lines += (f"* **fgetpriority:** `{rev[:7]}` (built in only in the `fgetPriority` variant; "
                  f"every kernel is also built without it as `Nofgetpriority`)\n")
    return lines


def config_text(row):
    """Stock / custom ROM config gate of this build (veux_compat_gate.py); not a boot test."""
    bases = (row.get("compat_gate") or {}).get("bases")
    return ", ".join(f"{base.capitalize()} {state}" for base, state in sorted(bases.items(), reverse=True)) if bases else "–"


def table(current, validated):
    c = components(current)
    rows = ["|Kernel|BakaSU|UAPI|SUSFS|NoMount|KHush|Variants|Target|Config check|Validation|", "|-|-|-:|-:|-:|-|-|-|-|-|"]
    kh, variants = khush_text(current), variants_text()
    for kernel in sorted(current["lineages"], key=lambda k: [int(p) for p in k.split(".")]):
        rows.append(f"|**{kernel}**|{resukisu_text(c)}|{c['resukisu']['uapi']}|{c['susfs']['version']}|"
                    f"{c['nomount']['version']}|{kh}|{variants}|Android 13 stock; custom ROMs 13–17 (untested)|{config_text(current['lineages'][kernel])}|**{label(kernel, current, validated)}**|")
    return "\n".join(rows) + "\n"


def checks(current):
    c = components(current)
    return (f"* BakaSU {c['resukisu']['version']} integration checks\n"
            f"* UAPI {c['resukisu']['uapi']} checks\n"
            f"* SUSFS {c['susfs']['version']} integration checks\n"
            f"* KHush source and build checks\n"
            f"* fgetpriority checks (built in for `fgetPriority`, absent from `Nofgetpriority`)\n"
            f"* Configuration check against the stock Android 13 ROM and the Android 16 custom ROM kernel "
            f"(OPEN: known gap, see `common/compat/exceptions.json`; no boot test)\n")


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
