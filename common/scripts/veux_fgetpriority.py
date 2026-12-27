#!/usr/bin/env python3
"""fgetpriority (getpriority hiding) built into the "fgp" variant of every V4 kernel.

The V4 updater builds each kernel twice: "nofgp" (the promoted standard build) and
"fgp" (the same sources plus fgetpriority). This module only touches the source tree
of an fgp build, the way veux_khush.py does for KHush; the frozen engine and the
device worker stay unchanged (veux_auto_follow.py wires it in).

The source is pinned and committed under common/fgetpriority/payload (no network
at build time). It is hooked in right behind KHush, which every V4 kernel carries,
and built in (not as a module): the payload Kconfig default "m" becomes "y".
"""
import hashlib
import re
import shutil
from pathlib import Path

import veux_update_engine as e

PAYLOAD = "common/fgetpriority/payload"
FILES = ("Kconfig", "Makefile", "main.c", "kernel.h", "arch.h", "arm64_branch_patch.h",
         "routine.h", "routine_kp.c", "routine_raw.c", "LICENSE")
VARIANTS = ("nofgp", "fgp")
# Anchors KHush left in the tree (veux_khush._v4_pairs); fgetpriority goes right after them.
KCONFIG_ANCHOR = 'source "drivers/khush/Kconfig"'
MAKEFILE_ANCHOR = 'obj-$(CONFIG_KHUSH)\t\t+= khush/'
KCONFIG_DEFAULT = ("\ttristate \"uid filter\"\n\tdepends on ARM64 && KALLSYMS\n\tdefault m\n",
                   "\ttristate \"uid filter\"\n\tdepends on ARM64 && KALLSYMS\n\tdefault y\n")
# pr_fmt is "fgetpriority: "; this message is only in the built-in driver.
IMAGE_MARKER = b"fgetpriority: init: ok!"
# Warnings that compile.log may show for drivers/fgetpriority on top of the lineage's own limit.
WARNING_ALLOWANCE = 60
WARNING_AT = re.compile(r"^(\S+?):\d+:\d+: warning:", re.M)


def pin():
    """The pinned upstream revision from PIN.txt."""
    text = (e.REPO / PAYLOAD / "PIN.txt").read_text()
    found = re.findall(r"^rev:\s+([0-9a-f]{40})$", text, re.M)
    e.require(len(found) == 1, "fgetpriority PIN.txt has no single 40-hex rev")
    return found[0]


def short():
    return pin()[:7]


def verify_payload():
    """Every payload file is present and matches SHA256SUMS."""
    pay = e.REPO / PAYLOAD
    sums = {}
    for line in (pay / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split(None, 1)
        sums[name.strip()] = digest
    e.require(set(sums) == set(FILES), "fgetpriority SHA256SUMS does not list exactly the payload files")
    for name in FILES:
        path = pay / name
        e.require(path.is_file() and not path.is_symlink(), "fgetpriority payload file missing: " + name)
        e.require(hashlib.sha256(path.read_bytes()).hexdigest() == sums[name],
                  "fgetpriority payload drifted: " + name)


def expected(label, variant):
    if variant == "fgp":
        return {"id": "fgetpriority-builtin", "rev": pin(), "kernel": label, "variant": "fgp"}
    return {"id": "fgetpriority-absent", "kernel": label, "variant": "nofgp"}


def apply(src, label, work, variant):
    """Put fgetpriority into an fgp source tree; leave a nofgp tree alone."""
    e.require(variant in VARIANTS, "unknown variant: " + str(variant))
    src = Path(src)
    if variant == "nofgp":
        e.require(not (src / "drivers/fgetpriority").exists(), "nofgp tree already carries fgetpriority")
        return expected(label, variant)
    verify_payload()
    dest = src / "drivers/fgetpriority"
    e.require(not dest.exists(), "drivers/fgetpriority already exists")
    dest.mkdir(parents=True)
    for name in FILES:
        if name != "LICENSE":
            shutil.copy2(e.REPO / PAYLOAD / name, dest / name)
    kconfig = dest / "Kconfig"
    text = kconfig.read_text()
    e.require(text.count(KCONFIG_DEFAULT[0]) == 1, "fgetpriority Kconfig layout changed")
    kconfig.write_text(text.replace(*KCONFIG_DEFAULT))
    for rel, old, new in (
            ("drivers/Kconfig", KCONFIG_ANCHOR, KCONFIG_ANCHOR + '\nsource "drivers/fgetpriority/Kconfig"'),
            ("drivers/Makefile", MAKEFILE_ANCHOR, MAKEFILE_ANCHOR + "\nobj-$(CONFIG_FGETPRIORITY)\t+= fgetpriority/")):
        path = src / rel
        text = path.read_text(encoding="utf-8")
        e.require(text.count(old) == 1, f"fgetpriority anchor {rel}: {text.count(old)}x instead of 1 (KHush missing?)")
        path.write_text(text.replace(old, new), encoding="utf-8")
    proof = expected(label, variant)
    verify_source(src, label, variant, proof)
    e.write_json(Path(work) / "FGETPRIORITY.json", proof)
    print(f"FGETPRIORITY=APPLIED kernel={label} rev={proof['rev'][:8]}", flush=True)
    return proof


def verify_source(src, label, variant, proof):
    e.require(proof == expected(label, variant), "fgetpriority source proof differs: " + label)
    src = Path(src)
    if variant == "nofgp":
        e.require(not (src / "drivers/fgetpriority").exists(), "nofgp tree carries fgetpriority")
        return
    dest = src / "drivers/fgetpriority"
    for name in FILES:
        if name in ("LICENSE", "Kconfig"):
            continue
        e.require((dest / name).read_bytes() == (e.REPO / PAYLOAD / name).read_bytes(),
                  "fgetpriority source changed in tree: " + name)
    e.require("default y" in (dest / "Kconfig").read_text(), "fgetpriority is not built in")
    e.require('source "drivers/fgetpriority/Kconfig"' in (src / "drivers/Kconfig").read_text(),
              "fgetpriority Kconfig not hooked")
    e.require("obj-$(CONFIG_FGETPRIORITY)" in (src / "drivers/Makefile").read_text(),
              "fgetpriority Makefile not hooked")


def fgp_warnings(log_text):
    """Number of compiler warnings that come from drivers/fgetpriority."""
    return sum(1 for m in WARNING_AT.finditer(log_text) if "drivers/fgetpriority/" in m.group(1))


def verify_build(label, variant, work, image, limit):
    """Built in (fgp) or absent (nofgp) in .config, objects and Image; other warnings unchanged."""
    work = Path(work)
    config = (work / "build/.config").read_text().splitlines()
    data = Path(image).read_bytes()
    if variant == "nofgp":
        e.require("CONFIG_FGETPRIORITY=y" not in config, "nofgp build has CONFIG_FGETPRIORITY=y")
        e.require(IMAGE_MARKER not in data, "nofgp Image contains fgetpriority")
        return {"config": "absent", "image_marker": False}
    e.require("CONFIG_FGETPRIORITY=y" in config, "fgp build lacks CONFIG_FGETPRIORITY=y")
    e.require("CONFIG_FGETPRIORITY=m" not in config, "fgetpriority built as a module")
    objects = [p for p in ("drivers/fgetpriority/main.o", "drivers/fgetpriority/built-in.a")
               if (work / "build" / p).is_file()]
    e.require(objects, "fgetpriority objects missing from the build")
    e.require(IMAGE_MARKER in data, "fgetpriority missing from the kernel Image")
    text = (work / "compile.log").read_text(errors="replace")
    own = fgp_warnings(text)
    total = len(re.findall(r"\bwarning:", text))
    e.require(own <= WARNING_ALLOWANCE, f"fgetpriority warnings {own} > {WARNING_ALLOWANCE}")
    e.require(total - own <= limit, f"warning regression outside fgetpriority: {total - own} > {limit}")
    return {"config": "y", "objects": objects, "image_marker": True, "warnings": own}


def verify_result(label, variant, row):
    proof = row.get("fgetpriority")
    e.require(isinstance(proof, dict), "missing fgetpriority proof: " + label)
    e.require(proof.get("source") == expected(label, variant), "outdated fgetpriority proof: " + label)
    e.require(proof.get("build", {}).get("config") == ("y" if variant == "fgp" else "absent"),
              "fgetpriority build check missing: " + label)


IDENTITY = ("url", "ref", "commit", "version", "uapi")


def same_upstreams(bundle):
    """The fgp builds must use exactly the upstreams the nofgp builds just promoted."""
    import json
    current = json.loads((e.REPO / "common/contracts/CURRENT_BUILD.json").read_text())["targets"]
    resolved = json.loads((Path(bundle) / "targets.json").read_text())["components"]
    # Compare what each upstream *is*, not the delta bookkeeping (base, ahead, integrated_commit,
    # kernel_paths_changed): after a promotion those describe the step from the previous build, while a
    # fresh resolve measures from the just-promoted one, so they always differ when an upstream moved.
    def identity(row):
        return {k: (row or {}).get(k) for k in IDENTITY}
    moved = sorted(c for c in set(current) | set(resolved) if identity(current.get(c)) != identity(resolved.get(c)))
    e.require(not moved, "upstream moved after the promotion (" + ", ".join(moved) +
              "); the fgetpriority variants follow with the next run")
    print("FGETPRIORITY_VARIANTS_UPSTREAMS=PROMOTED " +
          " ".join(f"{c}={resolved[c]['commit'][:8]}" for c in sorted(resolved)), flush=True)


def main(argv=None):
    import argparse
    import sys
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    q = sub.add_parser("same-upstreams")
    q.add_argument("--bundle", type=Path, required=True)
    sub.add_parser("check-payload")
    args = parser.parse_args(argv)
    try:
        if args.command == "same-upstreams":
            same_upstreams(args.bundle)
        else:
            verify_payload()
            print(f"FGETPRIORITY_PAYLOAD=PASS rev={pin()}", flush=True)
    except (e.Blocked, OSError, ValueError, KeyError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
