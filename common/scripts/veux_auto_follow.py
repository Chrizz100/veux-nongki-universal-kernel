#!/usr/bin/env python3
"""Automatic upstream following for the V4 updater.

Resolves the newest BakaSU/ReSukiSU, SUSFS and NoMount upstream commits and decides
by OBJECTIVE checks whether they can be integrated: UAPI headers are a pure
extension of the integrated base and the event handler passes its host test, the
SUSFS host patch can still be merged hunk by hunk, the NoMount layout is known.
Everything that only used to need a human review is recorded as a note. All
blockers are collected and reported together, never only the first one.

The frozen veux_update_engine.py stays byte-identical (other workflows pin its
git blob); this module only replaces the `resolve` step of the V4 workflow.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from veux_update_engine import (Blocked, COMPONENTS, REPO, SHA, check_repo, checkout,
                                digest, git, patch_images, require, run, write_json)


SUSFS_HOST_PATCH = "kernel_patches/50_add_susfs_in_gki-android13-5.10.patch"


def susfs_topology_problems(old_text, new_text):
    """Why the upstream SUSFS host patch cannot be merged hunk by hunk into the 5.4 trees.

    integrate_susfs() only follows content edits of an otherwise identical patch.
    New or removed host files, other hunk counts or changed context need a real port.
    """
    old, new = patch_images(old_text + "\n"), patch_images(new_text)
    problems = []
    if new.keys() - old.keys():
        problems.append("new host files: " + ", ".join(sorted(new.keys() - old.keys())))
    if old.keys() - new.keys():
        problems.append("removed host files: " + ", ".join(sorted(old.keys() - new.keys())))
    for rel in sorted(old.keys() & new.keys()):
        if len(old[rel]) != len(new[rel]):
            problems.append(f"{rel}: {len(old[rel])} -> {len(new[rel])} hunks")
        elif any(a["before"] != b["before"] for a, b in zip(old[rel], new[rel])):
            problems.append(f"{rel}: upstream context changed")
    return problems


def report_upstream(errors, notes):
    """Print the upstream verdict and add it to the GitHub job summary."""
    lines = ["## Upstream check", ""]
    lines += ["**Not updatable automatically:**", ""] + [f"- {x}" for x in errors] if errors else \
             ["**Updatable:** no blocker found; builds and static checks decide the rest."]
    if notes:
        lines += ["", "Changes verified by objective checks:", ""] + [f"- {x}" for x in notes]
    text = "\n".join(lines) + "\n"
    print(text, flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(text)


PORT_FILE = "susfs-port.json"


def sha256_of(path):
    import hashlib
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def fetch_port(work):
    """Clone the authors' newest SUSFS 5.4 port and pin what the workers will use."""
    import veux_susfs_port as port
    work = Path(work)
    remote = run(["git", "ls-remote", "--exit-code", port.PORT_REPOSITORY, "HEAD"], timeout=90).split()
    require(len(remote) >= 2 and SHA.fullmatch(remote[0]), "ambiguous SUSFS port upstream identity")
    dest = work / "susfs-port"
    checkout(port.PORT_REPOSITORY, remote[0], dest, full=False)
    manifest = {"repository": port.PORT_REPOSITORY, "commit": remote[0],
                "patch": port.PORT_PATCH_PATH, "patch_sha256": sha256_of(dest / port.PORT_PATCH_PATH),
                "script": port.PORT_SCRIPT_PATH, "script_sha256": sha256_of(dest / port.PORT_SCRIPT_PATH),
                "version": port.port_version(dest / port.PORT_PATCH_PATH)}
    write_json(work / PORT_FILE, manifest)
    return manifest


def verified_port(bundle):
    """The port exactly as resolve pinned it; any drift between resolve and worker blocks."""
    import veux_susfs_port as port
    bundle = Path(bundle)
    manifest = json.loads((bundle / PORT_FILE).read_text())
    dest = bundle / "susfs-port"
    require(git(dest, "rev-parse", "HEAD") == manifest["commit"], "SUSFS port checkout drifted")
    require(not git(dest, "status", "--porcelain"), "SUSFS port checkout is dirty")
    require(sha256_of(dest / manifest["patch"]) == manifest["patch_sha256"], "SUSFS port patch drifted")
    require(sha256_of(dest / manifest["script"]) == manifest["script_sha256"], "SUSFS port script drifted")
    require(port.port_version(dest / manifest["patch"]) == manifest["version"], "SUSFS port version drifted")
    return manifest, dest


def resolve(work):
    """Resolve only FROM CURRENT_BUILD integration; fail closed on unreviewed changes."""
    cfg, fleet = check_repo()
    current = json.loads((REPO / "common/contracts/CURRENT_BUILD.json").read_text())
    require(current.get("status") == "compile-package-static-validated", "CURRENT_BUILD is unvalidated")
    require(current.get("device_pass_inferred") is False, "CURRENT_BUILD wrongly asserts device PASS")
    require(set(current.get("targets", {})) == set(COMPONENTS), "CURRENT_BUILD targets mismatch")
    # A lineage that was added to the fleet is not in CURRENT_BUILD before its first full build.
    built = set(current.get("lineages", {}))
    require(built and built <= set(fleet["lineages"]), "CURRENT_BUILD lineages mismatch")
    if built != set(fleet["lineages"]):
        print("NEW LINEAGES, first full build: " + ", ".join(sorted(set(fleet["lineages"]) - built)), flush=True)
    for label, row in current["lineages"].items():
        require(row.get("targets") == current["targets"], f"inconsistent CURRENT_BUILD lineage {label}")
    work.mkdir(parents=True, exist_ok=False)
    result = {"schema": 1, "repository_sha": git(REPO, "rev-parse", "HEAD"),
              "golden_sha256": digest(REPO / cfg["golden_contract"]),
              "lineages": sorted(fleet["lineages"]), "components": {},
              "comparison_contract": "common/contracts/CURRENT_BUILD.json",
              "compatibility_review_required": False, "build_approved": False}
    errors = []   # objective blockers: the integration cannot be built as is
    notes = []    # upstream changes that are verified by objective checks, not by hand
    for component in COMPONENTS:
      try:
        old = current["targets"][component]
        url = old["url"]
        ref = old["ref"]
        integrated = old["commit"]
        require(SHA.fullmatch(integrated), f"invalid CURRENT_BUILD {component} commit")
        require(ref.startswith("refs/heads/") and ".." not in ref,
                f"invalid CURRENT_BUILD {component} ref")
        remote = run(["git", "ls-remote", "--exit-code", "--refs", url, ref], timeout=90)
        lines = remote.splitlines()
        require(len(lines) == 1, f"ambiguous {component} upstream ref")
        parts = lines[0].split()
        require(len(parts) == 2 and SHA.fullmatch(parts[0]) and parts[1] == ref,
                f"invalid {component} upstream identity")
        target = parts[0]
        donor = work / component
        checkout(url, target, donor, full=True)
        # Reject history rewrites and all changes outside the tracked branch.
        require(git(donor, "cat-file", "-t", integrated) == "commit",
                f"integrated {component} commit is not available upstream")
        ancestor = run(["git", "-C", donor, "merge-base", "--is-ancestor", integrated, target],
                       timeout=90)  # raises Blocked on unrelated history
        _ = ancestor
        from pathlib import Path as _Path
        _root = donor.resolve(strict=True)
        # The official kernel/include/uapi -> ../../uapi link is safe.
        # A dangling/absolute/cyclic/outside link must never enter an overlay.
        for _item in donor.rglob("*"):
            if _item.is_symlink():
                _link = _Path(os.readlink(_item))
                require(not _link.is_absolute(), f"absolute upstream symlink: {_item}")
                try:
                    _destination = _item.resolve(strict=True)
                except (OSError, RuntimeError) as exc:
                    raise Blocked(f"broken or cyclic upstream symlink: {_item}") from exc
                require(_destination.is_relative_to(_root),
                        f"upstream symlink escapes repository: {_item} -> {_destination}")
        entry = {"commit": target, "url": url, "ref": ref,
                 "base": integrated,  # compatibility metadata, NOT a stale stable pin
                 "integrated_commit": integrated,
                 "ahead": int(git(donor, "rev-list", "--count", f"{integrated}..{target}"))}
        kernel_changed = git(donor, "diff", "--name-only", f"{integrated}..{target}", "--", "kernel/")
        entry["kernel_paths_changed"] = [x for x in kernel_changed.splitlines() if x.startswith("kernel/")]
        if component == "resukisu":
            critical = {"kernel/feature/selinux_hide.c", "kernel/selinux/sepolicy.c",
                        "kernel/Kbuild", "kernel/Kconfig", "kernel/tools/susfs_compat.mk",
                        "kernel/compat/kernel_compat.h", "kernel/hook/lsm_hooks.c"}
            touched = sorted(critical.intersection(entry["kernel_paths_changed"]))
            if touched:
                notes.append("BakaSU interface files changed since CURRENT_BUILD (" + ", ".join(touched) +
                             "); the compile and the static boot checks decide")
            from veux_current_components import checked_uapi
            kbuild = (donor / "kernel/Kbuild").read_text()
            require("expr 30000 + $(KSU_LOCAL_VERSION) + 700" in kbuild,
                    "ReSukiSU/BakaSU version formula changed")
            count = int(git(donor, "rev-list", "--count", target))
            # UAPI 5: frozen header/event pins. UAPI 6+: pure extension of the integrated
            # headers plus the same host-side event protocol test.
            new_uapi = checked_uapi(donor, integrated)
            require(new_uapi >= old["uapi"], f"UAPI downgrade: {old['uapi']} -> {new_uapi}")
            if new_uapi != old["uapi"]:
                notes.append(f"UAPI {old['uapi']} -> {new_uapi}: headers are a pure extension and the event "
                             f"handler passed its host test; the root manager app must speak UAPI {new_uapi}")
            # git describe kann "No names found" werfen, wenn vom target kein Tag
            # erreichbar ist (Upstream hat Tags entfernt/verschoben). Das Tag ist nur
            # ein menschenlesbares Label; die build-relevante Version kommt aus dem
            # Commit-Count. Daher Fallback statt den ganzen Build ueber ein kosmetisches
            # Feld zu blocken (UAPI-/Interface-/susfs-Pruefungen bleiben unveraendert).
            try:
                tag = git(donor, "describe", "--tags", "--abbrev=0", target)
            except Blocked:
                tag = old.get("tag") or target[:12]
            entry.update(version=str(30700 + count), local_version=count,
                         tag=tag, uapi=new_uapi)
            compat = donor / "kernel/tools/susfs_compat.mk"
            if ("include $(KSU_SRC)/tools/susfs_compat.mk" in kbuild
                    and compat.is_file()
                    and "$(error Please wait susfs update.)" in compat.read_text()):
                errors.append("BakaSU upstream intentionally BLOCKS CONFIG_KSU_SUSFS: "
                              "Please wait susfs update; no kernel build or bypass allowed")
        elif component == "susfs":
            header = donor / "kernel_patches/include/linux/susfs.h"
            found = re.search(r'#define SUSFS_VERSION "v?([^\"]+)"', header.read_text())
            require(found is not None, "SUSFS declared version missing")
            entry["version"] = found[1]
            if entry["version"] != str(old.get("version")):
                notes.append(f"SUSFS {old.get('version')} -> {entry['version']}: OPEN_REDIRECT/SRCU "
                             "backports are checked during integration and compile")
            # The 5.4 trees take SUSFS through the third-party 5.4 port, not the 5.10 host patch, so the
            # upstream host patch topology does not matter here; the port has to carry upstream's version.
            port = fetch_port(work)
            result["susfs_port"] = port  # kept beside, not inside, the component entry the frozen code compares
            if port["version"] != entry["version"]:
                errors.append(f"susfs: the 5.4 port {port['repository']} @ {port['commit'][:8]} is at SUSFS "
                              f"{port['version']}, upstream is {entry['version']}; not integrable until the port follows")
        else:
            header = (donor / "kernel/src/nomount.h").read_text()
            direct = re.search(r'#define\s+NOMOUNT_VERSION\s+"([^\"]+)"', header)
            base = re.search(r'#define\s+NOMOUNT_BASE_VERSION\s+"([^\"]+)"', header)
            if direct:
                entry.update(version=direct[1], version_kind="kernel-wire-version")
            elif base:
                entry.update(version=base[1], version_kind="base-version-dynamic-commit-count")
                entry["dynamic_commit_count"] = "NOMOUNT_COMMIT_COUNT" in header
                # No count is fabricated when the embedded source has no .git.
            else:
                raise Blocked("NoMount version macro no longer recognized")
            if entry["version"] != str(old.get("version")) or entry["version_kind"] != old.get("version_kind"):
                notes.append(f"NoMount {old.get('version')} ({old.get('version_kind')}) -> {entry['version']} "
                             f"({entry['version_kind']}): the NoMount file layout and the compile are checked instead")
        result["components"][component] = entry
        print(f"RESOLVED {component} {target} version={entry['version']} "
              f"delta_from_integrated={entry['ahead']}", flush=True)
      except Blocked as exc:
        # Keep going: the report must name every blocker, not only the first one.
        errors.append(f"{component}: {exc}")
    result["compatibility_review_required"] = bool(errors)
    result["review_reasons"] = errors
    result["review_notes"] = notes
    # Keep source copies and machine-readable evidence even when blocked.
    write_json(work / "COMPATIBILITY-REVIEW.json", result)
    report_upstream(errors, notes)
    require(not errors, "V4 UPSTREAM BUILD BLOCKED: " + " | ".join(errors))
    result["build_approved"] = True  # only preflight; never means compile/device PASS
    write_json(work / "targets.json", result)
    return result


def probe_susfs_port(args):
    """Dry run of the SUSFS-port conversion on one lineage's materialized source (diagnostic only)."""
    import hashlib
    import veux_source_transport as transport
    import veux_susfs_port as port
    import veux_update_engine as engine
    work = args.work.resolve()
    require(work.name == args.kernel and not work.exists(), "probe needs a new work directory named after the lineage")
    work.mkdir(parents=True)
    state = transport.materialize(args.kernel, work)
    src = Path(state["source"])
    vendor, mirrors = engine.topology(src)
    patch = args.port_repo / "Patches/Patch/susfs_patch_to_5.4.patch"
    script = args.port_repo / "Patches/susfs_inline_hook_patches.sh"
    skip = [str(p.relative_to(src)) for p in (vendor, *mirrors, src / "drivers/kernelsu")]
    report = port.probe(src, vendor / "kernel", args.bakasu / "kernel", patch, script, work / "probe", skip, mirrors)
    sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
    report.update(kernel=args.kernel, layout={"vendor": str(vendor.relative_to(src)), "mirrors": len(mirrors)},
                  port={"commit": git(args.port_repo, "rev-parse", "HEAD"), "patch_sha256": sha(patch),
                        "script_sha256": sha(script)},
                  bakasu={"commit": git(args.bakasu, "rev-parse", "HEAD")})
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    lines = [f"### SUSFS port probe {args.kernel}: {report['status']}", "", "| Step | Result | Detail |", "|---|---|---|"]
    for name, row in report["steps"].items():
        detail = {k: v for k, v in row.items() if k != "status" and v not in ([], {}, "")}
        lines.append(f"| {name} | {row['status']} | `{json.dumps(detail)[:500]}` |")
    text = "\n".join(lines) + "\n"
    print(text)
    print("FULL-REPORT " + json.dumps(report))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as handle:
            handle.write(text)
    return 0 if report["status"] == "PASS" else 1


def install_susfs_port():
    """Replace the engine's hunk-wise SUSFS delta merge by the 5.4 port conversion (worker side).

    apply_update() calls validate_susfs_base() and integrate_susfs() through the engine module, so
    swapping those two names leaves the hash-pinned engine file untouched.
    """
    import veux_susfs_port as port
    import veux_update_engine as engine

    def validate(src, donor, base, target):
        verified_port(Path(donor).parent)
        return "port"

    def integrate(src, donor, base, target, work):
        bundle = Path(donor).parent
        manifest, repo = verified_port(bundle)
        vendor, mirrors = engine.topology(src)
        skip = [str(p.relative_to(src)) for p in (vendor, *mirrors)] + ["drivers/kernelsu"]
        report = port.convert(src, skip, repo, Path(work) / "susfs-port")
        report["port"] = {"manifest": manifest, "applied": report["port"]}
        write_json(Path(work) / "SUSFS-PORT.json", report)
        print(f"SUSFS-PORT=PASS version={manifest['version']} commit={manifest['commit'][:8]} "
              f"restored={report['restore']['restored_hunks']} kept={report['restore']['kept_hunks']}", flush=True)

    engine.validate_susfs_base = validate
    engine.integrate_susfs = integrate


def install_bakasu_normalizer():
    """Let the engine's BakaSU staging accept BakaSU's renamed module feature.

    The engine strips the old module_load_filter feature. BakaSU renamed it to module_blacklist (a
    conditionally compiled compat feature that the R13 build already ships), so a donor without
    module_load_filter only needs the identity block normalised and keeps everything else.
    """
    import veux_update_engine as engine
    original = engine.normalized_resukisu

    def normalized(donor, entry, dest):
        donor = Path(donor)
        if "module_load_filter" in (donor / "kernel/Kbuild").read_text():
            return original(donor, entry, dest)
        dest = Path(dest)
        dest.mkdir()
        for part in ("kernel", "uapi"):
            shutil.copytree(donor / part, dest / part, symlinks=True)
        shutil.copy2(donor / "LICENSE", dest / "LICENSE")
        kbuild = dest / "kernel/Kbuild"
        text = kbuild.read_text()
        start = '$(shell cd $(KSU_SRC); [ -f ../.git/shallow ] && $(GIT_BIN) fetch --unshallow)\n'
        end = ('KSU_BRANCH_NAME := $(shell cd $(KSU_SRC); $(GIT_BIN) branch --show-current 2>/dev/null '
               '|| echo "unknown")\n')
        require(text.count(start) == text.count(end) == 1, "Kbuild identity block changed")
        low, high = text.index(start), text.index(end) + len(end)
        text = (text[:low] + f"KSU_LOCAL_VERSION := {entry['local_version']}\nKSU_VERSION := {entry['version']}\n"
                f"KSU_TAG_NAME := {entry['tag']}\nKSU_COMMIT_SHA := {entry['commit'][:8]}\n"
                f"KSU_BRANCH_NAME := {entry['ref'].removeprefix('refs/heads/')}\n" + text[high:])
        kbuild.write_text(text)
        require("feature/module_blacklist.o" in text, "BakaSU module feature layout changed")
        return dest

    engine.normalized_resukisu = normalized
    return normalized


def install_host_hooks():
    """Make the regular device worker repair BakaSU host hooks after every source build.

    The frozen worker calls engine.apply_update() for fresh upstreams and
    release.replay_current() for an already integrated state. Both are wrapped here, so
    the hash-pinned engine and device worker stay untouched. The adaptations are
    idempotent, so a replay that already carries the overlay edits changes nothing.
    """
    import veux_release as release
    import veux_release_device as device
    import veux_update_engine as engine
    import veux_bakasu_host_hooks as hooks

    def adapt(src, work=None):
        vendor, _ = engine.topology(src)
        actions = hooks.adapt_and_verify(src, vendor / "kernel")
        for line in actions:
            print(f"HOST-HOOK: {line}", flush=True)
        print(f"HOST-HOOKS=PASS ({len(actions)} adaptations)", flush=True)
        if work is not None:
            write_json(Path(work) / "HOST-HOOKS.json", {"actions": actions, "status": "PASS"})

    apply_update, replay_current = engine.apply_update, release.replay_current

    def apply_and_adapt(src, source_state, bundle, work):
        result = apply_update(src, source_state, bundle, work)
        adapt(src, work)
        return result

    def replay_and_adapt(src, label, targets):
        replayed = replay_current(src, label, targets)
        if replayed:
            adapt(src)
        return replayed

    engine.apply_update, release.replay_current = apply_and_adapt, replay_and_adapt
    return device


TRANSIENT = re.compile(
    r"early EOF|unexpected disconnect|RPC failed|invalid index-pack output|remote end hung up|"
    r"Connection (?:reset|timed out|refused)|Operation timed out|Could not resolve host|"
    r"The requested URL returned error: (?:429|5\d\d)|SSL_ERROR|TLS|transfer closed|GnuTLS", re.I)
NETWORK_GIT = ("fetch", "clone", "ls-remote", "pull")


def install_git_retry(attempts=4, pause=5.0):
    """Retry a git network command that failed on a dropped connection, instead of blocking the update.

    A nightly run that hits one flaky transfer from a code host must not report an upstream as
    not updatable. Only fetch/clone/ls-remote/pull are retried, and only for connection-type
    errors; a real refusal (unknown commit, bad URL, authentication) is raised on the first try.
    """
    import time
    import veux_update_engine as engine
    original = engine.run

    def run(argv, cwd=None, env=None, log=None, timeout=1800):
        words = [str(x) for x in argv]
        network = words[:1] == ["git"] and any(w in NETWORK_GIT for w in words)
        for attempt in range(1, attempts + 1):
            try:
                return original(argv, cwd=cwd, env=env, log=log, timeout=timeout)
            except Blocked as exc:
                if not network or attempt == attempts or not TRANSIENT.search(str(exc)):
                    raise
                print(f"RETRY git {next(w for w in words if w in NETWORK_GIT)}: connection dropped "
                      f"(attempt {attempt} of {attempts})", flush=True)
                time.sleep(pause * attempt * attempt)

    engine.run = run
    return run


CUT_OFF = re.compile(
    r"unexpected end of file|Unexpected EOF|early EOF|curl: \((?:18|28|35|52|55|56|92)\)|"
    r"Connection (?:reset|timed out)|transfer closed|Could not resolve host|"
    r"The requested URL returned error: (?:429|5\d\d)|SSL_ERROR", re.I)
FAILED_SOURCE_LOG = re.compile(r"BLOCKED: source step failed: .*?log=(\S+)")


class Tee:
    """Pass stderr through while keeping a copy of what was written."""

    def __init__(self, stream):
        self.stream, self.text = stream, []

    def write(self, data):
        self.text.append(data)
        return self.stream.write(data)

    def __getattr__(self, name):
        return getattr(self.stream, name)


def run_worker(device, attempts=3, pause=20.0):
    """Run the device worker; start it again when a source step failed on a cut-off download.

    The frozen source workflow downloads toolchains (a 300 MB clang archive) inside its own steps, and
    nothing retries them: one dropped connection ends the whole update. Only a failed *source step* whose
    own log shows a truncated or interrupted transfer is repeated, from a clean work and output directory;
    compile errors, patch conflicts and every other failure end the run at once. The failed attempt's
    diagnostics stay next to the new ones as <kernel>.attemptN.
    """
    import time
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--kernel")
    parser.add_argument("--work", type=Path)
    parser.add_argument("--public", type=Path)
    known, _ = parser.parse_known_args(sys.argv[2:])
    status = 1
    for attempt in range(1, attempts + 1):
        real, tee = sys.stderr, Tee(sys.stderr)
        sys.stderr = tee
        try:
            status = device.main()
        finally:
            sys.stderr = real
        if status == 0 or attempt == attempts:
            return status
        failed = FAILED_SOURCE_LOG.search("".join(tee.text))
        diag = known.work.parent / "diagnostics" / known.kernel
        log = diag / Path(failed.group(1)).name if failed else None
        if log is None or not log.is_file() or not CUT_OFF.search(log.read_text(errors="replace")[-300_000:]):
            return status
        print(f"RETRY worker {known.kernel}: a download in {log.name} was cut off "
              f"(attempt {attempt} of {attempts})", flush=True)
        diag.rename(diag.with_name(f"{known.kernel}.attempt{attempt}"))
        shutil.rmtree(known.public, ignore_errors=True)
        shutil.rmtree(known.work, ignore_errors=True)
        time.sleep(pause)
    return status


ERROR_AT = re.compile(r"^(/[^:\n]+):(\d+):\d+: (?:fatal )?error:", re.M)


def failed_sources(work, diag, limit=8, context=45, cap=600_000):
    """Keep the source behind the first compiler errors, because a failed build deletes its tree.

    The directory ``diag/failed-sources`` gets a copy of each file (at most ``limit``,
    ``cap`` bytes each) and an excerpt with line numbers around its first error. Only
    files below the build directory are taken. Returns the names of the excerpts.
    """
    work = Path(work).resolve()
    log = work / "compile.log"
    if not log.is_file():
        return []
    first = {}
    for match in ERROR_AT.finditer(log.read_text(errors="replace")):
        try:
            rel = Path(match.group(1)).resolve().relative_to(work)
        except (OSError, ValueError):
            continue
        first.setdefault(rel, int(match.group(2)))
    kept = []
    for rel, line in list(first.items())[:limit]:
        source = work / rel
        if not source.is_file() or source.is_symlink() or source.stat().st_size > cap:
            continue
        target = Path(diag) / "failed-sources"
        target.mkdir(parents=True, exist_ok=True)
        name = "__".join(rel.parts[-3:])
        shutil.copy2(source, target / name)
        lines = source.read_text(errors="replace").splitlines()
        lo, hi = max(1, line - context), min(len(lines), line + context)
        body = "".join(f"{n:5d}  {lines[n - 1]}\n" for n in range(lo, hi + 1))
        (target / f"{name}.excerpt.txt").write_text(f"{rel} (first error at line {line})\n{body}")
        kept.append(f"{name}.excerpt.txt")
    return kept


def install_failure_sources(device):
    """Wrap the diagnostics step of the device worker so a compile failure keeps its source."""
    preserve = device.preserve_device_diagnostics

    def preserve_and_keep(work, public, diag):
        try:
            kept = failed_sources(work, diag)
            if kept:
                print("FAILED-SOURCES " + " ".join(kept), flush=True)
        except Exception as exc:  # the original failure must stay the visible one
            print(f"FAILED-SOURCES not kept: {exc}", flush=True)
        return preserve(work, public, diag)

    device.preserve_device_diagnostics = preserve_and_keep


KHUSH_CORE = "common/khush/payload/core/core.h"


def khush_version():
    """KHUSH_VERSION of the pinned KHush payload that every V4 kernel carries."""
    found = re.findall(r'^#define KHUSH_VERSION\s+"([^"]+)"', (REPO / KHUSH_CORE).read_text(), re.M)
    require(len(found) == 1, "KHush payload has no single KHUSH_VERSION")
    return found[0]


def release_name(label, components, variant):
    """VEUX_<kernel>-BakaSU<v>-SUSFS<v>-NoMount<v>-KHush<v>-fgetPriority<rev7>|Nofgetpriority"""
    import veux_fgetpriority as fgp
    require(variant in fgp.VARIANTS, "unknown variant: " + str(variant))
    fgp_part = "fgetPriority" + fgp.short() if variant == "fgp" else "Nofgetpriority"
    values = [label, components["resukisu"]["version"], components["susfs"]["version"],
              components["nomount"]["version"], khush_version()]
    for value in values:
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", str(value)), "unsafe release version")
    return (f"VEUX_{values[0]}-BakaSU{values[1]}-SUSFS{values[2]}-NoMount{values[3]}"
            f"-KHush{values[4]}-{fgp_part}")


def install_variant(device, variant):
    """Build one of the two variants: nofgp (promoted) or fgp (plus fgetpriority, published only).

    Both get the VEUX release name with KHush and fgetpriority state and integrate the upstreams
    afresh (no repository replay). The fgp variant puts the
    pinned fgetpriority into the tree right before compiling (after KHush, whose hooks it uses as
    anchors) and gets room for fgetpriority's own compiler warnings; warnings elsewhere keep the
    lineage's exact limit. Every result records and checks the fgetpriority state of its Image.
    """
    import veux_compat_gate as gate
    import veux_emulator_boot as emulator
    import veux_fgetpriority as fgp
    import veux_release as release
    import veux_update_engine as engine
    require(variant in fgp.VARIANTS, "unknown variant: " + str(variant))
    release.identity = lambda label, components: release_name(label, components, variant)
    # Always integrate the resolved upstreams afresh. The repository replay restores only the snapshot
    # roots (fs/, include/, the BakaSU tree); BakaSU's edits elsewhere (kernel/sys.c) are not in it, so a
    # replayed tree does not compile. Fresh integration is what every promoted build used anyway.
    release.replay_current = lambda src, label, targets: False
    original_config = engine.config
    limits = {label: row["warning_limit"] for label, row in original_config()["lineages"].items()}
    if variant == "fgp":
        def config_with_room():
            cfg = original_config()
            for row in cfg["lineages"].values():
                row["warning_limit"] += fgp.WARNING_ALLOWANCE
            return cfg
        engine.config = config_with_room
    engine.package_kernel = gate.open_versions(engine.package_kernel)
    # The finished boot.img is started in an emulator before it is published.
    engine.static_boot = emulator.static_boot_and_start(engine.static_boot)
    # Stock + custom ROM config gate: aligns and checks the .config before anything is compiled.
    compile_kernel = gate.compile_checked(device.compat.compile_kernel)

    def compile_variant(label, state, targets, work, jobs):
        src = Path(state["source"])
        proof = fgp.apply(src, label, work, variant)
        image, result = compile_kernel(label, state, targets, work, jobs)
        fgp.verify_source(src, label, variant, proof)
        build = fgp.verify_build(label, variant, work, image, limits[label])
        result["fgetpriority"] = {"source": proof, "build": build}
        result["variant"] = variant
        result["expected_versions"] = {name: row["version"] for name, row in targets.get("components", {}).items()}
        print(f"FGETPRIORITY {label} {variant}=PASS {build}", flush=True)
        return image, result
    device.compat.compile_kernel = compile_variant
    return compile_variant


def take_variant(argv):
    """Remove "--variant X" from the worker arguments (the device worker does not know it)."""
    variant, rest, i = "nofgp", [], 0
    while i < len(argv):
        if argv[i] == "--variant":
            require(i + 1 < len(argv), "--variant needs a value")
            variant = argv[i + 1]
            i += 2
            continue
        rest.append(argv[i])
        i += 1
    return variant, rest


# The driver fixes were made for 5.4.274 and run on a phone there. Every lineage has the same vendor source,
# and the files they change are identical in all of them, so all get the same fixes. The one exception is
# drivers/base/power/main.c from 5.4.292 on, see wakeup_variants(). Each fix still checks the checksum of
# every file before and after; a lineage where one differs stops with "source drift".
FIXED_KERNEL = "5.4.274"
SHARED_FIXES = (("fixes", {"expected": 0, "apply": 1, "verify_source": 1}),
                ("rpm", {"expected": 0, "apply": 1, "verify_source": 1, "verify_result": 0}),
                ("rpm24", {"apply": 1, "verify_source": 1, "verify_composed_source": 1, "verify_result": 0}),
                ("wakeup", {"expected": 0, "apply": 1, "verify_source": 1, "verify_build": 0, "verify_result": 0}))


def wakeup_variants(load, active):
    """One of the wakeup files differs from 5.4.292 on (official stable change elsewhere in it)."""
    table = json.loads((REPO / "common/device-fixes/wakeup-main-variants.json").read_text())
    require(table["schema"] == 1, "wakeup variant table")

    def load_for_lineage():
        folder, data, proof = load()
        for row in table["variants"]:
            if active and active[0] in row["kernels"]:
                data = json.loads(json.dumps(data))
                data["files"][table["source"]].update(before_sha256=row["before_sha256"], after_sha256=row["after_sha256"])
                proof = dict(proof, source_sha256=dict(proof["source_sha256"], **{table["source"]: row["after_sha256"]}))
        return folder, data, proof
    load_for_lineage.shared_fix = True
    return load_for_lineage


def install_shared_fixes(device):
    """Apply and check the 5.4.274 driver fixes on every lineage of the fleet."""
    import veux_update_engine as engine
    active = []   # the lineage of the outermost call; the fixes only see FIXED_KERNEL

    def shared(function, position, name):
        def wrapped(*args, **kwargs):
            args = list(args)
            label = args[position]
            require(label in engine.config()["lineages"], "unknown lineage: " + str(label))
            args[position] = FIXED_KERNEL
            active.append(active[0] if active else label)
            try:
                result = function(*args, **kwargs)
            finally:
                active.pop()
            if name.endswith(".apply") and label != FIXED_KERNEL:
                print(f"SHARED_FIX {label} {name}=PASS (the {FIXED_KERNEL} fix, same files)", flush=True)
            return result
        wrapped.shared_fix = True
        return wrapped
    for module_name, functions in SHARED_FIXES:
        module = getattr(device, module_name)
        if module_name == "wakeup" and not getattr(module.load, "shared_fix", False):
            module.load = wakeup_variants(module.load, active)
        for name, position in functions.items():
            function = getattr(module, name)
            if not getattr(function, "shared_fix", False):
                setattr(module, name, shared(function, position, f"{module_name}.{name}"))


def install_fleet_size():
    """The frozen engine promotes exactly six results; require exactly the lineages of the fleet instead."""
    import veux_update_engine as engine
    if getattr(engine.prepare_promotion, "fleet_size", False):
        return
    prepare, engine_require = engine.prepare_promotion, engine.require

    def prepare_fleet(bundle, artifacts, output):
        wanted = sorted(json.loads((Path(bundle) / "targets.json").read_text())["lineages"])
        found = sorted(json.loads(p.read_text())["kernel"] for p in Path(artifacts).rglob("RESULT.json"))
        require(len(wanted) == len(set(wanted)) >= 6 and found == wanted,
                "promotion requires one successful result of every lineage")

        def counted(ok, reason):
            if reason == "promotion requires exactly six successful results":
                return   # checked above for the whole fleet
            engine_require(ok, reason)
        engine.require = counted
        try:
            return prepare(bundle, artifacts, output)
        finally:
            engine.require = engine_require
    prepare_fleet.fleet_size = True
    engine.prepare_promotion = prepare_fleet


def install_promotion_check(device):
    """Promoted (nofgp) results must prove: no fgetpriority in the Image, stock + custom gate passed."""
    import veux_compat_gate as gate
    import veux_emulator_boot as emulator
    import veux_fgetpriority as fgp
    verify_results = device.verify_results

    def verify_with_variant(args):
        verify_results(args)
        targets = json.loads((args.bundle / "targets.json").read_text())
        for label in targets["lineages"]:
            row = json.loads((args.artifacts / label / "RESULT.json").read_text())
            require(row.get("variant") == "nofgp", "only nofgp builds are promoted: " + label)
            fgp.verify_result(label, "nofgp", row)
            gate.verify_result(label, row)
            emulator.verify_result(label, row)
    device.verify_results = verify_with_variant


def run_promote():
    """veux_release_device.py promote, with the BakaSU staging that the workers use.

    Promotion stages the BakaSU snapshot with the same engine function (normalized_resukisu)
    that the build used, so it needs the same compatibility wrapper, or it would stop on a
    BakaSU that renamed the module feature after all builds had passed.
    """
    install_git_retry()
    install_bakasu_normalizer()
    import veux_release_device as device
    install_shared_fixes(device)
    install_fleet_size()
    install_promotion_check(device)
    sys.argv = ["veux_release_device.py", *sys.argv[1:]]
    return device.main()


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "promote":
        return run_promote()
    if len(sys.argv) > 1 and sys.argv[1] == "worker":
        install_git_retry()
        install_susfs_port()
        install_bakasu_normalizer()
        device = install_host_hooks()
        install_failure_sources(device)
        variant, rest = take_variant(sys.argv[2:])
        install_shared_fixes(device)
        install_variant(device, variant)
        sys.argv = ["veux_release_device.py", "worker", *rest]
        return run_worker(device)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("resolve")
    p.add_argument("--work", type=Path, required=True)
    sub.add_parser("worker", help="veux_release_device.py worker plus automatic BakaSU host hooks")
    sub.add_parser("promote", help="veux_release_device.py promote with the BakaSU staging wrapper")
    q = sub.add_parser("probe-susfs-port")
    q.add_argument("--kernel", required=True)
    q.add_argument("--work", type=Path, required=True)
    q.add_argument("--bakasu", type=Path, required=True)
    q.add_argument("--port-repo", type=Path, required=True)
    q.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    try:
        install_git_retry()
        if args.command == "probe-susfs-port":
            return probe_susfs_port(args)
        resolve(args.work.resolve())
    except (Blocked, OSError, subprocess.SubprocessError, ValueError, KeyError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
