#!/usr/bin/env python3
"""KHush-Auto-Tracker.

  check : vergleicht die neueste veroeffentlichte KHush-Version (Tag vX.Y, -alpha/-beta/-rc.N)
          mit dem aktuellen KHUSH_REV und schreibt new=yes|no + rev nach GITHUB_OUTPUT.
          Zwischenstaende auf main (z. B. 0.2-tests.N) werden nicht uebernommen.
  apply : holt die neue KHush-Quelle, befuellt common/khush/payload komplett neu
          (Kconfig default y wie im Erstaufbau, PIN.txt, SHA256SUMS) und bumpt
          KHUSH_REV in veux_khush.py. Committet NICHT - das macht der Workflow
          erst nach erfolgreicher Verifikations-Kompilierung (sonst bleibt der
          alte, funktionierende Pin stehen = Rollback).
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = "https://github.com/RabehX/KHush.git"
VK = Path("common/scripts/veux_khush.py")
PAYLOAD = Path("common/khush/payload")
KCONFIG_OLD = "\tdepends on ANDROID_BINDER_IPC && ARM64\n\tdefault n"
KCONFIG_NEW = "\tdepends on ANDROID_BINDER_IPC && ARM64\n\tdefault y"


def current_rev():
    m = re.search(r'KHUSH_REV = "([0-9a-f]{40})"', VK.read_text(encoding="utf-8"))
    if not m:
        sys.exit("KHUSH_REV in veux_khush.py nicht gefunden")
    return m.group(1)


RELEASE = re.compile(r"v(\d+(?:\.\d+)+)(?:-(alpha|beta|rc)\.(\d+))?")


def newest_release(listing):
    """(tag, commit) der neuesten Version aus "git ls-remote --tags"."""
    commits = {}
    for line in listing.splitlines():
        sha, ref = line.split()
        name = ref.replace("refs/tags/", "", 1)
        # Bei annotierten Tags zeigt nur die ^{}-Zeile auf den Commit; sie folgt auf die Tag-Zeile.
        commits[name[:-3] if name.endswith("^{}") else name] = sha
    found = []
    for name, sha in commits.items():
        m = RELEASE.fullmatch(name)
        if m:
            stage = ("alpha", "beta", "rc", None).index(m[2])
            numbers = [int(x) for x in m[1].split(".")]
            while numbers[-1] == 0 and len(numbers) > 1:
                numbers.pop()
            found.append((numbers, stage, int(m[3] or 0), name, sha))
    if not found:
        sys.exit("KHush: keine veroeffentlichte Version gefunden")
    return max(found)[3:]


def upstream_release():
    out = subprocess.run(["git", "ls-remote", "--tags", REPO],
                         capture_output=True, text=True, check=True).stdout
    return newest_release(out)


def _gh_output(**kv):
    go = os.environ.get("GITHUB_OUTPUT")
    if go:
        with open(go, "a", encoding="utf-8") as f:
            for k, v in kv.items():
                f.write(f"{k}={v}\n")


def do_check():
    cur, (tag, up) = current_rev(), upstream_release()
    new = up != cur
    print(f"current={cur}\nupstream={up} ({tag})\nnew={'yes' if new else 'no'}")
    _gh_output(new=("yes" if new else "no"), rev=up, cur=cur)


def populate(srcdir, rev):
    core, inc = PAYLOAD / "core", PAYLOAD / "include" / "linux"
    for p in list(PAYLOAD.rglob("*")):
        if p.is_file():
            p.unlink()
    core.mkdir(parents=True, exist_ok=True)
    inc.mkdir(parents=True, exist_ok=True)
    s = Path(srcdir)
    shutil.copy2(s / "patches" / "include" / "linux" / "khush.h", inc / "khush.h")
    for n in ("Kconfig", "Makefile", "khush_intree.c"):
        shutil.copy2(s / "patches" / n, PAYLOAD / n)
    for f in sorted((s / "core").iterdir()):
        if f.suffix in (".c", ".h"):
            shutil.copy2(f, core / f.name)
    kc = PAYLOAD / "Kconfig"
    t = kc.read_text(encoding="utf-8")
    if KCONFIG_OLD in t:
        kc.write_text(t.replace(KCONFIG_OLD, KCONFIG_NEW, 1), encoding="utf-8")
    elif "default y" not in t:
        sys.exit("KHush-Kconfig default-Anker nicht gefunden - Struktur geaendert, manuell pruefen")
    (PAYLOAD / "PIN.txt").write_text(
        f"KHush-Quelle, gepinnt.\nrepo: {REPO}\nrev:  {rev}\n", encoding="utf-8")
    sums = []
    for p in sorted(PAYLOAD.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS":
            rel = p.relative_to(PAYLOAD).as_posix()
            sums.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  ./{rel}")
    (PAYLOAD / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")


def do_apply():
    cur, (tag, up) = current_rev(), upstream_release()
    if up == cur:
        print("KHush ist aktuell, nichts zu tun.")
        return
    d = tempfile.mkdtemp()
    subprocess.run(["git", "clone", "-q", "--depth", "1", "--branch", tag, REPO, d], check=True)
    got = subprocess.run(["git", "-C", d, "rev-parse", "HEAD"],
                         capture_output=True, text=True, check=True).stdout.strip()
    if got != up:
        sys.exit(f"geklonter HEAD {got} != erwarteter {up}")
    populate(d, up)
    t = VK.read_text(encoding="utf-8")
    t2 = re.sub(r'KHUSH_REV = "[0-9a-f]{40}"', f'KHUSH_REV = "{up}"', t, count=1)
    if t2 == t:
        sys.exit("KHUSH_REV-Zeile nicht ersetzt")
    VK.write_text(t2, encoding="utf-8")
    print(f"Payload neu befuellt + KHUSH_REV {cur} -> {up} ({tag})")


if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else "check"
    {"check": do_check, "apply": do_apply}.get(action, do_check)()
