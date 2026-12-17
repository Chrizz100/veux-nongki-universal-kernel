#!/usr/bin/env python3
"""KHush-Probe (korrigiert): materialisiert den Stock-Basiskernel einer Linie
und prueft die KHush-Anker der NICHT vom Overlay geaenderten Basis-Dateien
(kernel/sys.c, drivers/android/binder.c, binder_alloc.c, drivers/Kconfig,
drivers/Makefile). fs/namei.c und fs/readdir.c werden separat gegen den
committeten Overlay geprueft (integrationsveraendert). Kein apply_update,
kein Compile. Verändert nichts am Repo.
"""
import importlib.util
import sys
from pathlib import Path

import veux_source_transport as transport
import veux_update_engine as e

label = sys.argv[1]
work = Path(sys.argv[2])
work.mkdir(parents=True, exist_ok=True)

# khush_apply.py liegt im Repo-Root (seit Stufe A auf main/prep)
spec = importlib.util.spec_from_file_location("khush_apply", str(e.REPO / "khush_apply.py"))
ka = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ka)

BASE_FILES = {
    "kernel/sys.c",
    "drivers/android/binder.c",
    "drivers/android/binder_alloc.c",
    "drivers/Kconfig",
    "drivers/Makefile",
}

state = transport.materialize(label, work)
src = Path(state["source"])
print("LABEL:", label, "| SOURCE:", src)
print("=== Anker-Check Basis-Dateien (Stock, nicht overlay-verändert) ===")
ok = mis = 0
for path, old, new, n in ka.PAIRS:
    if path not in BASE_FILES:
        continue
    p = src / path
    if not (p.exists() and p.is_file()):
        print(f"  [MISSING_FILE] {path}")
        mis += 1
        continue
    c = p.read_text(errors="replace").count(old)
    if c == n:
        ok += 1
        print(f"  [OK] {path}: {n}x :: {old[:48].strip()!r}")
    else:
        mis += 1
        print(f"  [MISMATCH] {path}: erwartet {n}x, gefunden {c}x :: {old[:48].strip()!r}")
print(f"RESULT base-files OK={ok} MISMATCH={mis}")
print("PROBE_OK")
