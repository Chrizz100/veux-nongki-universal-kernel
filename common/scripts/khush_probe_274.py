#!/usr/bin/env python3
"""KHush-Probe v3: materialisiert die Stock-Basis einer Linie und gibt die
android-relevanten Zeilen von drivers/Makefile und drivers/Kconfig als repr()
aus (zeigt Tabs/Leerzeichen), damit die KHush-Anker exakt gesetzt werden
koennen. Kein apply_update, kein Compile.
"""
import sys
from pathlib import Path

import veux_source_transport as transport

label = sys.argv[1]
work = Path(sys.argv[2])
work.mkdir(parents=True, exist_ok=True)

state = transport.materialize(label, work)
src = Path(state["source"])
print("LABEL:", label, "| SOURCE:", src)

for rel in ("drivers/Makefile", "drivers/Kconfig"):
    p = src / rel
    print(f"\n===== {rel} (Zeilen mit 'android') =====")
    if not p.exists():
        print("  FEHLT")
        continue
    lines = p.read_text(errors="replace").splitlines()
    for i, ln in enumerate(lines):
        if "android" in ln.lower():
            print(f"  {i:4}: {ln!r}")
    print(f"  --- letzte 6 Zeilen von {rel} ---")
    for ln in lines[-6:]:
        print(f"       {ln!r}")
print("\nPROBE_OK")
