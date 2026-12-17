#!/usr/bin/env python3
"""KHush-Probe: materialisiert den integrierten V4-Quellbaum einer Linie
(Basiskernel + BakaSU/SUSFS/NoMount) und sichert die KHush-Hook-Zieldateien
sowie veux_defconfig – OHNE zu kompilieren. Liefert die reale Datengrundlage,
um je Linie den KHush-Patch zu erzeugen und die Config-Audit-Neufassung
vorzubereiten. Verändert nichts am Repo.
"""
import hashlib
import json
import sys
from pathlib import Path

import veux_source_transport as transport
import veux_release as r
import veux_update_engine as e

label = sys.argv[1]
bundle = Path(sys.argv[2])   # resolve --work (enthält targets.json + Komponenten)
work = Path(sys.argv[3])     # neues Arbeitsverzeichnis
out = Path(sys.argv[4])      # Ausgabeverzeichnis (wird als Artefakt hochgeladen)
work.mkdir(parents=True, exist_ok=True)
out.mkdir(parents=True, exist_ok=True)

targets = json.loads((bundle / "targets.json").read_text())
print("LABEL:", label, "| repository_sha:", targets.get("repository_sha"))

state = transport.materialize(label, work)
src = Path(state["source"])
print("SOURCE:", src)

before = r.inventory(src)
mode = "replay_current"
try:
    replayed = r.replay_current(src, label, targets)
except Exception as exc:  # noqa: BLE001
    replayed = False
    print("replay_current Ausnahme:", exc)
if not replayed:
    mode = "apply_update"
    e.apply_update(src, state, bundle, work)
print("INTEGRATION_MODE:", mode)

targets_files = [
    "fs/namei.c",
    "fs/readdir.c",
    "kernel/sys.c",
    "drivers/android/binder.c",
    "drivers/android/binder_alloc.c",
    "drivers/Kconfig",
    "drivers/Makefile",
    "arch/arm64/configs/veux_defconfig",
]
lines = []
for rel in targets_files:
    p = src / rel
    if p.exists() and p.is_file():
        data = p.read_bytes()
        (out / rel.replace("/", "__")).write_bytes(data)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {rel}  ({len(data)} B)")
    else:
        lines.append(f"MISSING  {rel}")

# Kontext fuer Ankerfitting: existiert KHush schon (soll NICHT), und wo sitzt der SUSFS-readdir-Hook?
notes = [
    f"drivers/khush exists: {(src / 'drivers/khush').exists()}",
    f"CONFIG_KHUSH in defconfig: "
    f"{'arch/arm64/configs/veux_defconfig' in targets_files and (src / 'arch/arm64/configs/veux_defconfig').exists() and 'CONFIG_KHUSH' in (src / 'arch/arm64/configs/veux_defconfig').read_text(errors='replace')}",
]
(out / "MANIFEST.txt").write_text("\n".join(lines) + "\n\n" + "\n".join(notes) + "\n")
print("\n".join(lines))
print("\n".join(notes))
print("PROBE_OK")
