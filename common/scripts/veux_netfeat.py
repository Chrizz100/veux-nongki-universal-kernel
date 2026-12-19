#!/usr/bin/env python3
"""Netz-Features als Fix-Modul: BBR (+fq, Default) und TTL/HL-Target.

Die frozen Engine (compile_kernel) baut die .config NICHT aus veux_defconfig,
sondern kopiert die gecapturte .config (src/<O>/.config), wendet ihre fest
verdrahtete scripts/config-Enable-Liste an und laeuft dann olddefconfig. Ein
Anhaengen ans defconfig oder ein Kconfig-'default y' greift daher nicht, wenn
die gecapturte .config die Symbole bereits explizit auf 'is not set' hat.

Dieses Modul setzt die Optionen deshalb direkt in der gecapturten .config, bevor
compile_kernel sie kopiert - analog zur Enable-Liste der Engine, nur ausserhalb
der eingefrorenen Engine. olddefconfig behaelt explizit gesetzte Symbole mit
erfuellten Abhaengigkeiten. tcp_bbr.c/sch_fq.c/xt_HL.c liegen bereits im 5.4-Baum
(reine Aktivierung, kein Quellcode-Import). Kein CURRENT_BUILD-Proof-Row; die
Wirkung wird nach dem Compile an der erzeugten .config geprueft (verify_build).

Aktiv nur fuer freigegebene Linien (KERNELS).
"""
import re
from pathlib import Path

import veux_update_engine as e

REV = "netfeat-r3"
KERNELS = {"5.4.274", "5.4.292", "5.4.293", "5.4.300", "5.4.301", "5.4.302"}

# In die gecapturte .config erzwungene Optionen (Reihenfolge egal; olddefconfig
# loest die Choice auf). NET_SCHED als Abhaengigkeit von NET_SCH_FQ, die
# XT_TARGET_HL-Deps (NETFILTER/IP_NF_MANGLE/IP6_NF_MANGLE) stehen im Baseline.
FORCE = (
    ("NET_SCHED", "y"),
    ("NET_SCH_FQ", "y"),
    ("TCP_CONG_ADVANCED", "y"),
    ("TCP_CONG_BBR", "y"),
    ("DEFAULT_BBR", "y"),
    ("DEFAULT_TCP_CONG", '"bbr"'),
    ("NETFILTER_XT_TARGET_HL", "y"),
)

# TCP_CONG_ADVANCED=y legt das erweiterte Cong-Menue frei; BIC/WESTWOOD/HTCP
# haben dort 'default m' und wuerden sonst als NEUE Module erscheinen, die AK3
# nicht ausliefert. Deshalb explizit abschalten (CUBIC/BBR bleiben built-in).
DISABLE = ("TCP_CONG_BIC", "TCP_CONG_WESTWOOD", "TCP_CONG_HTCP")

# Nach olddefconfig in der erzeugten .config erwartbar.
REQUIRED = (
    "CONFIG_TCP_CONG_BBR=y",
    "CONFIG_NET_SCH_FQ=y",
    'CONFIG_DEFAULT_TCP_CONG="bbr"',
    "CONFIG_NETFILTER_XT_TARGET_HL=y",
)

# Andere Default-TCP-Cong-Wahlmember entfernen, damit nur BBR Default wird.
_CHOICE_DROP = re.compile(r"^CONFIG_DEFAULT_[A-Z0-9_]+=y$")


def _force(text, key, value):
    keep = []
    for line in text.splitlines():
        if line == f"# CONFIG_{key} is not set" or line.startswith(f"CONFIG_{key}="):
            continue
        keep.append(line)
    keep.append(f"CONFIG_{key}={value}")
    return "\n".join(keep) + "\n"


def _disable(text, key):
    keep = [l for l in text.splitlines()
            if not (l.startswith(f"CONFIG_{key}=") or l == f"# CONFIG_{key} is not set")]
    keep.append(f"# CONFIG_{key} is not set")
    return "\n".join(keep) + "\n"


def _captured_config(src, state):
    values = dict(v.split("=", 1) for v in state["variables"])
    e.require("O" in values, "captured compile has no explicit output directory")
    return (Path(src) / values["O"]).resolve() / ".config"


def apply(src, label, work, state):
    src = Path(src)
    if label not in KERNELS:
        return []
    cfg = _captured_config(src, state)
    e.require(cfg.is_file(), "gecapturte .config fehlt: " + str(cfg))
    text = cfg.read_text(encoding="utf-8")
    # alte Default-Cong-Wahl (z. B. CUBIC) entfernen, dann BBR-Default setzen
    text = "\n".join(l for l in text.splitlines() if not _CHOICE_DROP.match(l)) + "\n"
    for key, value in FORCE:
        text = _force(text, key, value)
    for key in DISABLE:
        text = _disable(text, key)
    cfg.write_text(text, encoding="utf-8")
    cur = cfg.read_text(encoding="utf-8")
    for key, value in FORCE:
        e.require(f"CONFIG_{key}={value}" in cur, "netfeat-Option nicht gesetzt: " + key)
    proof = {"id": "netfeat", "rev": REV, "kernel": label}
    e.write_json(Path(work) / "NETFEAT.json", [proof])
    return [proof]


def expected(label):
    return [{"id": "netfeat", "rev": REV, "kernel": label}] if label in KERNELS else []


def verify_source(src, label, proof):
    e.require(proof == expected(label), "netfeat-Quellnachweis stimmt nicht: " + label)


def verify_build(label, work):
    """Nach dem Compile: die erzeugte .config muss die Optionen tragen."""
    if label not in KERNELS:
        return []
    cfg = Path(work) / "build" / ".config"
    e.require(cfg.is_file(), "erzeugte .config fehlt fuer netfeat-Pruefung")
    text = cfg.read_text(encoding="utf-8")
    for opt in REQUIRED:
        e.require(opt in text, "netfeat-Option nicht in erzeugter .config: " + opt)
    return list(REQUIRED)
