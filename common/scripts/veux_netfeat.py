#!/usr/bin/env python3
"""Netz-Features als Fix-Modul: BBR (+fq) und TTL/HL-Target.

Wird in veux_release_device.py neben fixes/rpm/wakeup/khush angewandt und haengt
die noetigen CONFIG-Optionen an arch/arm64/configs/veux_defconfig an. Die Quellen
(net/ipv4/tcp_bbr.c, net/sched/sch_fq.c, net/netfilter/xt_HL.c) liegen bereits im
5.4-Baum; es ist also reine Config-Aktivierung, kein Quellcode-Import. Die
eingefrorene Engine (veux_update_engine) wird NICHT veraendert.

Aktiv nur fuer freigegebene Linien (KERNELS). Kein CURRENT_BUILD-Proof-Row:
die Wirkung wird nach dem Compile direkt an der erzeugten .config geprueft.
"""
from pathlib import Path

import veux_update_engine as e

REV = "netfeat-r1"
KERNELS = {"5.4.274", "5.4.292", "5.4.293", "5.4.300", "5.4.301", "5.4.302"}
DEFCONFIG = "arch/arm64/configs/veux_defconfig"
MARKER = "# veux:netfeat BBR+fq+TTL"

# An das defconfig angehaengte Optionen. tcp_bbr.c / sch_fq.c / xt_HL.c sind im
# 5.4-Baum vorhanden; Deps fuer XT_TARGET_HL (NETFILTER, IP_NF_MANGLE,
# IP6_NF_MANGLE) sind im veux_defconfig bereits gesetzt.
APPEND = (
    "CONFIG_TCP_CONG_ADVANCED=y",
    "CONFIG_TCP_CONG_BBR=y",
    "CONFIG_NET_SCH_FQ=y",
    "CONFIG_DEFAULT_BBR=y",
    'CONFIG_DEFAULT_TCP_CONG="bbr"',
    "CONFIG_NETFILTER_XT_TARGET_HL=y",
)

# Nach olddefconfig in der erzeugten .config erwartbar (Default-Wahl + gebaute
# Optionen). TCP_CONG_ADVANCED/DEFAULT_BBR koennen von olddefconfig normalisiert
# werden; sichtbar bleiben diese vier.
REQUIRED = (
    "CONFIG_TCP_CONG_BBR=y",
    "CONFIG_NET_SCH_FQ=y",
    'CONFIG_DEFAULT_TCP_CONG="bbr"',
    "CONFIG_NETFILTER_XT_TARGET_HL=y",
)


def apply(src, label, work):
    src = Path(src)
    if label not in KERNELS:
        return []
    p = src / DEFCONFIG
    e.require(p.is_file(), "veux_defconfig fehlt: " + DEFCONFIG)
    text = p.read_text(encoding="utf-8")
    if MARKER not in text:
        block = "\n".join((MARKER, *APPEND)) + "\n"
        if not text.endswith("\n"):
            text += "\n"
        p.write_text(text + block, encoding="utf-8")
    cur = p.read_text(encoding="utf-8")
    for opt in APPEND:
        e.require(opt in cur, "netfeat-defconfig-Option fehlt: " + opt)
    proof = {"id": "netfeat", "rev": REV, "kernel": label}
    e.write_json(Path(work) / "NETFEAT.json", [proof])
    return [proof]


def expected(label):
    return [{"id": "netfeat", "rev": REV, "kernel": label}] if label in KERNELS else []


def verify_source(src, label, proof):
    e.require(proof == expected(label), "netfeat-Quellnachweis stimmt nicht: " + label)
    if label in KERNELS:
        cur = (Path(src) / DEFCONFIG).read_text(encoding="utf-8")
        for opt in APPEND:
            e.require(opt in cur, "netfeat-defconfig-Option fehlt: " + opt)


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
