#!/usr/bin/env python3
"""KHush in-tree als Fix-Modul fuer den regulaeren V4-Worker.

Wird in veux_release_device.py neben fixes/rpm/wakeup angewandt und bringt das
Binder/VFS-App- und Ordner-Hiding (CONFIG_KHUSH) in die ausgelieferten Kernel.
Die Anker sind gegen den echten integrierten V4-Baum verifiziert. Die
eingefrorene Engine (veux_update_engine) wird NICHT veraendert; dieses Modul
fasst nur die Quelle im Arbeitsbaum an, wie die anderen Fix-Module.

Aktiv nur fuer freigegebene Linien (KERNELS). Die KHush-Quelle liegt gepinnt
und committet unter common/khush/payload (kein Netzwerk zur Bauzeit).
"""
import importlib.util
import shutil
from pathlib import Path

import veux_update_engine as e

KHUSH_REV = "40cc399160df1c1303c5a310215db58999e9aef5"
PAYLOAD = "common/khush/payload"
KERNELS = {"5.4.274", "5.4.280", "5.4.284", "5.4.286", "5.4.289", "5.4.292", "5.4.293", "5.4.300", "5.4.301", "5.4.302"}  # alle V4-Linien

HOOKED_INCLUDES = (
    "fs/namei.c", "fs/readdir.c", "kernel/sys.c",
    "drivers/android/binder.c", "drivers/android/binder_alloc.c",
)

# V4-angepasste Anker (gegen den echten integrierten V4-Baum verifiziert).
# Ersetzen die drei CASS-Anker, die auf der V4-Linie anders aussehen:
#  - drivers/Kconfig/Makefile: CASS hing an fgetpriority (auf V4 nicht vorhanden)
#    -> an android/ ankern (ueberall mit binder vorhanden)
#  - fs/readdir.c filldir-Hook: V4-SUSFS nutzt ilookup + susfs_is_inode_sus_path(inode)
#    -> KHush dockt via khush_vfs_should_hide_inode(inode) an
_READDIR_OLD = (
    "\tif (susfs_is_inode_sus_path(inode)) {\n"
    "\t\tiput(inode);\n\t\treturn 0;\n\t}\n\tiput(inode);"
)
_READDIR_NEW = (
    "\tif (susfs_is_inode_sus_path(inode)) {\n"
    "\t\tiput(inode);\n\t\treturn 0;\n\t}\n"
    "#ifdef CONFIG_KHUSH\n"
    "\tif (khush_vfs_should_hide_inode(inode)) {\n"
    "\t\tiput(inode);\n\t\treturn 0;\n\t}\n"
    "#endif\n\tiput(inode);"
)


def _load_base_pairs():
    """CASS-Anker (string-replace Paare) aus dem committeten khush_apply.py laden."""
    path = e.REPO / "khush_apply.py"
    e.require(path.is_file(), "khush_apply.py fehlt im Repo-Root")
    spec = importlib.util.spec_from_file_location("khush_apply", str(path))
    ka = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ka)
    return list(ka.PAIRS)


def _v4_pairs():
    pairs = []
    for rel, old, new, n in _load_base_pairs():
        if rel == "drivers/Kconfig":
            pairs.append((rel, 'source "drivers/android/Kconfig"',
                          'source "drivers/android/Kconfig"\nsource "drivers/khush/Kconfig"', 1))
        elif rel == "drivers/Makefile":
            pairs.append((rel, 'obj-$(CONFIG_ANDROID)\t\t+= android/',
                          'obj-$(CONFIG_ANDROID)\t\t+= android/\nobj-$(CONFIG_KHUSH)\t\t+= khush/', 1))
        elif rel == "fs/readdir.c" and n == 5:
            pairs.append((rel, _READDIR_OLD, _READDIR_NEW, 5))
        else:
            pairs.append((rel, old, new, n))
    return pairs


def _install_source(src):
    """Gepinnte KHush-Quelle in den Baum legen (wie der CASS-Build)."""
    pay = e.REPO / PAYLOAD
    e.require((pay / "khush_intree.c").is_file(), "KHush-Payload unvollstaendig")
    (src / "drivers" / "khush" / "core").mkdir(parents=True, exist_ok=True)
    (src / "include" / "linux").mkdir(parents=True, exist_ok=True)
    shutil.copy2(pay / "include" / "linux" / "khush.h", src / "include" / "linux" / "khush.h")
    for name in ("Kconfig", "Makefile", "khush_intree.c"):
        shutil.copy2(pay / name, src / "drivers" / "khush" / name)
    for f in sorted((pay / "core").iterdir()):
        if f.suffix in (".c", ".h"):
            shutil.copy2(f, src / "drivers" / "khush" / "core" / f.name)
    # O=-Build (getrennter Objektbaum): -I$(src)/core loest sonst nicht auf
    mk = src / "drivers" / "khush" / "Makefile"
    mk.write_text(mk.read_text().replace("-I$(src)/core", "-I$(srctree)/$(src)/core"))
    e.require("srctree)/$(src)/core" in mk.read_text(), "KHush-Makefile -I-Fix fehlgeschlagen")


def apply(src, label, work):
    src = Path(src)
    if label not in KERNELS:
        return []
    _install_source(src)
    for rel, old, new, n in _v4_pairs():
        p = src / rel
        t = p.read_text(encoding="utf-8")
        c = t.count(old)
        e.require(c == n, f"KHush-Anker {rel}: {c}x statt {n}")
        p.write_text(t.replace(old, new), encoding="utf-8")
    for rel in HOOKED_INCLUDES:
        e.require("#include <linux/khush.h>" in (src / rel).read_text(),
                  f"khush.h-Include fehlt in {rel}")
    e.require((src / "fs/readdir.c").read_text().count("khush_vfs_should_hide_inode") == 5,
              "readdir KHush-Hook nicht 5x gesetzt")
    proof = {"id": "khush-intree", "rev": KHUSH_REV, "kernel": label}
    e.write_json(Path(work) / "KHUSH-FIXES.json", [proof])
    return [proof]


def expected(label):
    return [{"id": "khush-intree", "rev": KHUSH_REV, "kernel": label}] if label in KERNELS else []


def verify_source(src, label, proof):
    e.require(proof == expected(label), "KHush-Quellnachweis stimmt nicht: " + label)


def verify_result(label, row):
    if label in KERNELS:
        e.require(row.get("khush_fixes") == expected(label),
                  "fehlender oder veralteter KHush-Fix: " + label)
