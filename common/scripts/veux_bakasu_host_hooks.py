#!/usr/bin/env python3
"""Host-tree adaptations that a newer BakaSU needs on a Linux 5.4 source.

The rules are read from the BakaSU sources that are about to be built
(kernel/tools/inline_hook_check.mk), so a new upstream hook requirement shows up as a
precise "missing hook" blocker instead of a late compile or link error. Four known
differences between older ReSukiSU hosts and BakaSU 35289+ are repaired automatically.
The first three were first proven by hand in VEUX_R13_CASS_UPDATE_BUILD.yml:

* fs/stat.c        needs ksu_handle_vfs_fstat() in vfs_statx_fd() (5.4 has no vfs_fstat body)
* fs/exec.c        must not call ksu_handle_post_execve() any more; BakaSU reaches the
                   same place through the bprm_committed_creds LSM hook
* security/selinux/hooks.c  inode_doinit_with_dentry() must not be static; BakaSU calls it
                   directly when CONFIG_KALLSYMS_ALL is off
* every static symbol that BakaSU's own tools/static_export_check.mk demands to be exported
  (selinux_hide: security_dump_masked_av, context_struct_compute_av in ss/services.c). The
  makefile itself says which checks apply to this host, so a new demand needs no code change.

Every adaptation is idempotent and refuses to guess: an unexpected preimage blocks.
"""
from pathlib import Path
import re
import subprocess
import tempfile

from veux_update_engine import Blocked, require

RULE = re.compile(r"\$\(eval \$\(call (check_ksu_hook_incompatible|check_ksu_hook),"
                  r"([^,()]+),\$\(srctree\)/([^,()]+)\)\)")


def word_in(symbol, text):
    return re.search(r"(?<![A-Za-z0-9_])" + re.escape(symbol) + r"(?![A-Za-z0-9_])", text) is not None


def sources(kernel_dir, suffixes=(".c", ".h", ".mk")):
    return [p for p in sorted(Path(kernel_dir).rglob("*")) if p.is_file() and p.suffix in suffixes]


def hook_rules(kernel_dir):
    """(required, forbidden) lists of (symbol, host path) from BakaSU's own hook check."""
    text = (Path(kernel_dir) / "tools/inline_hook_check.mk").read_text()
    required, forbidden = [], []
    for kind, symbol, path in RULE.findall(text):
        (forbidden if kind == "check_ksu_hook_incompatible" else required).append((symbol, path))
    require(required, "inline_hook_check.mk lists no required hooks; BakaSU hook contract changed")
    return required, forbidden


def check_hooks(src, kernel_dir):
    """Problems the BakaSU build would stop on, as readable lines."""
    src = Path(src)
    required, forbidden = hook_rules(kernel_dir)
    problems = []
    for symbol, path in required:
        host = src / path
        if not host.is_file() or symbol not in host.read_text():
            problems.append(f"missing hook {symbol} in {path}")
    for symbol, path in forbidden:
        host = src / path
        if host.is_file() and word_in(symbol, host.read_text()):
            problems.append(f"incompatible old hook {symbol} in {path}")
    return problems


def add_vfs_fstat_hook(src, kernel_dir):
    src, kernel_dir = Path(src), Path(kernel_dir)
    stat_c = src / "fs/stat.c"
    text = stat_c.read_text()
    required, _ = hook_rules(kernel_dir)
    if ("ksu_handle_vfs_fstat", "fs/stat.c") not in required or "ksu_handle_vfs_fstat" in text:
        return None
    provided = "\n".join(p.read_text(errors="replace") for p in sources(kernel_dir, (".c", ".h")))
    for symbol in ("ksu_is_init_rc_hook_enabled", "ksu_handle_vfs_fstat"):
        require(symbol in provided, f"BakaSU does not provide {symbol}")
    anchor_decl = "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\nextern bool susfs_is_inode_sus_kstat("
    decl = ("#ifdef CONFIG_KSU_SUSFS\n"
            "extern struct static_key_true ksu_is_init_rc_hook_enabled;\n"
            "extern void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr);\n"
            "#endif\n")
    old_call = ("\t\terror = vfs_getattr(&f.file->f_path, stat,\n"
                "\t\t\t\t    request_mask, query_flags);\n"
                "\t\tfdput(f);\n")
    new_call = ("\t\terror = vfs_getattr(&f.file->f_path, stat,\n"
                "\t\t\t\t    request_mask, query_flags);\n"
                "#ifdef CONFIG_KSU_SUSFS\n"
                "\t\tif (!error && static_branch_unlikely(&ksu_is_init_rc_hook_enabled))\n"
                "\t\t\tksu_handle_vfs_fstat(fd, &stat->size);\n"
                "#endif\n"
                "\t\tfdput(f);\n")
    require(text.count(anchor_decl) == 1, "fs/stat.c: SUS_KSTAT declaration anchor not found exactly once")
    start = text.find("int vfs_statx_fd(unsigned int fd, struct kstat *stat,")
    end = text.find("EXPORT_SYMBOL(vfs_statx_fd);", start)
    require(start >= 0 and end >= 0, "fs/stat.c: vfs_statx_fd not found")
    function = text[start:end]
    require(function.count(old_call) == 1, "fs/stat.c: vfs_statx_fd has an unexpected shape")
    text = text[:start] + function.replace(old_call, new_call) + text[end:]
    text = text.replace(anchor_decl, decl + anchor_decl, 1)
    stat_c.write_text(text)
    return "fs/stat.c: ksu_handle_vfs_fstat hook added to vfs_statx_fd"


def drop_post_execve_call(src, kernel_dir):
    src, kernel_dir = Path(src), Path(kernel_dir)
    exec_c = src / "fs/exec.c"
    text = exec_c.read_text()
    if not word_in("ksu_handle_post_execve", text):
        return None
    compat = (kernel_dir / "tools/kernel_compat.mk").read_text()
    lsm = (kernel_dir / "hook/lsm_hooks.c").read_text()
    if "KSU_COMPAT_NO_POST_EXECVE_HOOK" not in compat or "ksu_handle_bprm_committed_creds" not in lsm:
        return None  # this BakaSU still wants the direct call
    definition = re.compile(r"^\s*(?:int|void)\s+ksu_handle_post_execve\s*\(", re.M)
    if any(definition.search(p.read_text(errors="replace")) for p in sources(kernel_dir, (".c",))):
        return None  # BakaSU still defines the old entry point; the host call stays valid
    old = ("\tsecurity_bprm_committed_creds(bprm);\n"
           "#ifdef CONFIG_KSU_SUSFS\n"
           "\tksu_handle_post_execve(NULL, NULL, NULL, NULL, NULL, NULL);\n"
           "#endif\n")
    require(text.count(old) == 1, "fs/exec.c: old ksu_handle_post_execve call not found in the expected form")
    text = text.replace(old, "\tsecurity_bprm_committed_creds(bprm);\n")
    require(not word_in("ksu_handle_post_execve", text), "fs/exec.c: ksu_handle_post_execve still referenced")
    exec_c.write_text(text)
    return "fs/exec.c: removed the old ksu_handle_post_execve call"


def needs_inode_doinit(kernel_dir):
    return any("extern int inode_doinit_with_dentry" in p.read_text(errors="replace")
               for p in sources(kernel_dir, (".c",)))


def export_inode_doinit(src, kernel_dir):
    src, kernel_dir = Path(src), Path(kernel_dir)
    hooks = src / "security/selinux/hooks.c"
    if not needs_inode_doinit(kernel_dir) or not hooks.is_file():
        return None
    text = hooks.read_text()
    old = "static int inode_doinit_with_dentry(struct inode *inode, struct dentry *opt_dentry)"
    new = old.removeprefix("static ")
    if text.count(old) == 0:
        return None
    require(text.count(old) == 2,
            f"security/selinux/hooks.c: expected 2 static inode_doinit_with_dentry lines, found {text.count(old)}")
    hooks.write_text(text.replace(old, new))
    return "security/selinux/hooks.c: inode_doinit_with_dentry is no longer static"


EXPORT_MACRO = re.compile(r"(?ms)^define check_symbol_export\n.*?^endef\n")
EXPORT_PROBE = ("define check_symbol_export\n"
                "  $(eval _ARG1 := $(strip $(1)))\n"
                "  $(eval _ARG2 := $(strip $(2)))\n"
                "  $(eval _ARG3 := $(strip $(3)))\n"
                "  $$(info EXPORT|$$(_ARG1)|$$(_ARG2)|$$(_ARG3))\n"
                "endef\n")


def make_check(text, src):
    """Evaluate a static_export_check.mk text against the host tree; returns the make process."""
    src = Path(src).resolve()
    mk = (src / "Makefile").read_text()
    version = {k: re.search(rf"(?m)^{k}[ \t]*=[ \t]*(\d+)", mk) for k in ("VERSION", "PATCHLEVEL")}
    require(all(version.values()), "host Makefile has no VERSION/PATCHLEVEL")
    with tempfile.TemporaryDirectory() as tmp:
        probe = Path(tmp, "check.mk")
        probe.write_text(text + "\nall:\n\t@true\n")
        return subprocess.run(
            ["make", "-s", "-f", str(probe), f"srctree={src}", "REPO_NAME=BakaSU", "all",
             *(f"{k}={m.group(1)}" for k, m in version.items())],
            capture_output=True, text=True, timeout=120)


def export_checked_statics(src, kernel_dir):
    src, kernel_dir = Path(src).resolve(), Path(kernel_dir)
    mk = kernel_dir / "tools/static_export_check.mk"
    if not mk.is_file() or not (src / "Makefile").is_file():
        return None
    text = mk.read_text()
    require(EXPORT_MACRO.search(text), "static_export_check.mk: the check_symbol_export macro changed")
    probe = make_check(EXPORT_MACRO.sub(lambda m: EXPORT_PROBE, text, count=1), src)
    require(probe.returncode == 0, "static_export_check.mk cannot be evaluated: " + probe.stderr[-300:])
    changed = {}
    for line in probe.stdout.splitlines():
        if not line.startswith("EXPORT|"):
            continue
        parts = line.split("|", 3)
        require(len(parts) == 4, f"static_export_check.mk: unreadable check line {line!r}")
        _, symbol, path, name = parts
        host = Path(path)
        require(host.is_file() and host.resolve().is_relative_to(src), f"static export check names {path}, not a host file")
        rel, body = host.relative_to(src), host.read_text()
        if symbol not in body:
            continue
        require(symbol.startswith("static "), f"{rel}: {symbol!r} is not a plain static declaration")
        exported = symbol.removeprefix("static ").lstrip()
        pattern = re.compile(r"(?m)^([ \t]*)" + re.escape(symbol))
        found = len(pattern.findall(body))
        require(1 <= found == body.count(symbol) <= 3, f"{rel}: unexpected layout of {symbol!r} ({found} line starts, "
                f"{body.count(symbol)} occurrences)")
        host.write_text(pattern.sub(lambda m: m.group(1) + exported, body))
        changed.setdefault(str(rel), []).append(name.split()[0])
    if not changed:
        return None
    verdict = make_check(text, src)
    require(verdict.returncode == 0, "BakaSU static export check still fails after the export adaptation: "
            + (verdict.stdout + verdict.stderr)[-400:])
    return "; ".join(f"{rel}: no longer static: {', '.join(names)}" for rel, names in changed.items())


ADAPTERS = (add_vfs_fstat_hook, drop_post_execve_call, export_inode_doinit, export_checked_statics)


def adapt_and_verify(src, kernel_dir):
    """Apply the known adaptations, then require BakaSU's whole hook contract to hold."""
    actions = [a for a in (fn(src, kernel_dir) for fn in ADAPTERS) if a]
    problems = check_hooks(src, kernel_dir)
    hooks = Path(src, "security/selinux/hooks.c")
    if hooks.is_file() and needs_inode_doinit(kernel_dir) and \
            "static int inode_doinit_with_dentry" in hooks.read_text():
        problems.append("inode_doinit_with_dentry is still static in security/selinux/hooks.c")
    if problems:
        raise Blocked("BakaSU host hooks cannot be satisfied automatically: " + "; ".join(problems))
    return actions
