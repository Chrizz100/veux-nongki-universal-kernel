#!/usr/bin/env python3
"""Rebuild the KernelSU/SUSFS host side of a Linux 5.4 tree from the third-party port recipe.

Why: the SUSFS host hooks of the historical lineage trees are a different dialect from the
public Linux 5.4 backport (JackA1ltman/NonGKI_Kernel_Build_2nd, also cyberc3dr/nGKI_Kernel_Build),
so an old-to-new delta of that port cannot be applied to them. Once the host files carry the
port's own dialect, every later port revision is a port-to-port update.

Recipe, in the order the port authors use it:
  1. strip   - drop everything the old integration added: blocks guarded by CONFIG_KSU*
               (the original code in their #else branch stays), the susfs sources and the
               susfs object line. Anything KSU/SUSFS-looking that is left over blocks.
  2. port    - apply susfs_patch_to_5.4.patch; a file whose context differs from the vendor
               (for example missing #include lines) falls back to a fuzzed patch(1) run that
               is accepted only if every added line is present afterwards.
  3. hooks   - run the authors' susfs_inline_hook_patches.sh (sed/grep only; reviewed).
The caller then lets the BakaSU hook contract (veux_bakasu_host_hooks) decide.
"""
from pathlib import Path
import json
import re
import shutil
import subprocess

from veux_update_engine import Blocked, require

KSU_SYMBOL = re.compile(r"\b(?:CONFIG_KSU(?:_[A-Z0-9_]+)?|KSU_[A-Z0-9_]+)\b")
DIRECTIVE = re.compile(r"^\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b(.*)$")
COMMENT = re.compile(r"/\*.*?\*/|//.*$")
TOKEN = re.compile(r"defined\s*\(\s*(\w+)\s*\)|defined\s+(\w+)|!|&&|\|\||\(|\)|\w+")
LEFTOVER = re.compile(r"susfs|SUSFS|\bksu_|\bKSU\b|CONFIG_KSU")
# Source files of the old integration that the port recreates, and lines it adds again.
OLD_SOURCES = ("fs/susfs.c", "include/linux/susfs.h", "include/linux/susfs_def.h",
               "include/linux/ksu_hook_contract.h")
OLD_LINES = {"fs/Makefile": re.compile(r"susfs", re.I)}
SKIP_DIRS = {".git", "drivers/kernelsu", "KernelSU"}


# ---- three-valued evaluation of preprocessor conditions -------------------------------------
def evaluate(condition):
    """True/False when the condition is decided by 'no CONFIG_KSU* is defined', else None."""
    tokens = [m.group(0) if not (m.group(1) or m.group(2)) else ("D", m.group(1) or m.group(2))
              for m in TOKEN.finditer(COMMENT.sub("", condition))]
    position = [0]

    def peek():
        return tokens[position[0]] if position[0] < len(tokens) else None

    def take():
        require(position[0] < len(tokens), f"incomplete preprocessor condition: {condition.strip()}")
        position[0] += 1
        return tokens[position[0] - 1]

    def name(value):
        return False if KSU_SYMBOL.fullmatch(value) else None

    def atom():
        token = take()
        if token == "!":
            inner = atom()
            return None if inner is None else not inner
        if token == "(":
            inner = disjunction()
            require(take() == ")", "unbalanced preprocessor condition")
            return inner
        if isinstance(token, tuple):
            return name(token[1])
        if token.isdigit():
            return int(token) != 0
        return name(token)

    def conjunction():
        value = atom()
        while peek() == "&&":
            take()
            other = atom()
            value = False if value is False or other is False else (None if None in (value, other) else True)
        return value

    def disjunction():
        value = conjunction()
        while peek() == "||":
            take()
            other = conjunction()
            value = True if value is True or other is True else (None if None in (value, other) else False)
        return value

    result = disjunction()
    require(peek() is None, f"unparsed preprocessor condition: {condition.strip()}")
    return result


def parse(lines):
    """Lines to a tree: ('line', text) and ('if', branches, endif_line).

    A branch is (directive, condition, body, original_line).
    """
    root, stack = [], []
    body = root
    for number, line in enumerate(lines, 1):
        m = DIRECTIVE.match(line)
        kind = m.group(1) if m else None
        if kind in ("if", "ifdef", "ifndef"):
            node = ["if", [], "#endif\n"]
            body.append(node)
            stack.append((node, body, number))
            branch = (kind, m.group(2), [], line)
            node[1].append(branch)
            body = branch[2]
        elif kind in ("elif", "else"):
            require(stack, f"line {number}: #{kind} without #if")
            branch = (kind, m.group(2), [], line)
            stack[-1][0][1].append(branch)
            body = branch[2]
        elif kind == "endif":
            require(stack, f"line {number}: #endif without #if")
            node, body, _ = stack.pop()
            node[2] = line
        else:
            body.append(("line", line))
    require(not stack, "unterminated #if block opened at line(s) " + ", ".join(str(s[2]) for s in stack))
    return root


def truth(directive, condition):
    if directive == "else":
        return True
    if directive == "ifdef":
        return evaluate(f"defined({condition.strip()})")
    if directive == "ifndef":
        inner = evaluate(f"defined({condition.strip()})")
        return None if inner is None else not inner
    return evaluate(condition)


def mentions_ksu(condition):
    return bool(KSU_SYMBOL.search(COMMENT.sub("", condition)))


def render(nodes, out, name):
    for node in nodes:
        if node[0] == "line":
            out.append(node[1])
            continue
        branches = node[1]
        if not any(mentions_ksu(c) for d, c, _, _ in branches if d != "else"):
            for _, _, body, original in branches:
                out.append(original)
                render(body, out, name)
            out.append(node[2])
            continue
        for directive, condition, body, _ in branches:
            value = truth(directive, condition)
            if value is None:
                raise Blocked(f"{name}: cannot decide '#{directive}{condition.rstrip()}' without CONFIG_KSU*")
            if value:
                render(body, out, name)
                break


def has_ksu_guard(text):
    """True when some preprocessor condition in the file names a CONFIG_KSU*/KSU_* symbol."""
    for line in text.splitlines():
        m = DIRECTIVE.match(line)
        if m and m.group(1) != "endif" and mentions_ksu(m.group(2)):
            return True
    return False


def strip_text(text, name="<text>"):
    """Remove every CONFIG_KSU*-guarded block, keeping the code of the matching #else branch."""
    out = []
    render(parse(text.splitlines(keepends=True)), out, name)
    return "".join(out)


# ---- tree level ----------------------------------------------------------------------------
def host_sources(src, skip):
    """C sources outside the KernelSU directories (the BakaSU copy is replaced, never stripped)."""
    src = Path(src)
    skipped = [Path(src, s) for s in skip]
    for path in sorted(src.rglob("*")):
        if path.suffix not in (".c", ".h", ".S") or not path.is_file() or path.is_symlink():
            continue
        if any(s == path or s in path.parents for s in skipped) or ".git" in path.parts:
            continue
        yield path


def strip_tree(src, skip=()):
    """Step 1. Returns (stripped files, leftovers). Leftovers are KSU/SUSFS-looking lines still present."""
    src = Path(src)
    skip = tuple(SKIP_DIRS) + tuple(skip)
    changed, failures = [], []
    for path in host_sources(src, skip):
        text = path.read_text(errors="surrogateescape")
        if not has_ksu_guard(text):
            continue  # nothing to strip; unrelated files may mention "KSU" or have odd conditionals
        rel = str(path.relative_to(src))
        try:
            stripped = strip_text(text, rel)
        except Blocked as error:
            failures.append(f"{rel}: {error}")
            continue
        if stripped != text:
            path.write_text(stripped, errors="surrogateescape")
            changed.append(rel)
    if failures:
        shown = "; ".join(failures[:15])
        raise Blocked(f"{len(failures)} file(s) cannot be stripped: {shown}")
    for rel in OLD_SOURCES:
        if Path(src, rel).exists():
            Path(src, rel).unlink()
            changed.append(rel + " (removed)")
    for rel, pattern in OLD_LINES.items():
        path = Path(src, rel)
        if path.is_file():
            kept = [l for l in path.read_text().splitlines(keepends=True) if not pattern.search(l)]
            if len(kept) != len(path.read_text().splitlines(keepends=True)):
                path.write_text("".join(kept))
                changed.append(rel)
    leftovers = []
    for path in host_sources(src, skip):
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            if LEFTOVER.search(line):
                leftovers.append(f"{path.relative_to(src)}:{number}: {line.strip()[:100]}")
    return changed, leftovers


# ---- step 0: take the old SUSFS/KSU hunks out by comparing with the vendor commit -----------
MARKER = re.compile(r"(?i:susfs|CONFIG_KSU|\bksu_|clean_gen1)|\bKSU\b|\bKSU_|\bSUS_|\bsus_\w|\b\w+_sus_\w|AS_FLAGS_SUS|BIT_SUS")
MAX_FUZZ = 2      # fuzz 3 would drop all three context lines of a default hunk: placement by line number only
REDUCED_CONTEXTS = ((2, 2), (1, 1), (0, 2), (2, 0))  # (lines before, lines after) a re-cut hunk must match exactly
MAX_OFFSET = 400  # a hunk found further from its expected line than this is not accepted
NEAR_LINES = 12  # unmarked hunks this close to a SUSFS hunk (or to a run of them) are part of the same restructure
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def parse_hunks(diff):
    """Hunks of a zero-context `git diff` of one file (split on \\n only: kernel sources contain ^L)."""
    hunks = []
    for line in diff.split("\n"):
        m = HUNK.match(line)
        if m:
            a, b, c, d = m.groups()
            hunks.append({"new_start": int(c), "new_count": 1 if d is None else int(d), "old": [], "new": [],
                          "no_newline": False})
        elif hunks and line.startswith("-"):
            hunks[-1]["old"].append(line[1:])
        elif hunks and line.startswith("+"):
            hunks[-1]["new"].append(line[1:])
        elif hunks and line.startswith("\\"):
            hunks[-1]["no_newline"] = True
    return hunks


def is_susfs_hunk(hunk):
    return any(MARKER.search(line) for line in hunk["old"] + hunk["new"])


def promote_conditionals(lines, hunks, chosen):
    """Also take the hunks holding #elif/#else/#endif of a conditional that has a directive in a chosen hunk,
    so a restored `#ifdef CONFIG_KSU_SUSFS` never leaves its `#endif` behind."""
    owner = {}
    for index, hunk in enumerate(hunks):
        for number in range(hunk["new_start"], hunk["new_start"] + hunk["new_count"]):
            owner[number] = index
    groups, stack = [], []
    for number, line in enumerate(lines, 1):
        m = DIRECTIVE.match(line)
        if not m:
            continue
        if m.group(1) in ("if", "ifdef", "ifndef"):
            stack.append([number])
        elif stack:
            stack[-1].append(number)
            if m.group(1) == "endif":
                groups.append(stack.pop())
    chosen, grew = set(chosen), True
    while grew:
        grew = False
        for group in groups:
            touched = {owner[n] for n in group if n in owner}
            if touched & chosen and not touched <= chosen:
                chosen |= touched
                grew = True
    return chosen


def near_hunks(hunks, picked, radius):
    """Indices of unpicked hunks lying within `radius` tree lines of a picked hunk (single pass, not chained)."""
    spans = [(hunks[i]["new_start"], hunks[i]["new_start"] + hunks[i]["new_count"]) for i in picked]
    near = set()
    for index, hunk in enumerate(hunks):
        if index in picked or hunk["no_newline"]:
            continue
        if all(l.lstrip().startswith("#include") for l in hunk["old"] + hunk["new"]):
            continue  # a changed include is more likely a real stable/device change than SUSFS restructuring
        low, high = hunk["new_start"], hunk["new_start"] + hunk["new_count"]
        if any(low <= end + radius and high >= start - radius for start, end in spans):
            near.add(index)
    return near


def brace_delta(text):
    """Net count of `{` minus `}`, outside comments, strings and character constants."""
    i, n, delta = 0, len(text), 0
    while i < n:
        c = text[i]
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] not in (c, "\n"):
                j += 2 if text[j] == "\\" else 1
            i = j + 1
        else:
            delta += (c == "{") - (c == "}")
            i += 1
    return delta


BRACE_ONLY = re.compile(r"^[{};\s]*$")


def shape_only(hunk):
    """True for a hunk that only re-indents code or adds/removes lines holding nothing but braces.

    The old SUSFS integration wrapped code in extra `{ }` blocks without any SUSFS word on the
    brace and re-indent lines. Taking back only the lines naming SUSFS leaves a lone `}` behind.
    """
    if hunk["no_newline"]:
        return False
    squeeze = lambda lines: [re.sub(r"\s+", "", l) for l in lines if not BRACE_ONLY.match(l)]
    return squeeze(hunk["old"]) == squeeze(hunk["new"])


def reverse_hunks(path, lines, chosen):
    """Write `lines` back with the chosen zero-context hunks reversed, last hunk first."""
    require(not any(h["no_newline"] for h in chosen), f"{path}: SUSFS hunk touches a missing final newline")
    for hunk in sorted(chosen, key=lambda h: h["new_start"], reverse=True):
        start, count = hunk["new_start"], hunk["new_count"]
        first = start if count == 0 else start - 1
        require(lines[first:first + count] == hunk["new"], f"{path}: hunk at line {start} does not match the tree")
        lines[first:first + count] = hunk["old"]
    Path(path).write_text("\n".join(lines), errors="surrogateescape")


def repair_shape(src, base, rel):
    """After the SUSFS hunks of a file are back, make its braces add up like the ancestor's again.

    Only when they do not: the file's shape-only hunks (see shape_only) are taken back as well.
    Returns None for a balanced file, else {"restored", "imbalance", "remaining"} (brace counts).
    """
    path = Path(src) / rel
    shown = git_out(src, "show", f"{base}:{rel}")
    require(shown.returncode == 0, f"cannot read {rel} of the ancestor")
    want = brace_delta(shown.stdout)
    have = brace_delta(path.read_text(errors="surrogateescape"))
    if have == want:
        return None
    diff = git_out(src, "diff", "--no-color", "--no-ext-diff", "--unified=0", base, "--", rel)
    require(diff.returncode == 0, f"git diff failed for {rel}: {diff.stderr[:200]}")
    chosen = [h for h in parse_hunks(diff.stdout) if shape_only(h)]
    if chosen:
        reverse_hunks(path, path.read_text(errors="surrogateescape").split("\n"), chosen)
    after = brace_delta(path.read_text(errors="surrogateescape"))
    return {"restored": len(chosen), "imbalance": have - want, "remaining": after - want}


def restore_susfs_hunks(path, hunks, radius=0):
    """Reverse the SUSFS/KSU-looking hunks (vendor -> tree) in one file; the others stay untouched.

    Works on exact line positions of the tree itself, from the last hunk to the first, and checks
    that the lines being replaced are the ones the diff says are there.
    """
    lines = Path(path).read_text(errors="surrogateescape").split("\n")
    picked = promote_conditionals(lines, hunks, {i for i, h in enumerate(hunks) if is_susfs_hunk(h)})
    near = set()
    while radius:  # a restructure is a run of hunks: each one close to the run so far belongs to it
        more = near_hunks(hunks, picked | near, radius) - near
        if not more:
            break
        near |= more
    chosen = promote_conditionals(lines, hunks, picked | near)
    near = chosen - picked
    reverse_hunks(path, lines, [hunks[i] for i in sorted(chosen)])
    return len(picked), [(hunks[i]["new_start"], (hunks[i]["old"] or hunks[i]["new"] or [""])[0].strip()[:70])
                         for i in sorted(near)]


def git_out(src, *args):
    done = subprocess.run(["git", "-C", str(src), *args], capture_output=True, text=True, errors="surrogateescape")
    return done


def patch_targets(port):
    """Existing files the port modifies (new files such as fs/susfs.c are not listed)."""
    text = Path(port).read_text(errors="surrogateescape")
    return sorted(set(re.findall(r"(?m)^diff --git a/(\S+) b/\S+\n(?!new file)", text)))


def find_vendor_base(src, probe_files, limit=200):
    """Newest first-parent ancestor of HEAD whose copy of the given files has no SUSFS text."""
    revs = git_out(src, "rev-list", "--first-parent", "-n", str(limit), "HEAD").stdout.split()
    for index, rev in enumerate(revs):
        found = git_out(src, "grep", "-q", "-i", "-e", "susfs", rev, "--", *probe_files)
        if found.returncode == 1:
            return rev, index
    return None, len(revs)


def restore_tree(src, skip=(), probe_files=(), base=None, near_files=()):
    """Step 0. Reverse the old SUSFS/KSU hunks by comparing with the tree's own vendor ancestor commit."""
    src = Path(src)
    skip = tuple(SKIP_DIRS) + tuple(skip)
    head = git_out(src, "rev-parse", "--verify", "HEAD")
    require(head.returncode == 0, "tree has no git history to compare with")
    log = git_out(src, "log", "--first-parent", "-n", "8", "--format=%h %cs %s").stdout.splitlines()
    depth = 0
    if base is None:
        require(probe_files, "no files given to recognise the SUSFS-free ancestor")
        base, depth = find_vendor_base(src, list(probe_files))
        require(base, "no ancestor commit without SUSFS found; history: " + " | ".join(log[:4]))
    allowed = {str(p.relative_to(src)) for p in host_sources(src, skip)}
    marked = git_out(src, "grep", "-l", "-I", "-i", "-E", r"susfs|CONFIG_KSU|\bksu_|\bKSU\b|\bKSU_|\bSUS_|clean_gen1",
                     "--", "*.c", "*.h", "*.S").stdout.split("\n")
    stats, total = {}, 0
    for rel in sorted(r for r in marked if r in allowed):
        if git_out(src, "cat-file", "-e", f"{base}:{rel}").returncode != 0:
            continue  # added by the old integration: removed by OLD_SOURCES, not restored
        diff = git_out(src, "diff", "--no-color", "--no-ext-diff", "--unified=0", base, "--", rel)
        require(diff.returncode == 0, f"git diff failed for {rel}: {diff.stderr[:200]}")
        hunks = parse_hunks(diff.stdout)
        if not any(is_susfs_hunk(h) for h in hunks):
            continue
        restored, near = restore_susfs_hunks(src / rel, hunks, NEAR_LINES if rel in near_files else 0)
        stats[rel] = {"hunks": len(hunks), "restored": restored + len(near), "near": near}
        shape = repair_shape(src, base, rel)
        if shape:
            stats[rel]["shape"] = shape
        total += restored + len(near)
    return {"head": head.stdout.strip()[:12], "base": base[:12], "base_depth": depth, "log": log,
            "files": stats, "restored_hunks": total,
            "kept_hunks": sum(v["hunks"] - v["restored"] for v in stats.values())}


def added_lines(section):
    return [l[1:] for l in section.splitlines() if l.startswith("+") and not l.startswith("+++") and l[1:].strip()]


def split_patch(text):
    """{path: section text} of a git-style patch."""
    sections, current, lines = {}, None, []
    for line in text.splitlines(keepends=True):
        if line.startswith("diff --git "):
            if current:
                sections[current] = "".join(lines)
            current, lines = line.split()[3][2:], []
        if current:
            lines.append(line)
    if current:
        sections[current] = "".join(lines)
    return sections


LEFTOVER_SUFFIXES = (".rej", ".orig")


def usable_patch(patch, work):
    """The port patch minus the sections for patch(1) leftovers (*.rej, *.orig).

    The authors' own tree held such files and one of their commits put their deletion into the port; no tree
    of ours has them, so git apply refuses the whole patch ("No such file or directory"). A file with such a
    suffix is never kernel source. Everything else stays byte for byte. Returns (path to use, dropped names).
    """
    patch, work = Path(patch), Path(work)
    kept, dropped = [], []
    for piece in re.split(rb"(?m)^(?=diff --git )", patch.read_bytes()):
        head = piece.split(b"\n", 1)[0].split()
        name = head[3][2:].decode(errors="surrogateescape") if piece.startswith(b"diff --git ") and len(head) > 3 else ""
        if name.endswith(LEFTOVER_SUFFIXES):
            dropped.append(name)
        else:
            kept.append(piece)
    if not dropped:
        return patch, []
    work.mkdir(parents=True, exist_ok=True)
    cleaned = work / "port-without-leftovers.patch"
    cleaned.write_bytes(b"".join(kept))
    return cleaned, dropped


def apply_port(src, patch, work):
    """Step 2. Whole-patch git apply; files whose vendor context differs fall back to fuzz with proof."""
    src, patch, work = Path(src), Path(patch), Path(work)
    check = subprocess.run(["git", "apply", "--check", "--whitespace=nowarn", str(patch)], cwd=src,
                           capture_output=True, text=True)
    failed = sorted(set(re.findall(r"^error: (.+?): patch does not apply$", check.stderr, re.M)))
    other = [l for l in check.stderr.splitlines() if l.startswith("error:") and "patch does not apply" not in l
             and "patch failed" not in l]
    require(not other, "port patch conflicts with the tree: " + "; ".join(other[:5]))
    require(check.returncode == 0 or failed, "port patch cannot be checked: " + check.stderr[:300])
    exclude = [f"--exclude={name}" for name in failed]
    run = subprocess.run(["git", "apply", "--whitespace=nowarn", *exclude, str(patch)], cwd=src,
                         capture_output=True, text=True)
    require(run.returncode == 0, "port patch apply failed: " + run.stderr[:300])
    sections = split_patch(patch.read_text())
    fuzzed, rejected = [], []
    for name in failed:
        require(name in sections, f"unknown failing file: {name}")
        piece = work / (name.replace("/", "_") + ".patch")
        piece.write_text(sections[name])
        done = run_patch(src, piece, MAX_FUZZ)
        notes = patch_notes(done.stdout)
        if done.returncode != 0:
            reject = Path(src, name + ".rej")
            retry = None
            if reject.is_file():
                saved_reject = work / (name.replace("/", "_") + ".rej")
                shutil.copy2(reject, saved_reject)
                snapshot = Path(src, name).read_bytes()
                for before, after in REDUCED_CONTEXTS:
                    again = work / (name.replace("/", "_") + f".reduced{before}{after}.patch")
                    again.write_text(reduce_context(saved_reject.read_text(errors="surrogateescape"), name,
                                                    before=before, after=after))
                    retry = run_patch(src, again, 0)  # exact context only: no fuzz on shrunken hunks
                    if retry.returncode == 0:
                        again_notes = patch_notes(retry.stdout)
                        notes = {"max_fuzz": notes["max_fuzz"], "reduced_context": f"{before}+{after}",
                                 "max_offset": max(notes["max_offset"], again_notes["max_offset"])}
                        break
                    Path(src, name).write_bytes(snapshot)
                    shutil.copy2(saved_reject, reject)
            if retry is None or retry.returncode != 0:
                rejected.append(describe_rejects(src, name, done.stdout) + (" ## reduced-context retry: " +
                                " ".join(l for l in retry.stdout.splitlines() if "FAILED" in l) if retry else ""))
                continue
            reject.unlink(missing_ok=True)
        require(notes["max_offset"] <= MAX_OFFSET, f"{name}: hunk placed {notes['max_offset']} lines from its "
                                                   f"expected position")
        text = Path(src, name).read_text()
        have = {}
        for line in text.splitlines():
            have[line] = have.get(line, 0) + 1
        need = {}
        for line in added_lines(sections[name]):
            need[line] = need.get(line, 0) + 1
        missing = [l for l, n in need.items() if have.get(l, 0) < n]
        require(not missing, f"{name}: fuzzed port apply lost added lines: {missing[:3]}")
        detail = ", ".join(f"{k} {v}" for k, v in notes.items() if v)
        fuzzed.append(f"{name} ({detail})" if detail else name)
    require(not rejected, "fuzzed port apply failed: " + " || ".join(rejected))
    for path in src.rglob("*"):
        require(path.suffix not in (".rej", ".orig") or ".git" in path.parts, f"unresolved patch output: {path}")
    return fuzzed


def run_patch(src, piece, fuzz):
    return subprocess.run(["patch", "-p1", f"-F{fuzz}", "-N", "--no-backup-if-mismatch", "-i", str(piece)], cwd=src,
                          capture_output=True, text=True)


def patch_notes(output):
    """Largest fuzz and line offset GNU patch reported while placing hunks."""
    fuzz = [int(n) for n in re.findall(r"with fuzz (\d+)", output)]
    offset = [abs(int(n)) for n in re.findall(r"offset (-?\d+) lines?", output)]
    return {"max_fuzz": max(fuzz, default=0), "max_offset": max(offset, default=0)}


def reduce_context(reject_text, name, context=2, before=None, after=None):
    """Re-cut rejected hunks into their change groups with `context` lines on each side.

    A port made for slightly different code (an extra local variable between two context lines) fails as one
    big hunk but applies as separate small ones; the caller still proves every added line is present.
    """
    before = context if before is None else before
    after = context if after is None else after
    out = [f"--- a/{name}\n", f"+++ b/{name}\n"]
    for hunk in re.split(r"(?m)^(?=@@ )", reject_text)[1:]:
        head, *body = hunk.rstrip("\n").split("\n")
        m = HUNK.match(head)
        old_at, new_at = int(m.group(1)), int(m.group(3))
        rows = [(l[:1], l[1:]) for l in body if l[:1] in (" ", "-", "+")]
        changed = [i for i, (tag, _) in enumerate(rows) if tag != " "]
        groups = []
        for i in changed:
            if groups and i - groups[-1][1] == 1:  # only directly adjacent changes stay one group
                groups[-1][1] = i
            else:
                groups.append([i, i])
        for first, last in groups:
            low, high = max(first - before, 0), min(last + after + 1, len(rows))
            skipped = rows[:low]
            old_start = old_at + sum(1 for tag, _ in skipped if tag in " -")
            new_start = new_at + sum(1 for tag, _ in skipped if tag in " +")
            piece = rows[low:high]
            old_count = sum(1 for tag, _ in piece if tag in " -")
            new_count = sum(1 for tag, _ in piece if tag in " +")
            out.append(f"@@ -{old_start},{old_count} +{new_start},{new_count} @@\n")
            out.extend(f"{tag}{text}\n" for tag, text in piece)
    return "".join(out)


def describe_rejects(src, name, output):
    """Readable account of the hunks `patch` could not place: the hunk and where its anchor lines occur."""
    reject = Path(src, name + ".rej")
    body = reject.read_text(errors="replace") if reject.is_file() else ""
    tree = Path(src, name).read_text(errors="replace").split("\n")
    parts = [f"{name}: " + " ".join(l for l in output.splitlines() if "FAILED" in l or "failed" in l)]
    for hunk in re.split(r"(?m)^(?=@@ )", body)[1:4]:
        head, *lines = hunk.rstrip("\n").split("\n")
        anchors = [l[1:] for l in lines if l[:1] in (" ", "-") and l[1:].strip()][:3]
        where = {a.strip()[:60]: [i + 1 for i, l in enumerate(tree) if l.strip() == a.strip()][:4] for a in anchors}
        parts.append(head + " | " + " / ".join(l[:110] for l in lines[:14]) + " | anchors in tree: " + json.dumps(where))
        first = next((v[0] for v in where.values() if v), None)
        if first:
            window = tree[max(first - 3, 0):first + 24]
            parts.append("tree from line %d: " % max(first - 2, 1) + " / ".join(l[:110] for l in window))
    return " ## ".join(parts)


def run_hook_script(src, script):
    """Step 3. The authors' sed/grep script; every file it reports must say 'Patched!' or 'Skipped'."""
    src, script = Path(src), Path(script)
    local = src / ".veux-susfs-inline-hooks.sh"
    shutil.copy2(script, local)
    try:
        done = subprocess.run(["bash", local.name, "./"], cwd=src, capture_output=True, text=True, timeout=600)
    finally:
        local.unlink(missing_ok=True)
    out = done.stdout + done.stderr
    require(done.returncode == 0, "inline hook script failed: " + out[-300:])
    failed = [l for l in out.splitlines() if "patch failed" in l]
    require(not failed, "inline hook script reported: " + "; ".join(failed[:3]))
    return [l.strip() for l in out.splitlines() if "Patched!" in l]


# ---- diagnostic dry run ---------------------------------------------------------------------
def port_conflicts(src, patch):
    """Files of the port that do not apply as they are (git apply --check), for reports."""
    check = subprocess.run(["git", "apply", "--check", "--whitespace=nowarn", str(patch)], cwd=src,
                           capture_output=True, text=True)
    return sorted(set(re.findall(r"^error: (.+?): patch does not apply$", check.stderr, re.M))), \
        [l for l in check.stderr.splitlines() if l.startswith("error:") and "patch does not apply" not in l
         and "patch failed" not in l][:8]


def probe(src, vendor_kernel, bakasu_kernel, port, script, work, skip=(), mirrors=()):
    """Run the whole conversion on a scratch tree and report each step; never raises.

    The BakaSU kernel directory is copied over the tree's KernelSU build directory first, as the
    updater does, so the authors' script and BakaSU's hook contract see the version being built.
    """
    from veux_bakasu_host_hooks import adapt_and_verify, check_hooks
    src, work = Path(src), Path(work)
    work.mkdir(parents=True, exist_ok=True)
    port, ignored = usable_patch(port, work)
    report = {"steps": {}, "ignored_leftovers": ignored}

    def step(name, function):
        try:
            detail = function() or {}
            status = detail.pop("status", "PASS")
            report["steps"][name] = {"status": status, **detail}
        except Exception as exc:  # diagnostic: every failure is a finding
            report["steps"][name] = {"status": "FAIL", "reason": f"{type(exc).__name__}: {exc}"[:6000]}

    def bring_bakasu():
        for target in (vendor_kernel, *mirrors):
            shutil.rmtree(target)
            shutil.copytree(bakasu_kernel, target, symlinks=True)
        return {"files": sum(1 for p in Path(vendor_kernel).rglob("*") if p.is_file())}

    def restore():
        targets = patch_targets(port)
        stats = restore_tree(src, skip, targets, near_files=set(targets))
        files = stats.pop("files")
        stats["files"] = len(files)
        stats["near_restored"] = {f: v["near"] for f, v in files.items() if v["near"]}
        stats["shape_repaired"] = {f: v["shape"] for f, v in files.items() if "shape" in v}
        stats["detail"] = {f: f"{v['restored']}/{v['hunks']}" for f, v in list(files.items())[:60]}
        stats["log"] = stats["log"][:4]
        return stats

    def strip():
        changed, leftovers = strip_tree(src, skip)
        return {"status": "WARN" if leftovers else "PASS", "changed": len(changed), "leftovers": leftovers[:40]}

    def dry_run():
        files, other = port_conflicts(src, port)
        return {"status": "WARN" if files or other else "PASS", "conflicts": files, "other": other}

    def port_apply():
        return {"fuzzed": apply_port(src, port, work)}

    def hooks():
        return {"patched": run_hook_script(src, script)}

    def contract():
        before = check_hooks(src, vendor_kernel)
        actions = adapt_and_verify(src, vendor_kernel)
        return {"problems_before_adapters": before, "adapters": actions}

    order = (("bakasu", bring_bakasu), ("restore", restore), ("strip", strip), ("port-dry-run", dry_run),
             ("port", port_apply), ("inline-hooks", hooks), ("hook-contract", contract))
    for index, (name, function) in enumerate(order):
        step(name, function)
        if report["steps"][name]["status"] == "FAIL" and name in ("bakasu", "strip", "port", "inline-hooks"):
            for later, _ in order[index + 1:]:
                if later != "port-dry-run" or name != "port":
                    report["steps"].setdefault(later, {"status": "SKIPPED", "reason": f"{name} failed"})
            break
    report["status"] = "FAIL" if any(s["status"] == "FAIL" for s in report["steps"].values()) else "PASS"
    return report


# ---- the whole conversion as the updater runs it --------------------------------------------
PORT_REPOSITORY = "https://github.com/JackA1ltman/NonGKI_Kernel_Build_2nd.git"
PORT_PATCH_PATH = "Patches/Patch/susfs_patch_to_5.4.patch"
PORT_SCRIPT_PATH = "Patches/susfs_inline_hook_patches.sh"


def port_version(patch):
    """SUSFS version the third-party 5.4 port declares (it adds include/linux/susfs_def.h)."""
    found = re.search(r'(?m)^\+#define SUSFS_VERSION "v?([^"]+)"', Path(patch).read_text(errors="replace"))
    require(found is not None, "the SUSFS 5.4 port declares no SUSFS_VERSION")
    return found[1]


def convert(src, skip, port_repo, work):
    """Old SUSFS/KSU layer out, third-party 5.4 port in. BakaSU must already be in place; its host-hook
    adapters run afterwards. Raises Blocked with the reason on any step that cannot be proven."""
    src, port_repo, work = Path(src), Path(port_repo), Path(work)
    patch, script = port_repo / PORT_PATCH_PATH, port_repo / PORT_SCRIPT_PATH
    require(patch.is_file() and script.is_file(), "SUSFS port files missing in the port repository")
    work.mkdir(parents=True, exist_ok=True)
    patch, ignored = usable_patch(patch, work)
    if ignored:
        print("SUSFS-PORT: ignored patch leftovers in the port: " + ", ".join(ignored), flush=True)
    targets = patch_targets(patch)
    report = {"ignored_leftovers": ignored, "restore": restore_tree(src, skip, targets, near_files=set(targets))}
    report["restore"]["files"] = {f: {k: v for k, v in row.items() if k != "near"} | {"near": len(row["near"])}
                                  for f, row in report["restore"]["files"].items()}
    report["restore"]["shape_repaired"] = {f: row["shape"] for f, row in report["restore"]["files"].items()
                                           if "shape" in row}
    changed, leftovers = strip_tree(src, skip)
    real = [l for l in leftovers if re.search(r"(?i)susfs|CONFIG_KSU|\bksu_", l)
            and not l.startswith(("out", "arch/mips/"))]
    require(not real, "old SUSFS/KSU layer remains after removal: " + "; ".join(real[:5]))
    report["strip"] = {"changed": len(changed)}
    report["port"] = apply_port(src, patch, work)
    report["hooks"] = run_hook_script(src, script)
    for rel in ("fs/susfs.c", "include/linux/susfs.h", "include/linux/susfs_def.h"):
        require((src / rel).is_file(), f"the port did not create {rel}")
    return report
