#!/usr/bin/env python3
"""Start a finished boot.img in QEMU and check that the kernel really boots.

Two starts with the kernel of the very boot.img that is published:
  system  a small test system (common/emulator): programs, memory, CPU hotplug, filesystems, binder,
          and the BakaSU/SUSFS interface with their version numbers
  stock   the ramdisk of the boot.img itself: Xiaomi's init has to load the SELinux policy of the ROM and
          reach its second stage

The emulated machine is a generic ARM board. It proves the kernel core, not the phone's hardware: display,
modem, storage, touch, camera and Qualcomm's firmware do not exist there, so their drivers never run. Measured
by destroying 100 kB of a good kernel at ten places: found in the five where code of the core was hit, not in
the other five. DEVICE_PASS stays NO.

The kernel has no console for that board, so its messages are read from the guest memory.
"""
import argparse
import json
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

import veux_update_engine as e

DATA = e.REPO / "common/emulator"
RAM_BASE, RAM_MB = 0x40000000, 1536
BAD = re.compile(r"Kernel panic|kernel BUG at|Internal error|\bOops\b|\bBUG:|WARNING: CPU|CFI failure|"
                 r"Unable to handle kernel|soft lockup|hard LOCKUP|rcu.*detected stall|stack-protector|"
                 r"VFS: Unable to mount|Attempted to kill init")
STOCK_STEPS = ("init first stage started", "SELinux: Loaded policy", "init second stage started", "starting service 'recovery'")
TESTS = {"programs_32bit", "programs_parallel", "memory", "two_cpus", "cpu_off_and_on", "programs_64bit",
         "ext4_write", "overlay_write", "network_loopback", "binder_control", "memory_pressure_psi",
         "bakasu_answers", "susfs_answers", "khush_answers", "app_gets_no_root",
         *("filesystem_" + f for f in ("ext4", "f2fs", "erofs", "fuse", "overlay", "incremental-fs", "vfat")),
         *("mount_" + f for f in ("binder", "selinuxfs", "cgroup2", "bpf", "configfs", "pstore"))}


def split_boot(path):
    data = Path(path).read_bytes()
    e.require(data[:8] == b"ANDROID!" and struct.unpack_from("<I", data, 40)[0] == 3, "emulator: not a v3 boot.img")
    kernel, ramdisk = struct.unpack_from("<II", data, 8)
    start = 4096 + -(-kernel // 4096) * 4096
    return data[4096:4096 + kernel], data[start:start + ramdisk]


def cpio(entries):
    out, number = b"", 0
    for name, data, mode, device in [*entries, ("TRAILER!!!", b"", 0, (0, 0))]:
        number += 1
        raw = name.encode() + b"\0"
        out += ("070701" + "".join("%08X" % v for v in (
            number, mode, 0, 0, 1, 0, len(data), 0, 0, *device, len(raw), 0))).encode() + raw
        out += b"\0" * (-len(out) % 4) + data
        out += b"\0" * (-len(out) % 4)
    return out


def test_system(busybox, clang, work):
    probe = Path(work) / "probe"
    e.run([clang, "--target=aarch64-linux-gnu", "-O1", "-ffreestanding", "-fno-stack-protector", "-nostdlib", "-static",
           "-fuse-ld=lld", "-Wall", "-Werror", "-o", probe, DATA / "probe.c"])
    folder, program = stat.S_IFDIR | 0o755, stat.S_IFREG | 0o755
    return cpio([*((d, b"", folder, (0, 0)) for d in ("bin", "dev", "proc", "sys", "tmp", "m")),
                 *(("dev/" + n, b"", stat.S_IFCHR | 0o666, d) for n, d in
                   (("null", (1, 3)), ("zero", (1, 5)), ("urandom", (1, 9)), ("kmsg", (1, 11)))),
                 ("dev/l0", b"", stat.S_IFBLK | 0o600, (7, 0)),
                 ("bin/busybox", Path(busybox).read_bytes(), program, (0, 0)),
                 ("bin/probe", probe.read_bytes(), program, (0, 0)),
                 ("init", (DATA / "init.sh").read_bytes(), program, (0, 0))])


def read_messages(ram):
    """The printk ring buffer (5.4 record format) that starts with the first boot message."""
    best, at = [], -1
    while True:
        at = ram.find(b"Booting Linux on physical CPU", at + 1)
        if at < 0:
            return best
        pos, rows = at - 16, []
        while 0 <= pos < len(ram) - 16:
            stamp, size, text, _, _, level = struct.unpack_from("<QHHHBB", ram, pos)
            if size < 16 or size % 4 or text > size - 16 or stamp > 10 ** 13:
                break
            rows.append("[%11.6f] <%d> %s" % (stamp / 1e9, level >> 5, ram[pos + 16:pos + 16 + text].decode("utf8", "replace")))
            pos += size
        best = max(best, rows, key=len)


def boot(kernel, initrd, work, done, seconds):
    """Run until done(messages) or a fatal message; returns the kernel messages."""
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp = Path(tmp)
        (tmp / "Image").write_bytes(kernel)
        (tmp / "initrd").write_bytes(initrd)
        # A unix socket path is limited to about 100 characters.
        with tempfile.TemporaryDirectory(prefix="veuxqmp") as short:
            address = short + "/q"
            process = subprocess.Popen(
                ["qemu-system-aarch64", "-M", "virt,gic-version=3,virtualization=on", "-cpu", "cortex-a76", "-smp", "2",
                 "-m", str(RAM_MB), "-display", "none", "-serial", "none", "-monitor", "none", "-nic", "none", "-no-reboot",
                 "-qmp", f"unix:{address},server,nowait", "-action", "panic=pause,shutdown=pause",
                 "-kernel", tmp / "Image", "-initrd", tmp / "initrd", "-append",
                 "printk.devkmsg=on androidboot.hardware=qcom androidboot.slot_suffix=_a"])
            try:
                end = time.monotonic() + 30
                link = socket.socket(socket.AF_UNIX)
                while True:
                    try:
                        link.connect(address)
                        break
                    except OSError:
                        e.require(process.poll() is None and time.monotonic() < end, "emulator: QEMU did not start")
                        time.sleep(0.2)
                link.settimeout(120)
                stream = link.makefile("rw")

                def ask(command, **arguments):
                    stream.write(json.dumps({"execute": command, "arguments": arguments}) + "\n")
                    stream.flush()
                    while True:
                        reply = json.loads(stream.readline())
                        e.require("error" not in reply, f"emulator: {reply.get('error')}")
                        if "return" in reply:
                            return reply["return"]
                stream.readline()
                ask("qmp_capabilities")
                end = time.monotonic() + seconds
                while True:
                    time.sleep(5)
                    running = ask("query-status")["status"] == "running"
                    ask("pmemsave", val=RAM_BASE, size=RAM_MB << 20, filename=str(tmp / "ram"))
                    rows = read_messages((tmp / "ram").read_bytes())
                    if not running or time.monotonic() > end or done(rows) or any(BAD.search(x) for x in rows):
                        return rows
            finally:
                process.kill()
                process.wait()


def judge_system(rows, bakasu=None, susfs=None, khush=None):
    faults = [x for x in rows if BAD.search(x)]
    text = "\n".join(rows)
    passed = set(re.findall(r"VEUXTEST PASS (\S+)", text))
    faults += re.findall(r"VEUXTEST (FAIL .*)", text)
    if "VEUXTEST END" not in text:
        faults.append("the test system did not reach its end; last message: " + (rows[-1] if rows else "none"))
    faults += ["test did not run: " + t for t in sorted(TESTS - passed) if f"FAIL {t}:" not in text]
    info = dict(re.findall(r"(bakasu|uapi|susfs|khush_ver)=(\S+)", text))
    for name, wanted in (("bakasu", bakasu), ("susfs", susfs), ("khush_ver", khush)):
        if wanted is not None and info.get(name, "").lstrip("v") != str(wanted).lstrip("v"):
            faults.append(f"{name} answers {info.get(name)}, expected {wanted}")
    return faults, info, sorted(passed & TESTS)


def judge_stock(rows):
    faults = [x for x in rows if BAD.search(x)]
    return faults + ["stock init did not get to: " + s for s in STOCK_STEPS if not any(s in x for x in rows)]


def check_stock(boot_img, work, label="kernel", seconds=300):
    """The second start alone: does the ramdisk of this boot.img get to Android's second init stage?"""
    kernel, ramdisk = split_boot(boot_img)
    rows = boot(kernel, ramdisk, work, lambda r: not judge_stock(r), seconds)
    (Path(work) / "emulator-stock.log").write_text("\n".join(rows) + "\n")
    faults = judge_stock(rows)
    e.require(not faults, f"emulator {label}, stock ramdisk: " + "; ".join(faults[:6]))


def check(boot_img, busybox, clang, work, label="kernel", bakasu=None, susfs=None, khush=None, seconds=300):
    work = Path(work)
    kernel, _ = split_boot(boot_img)
    rows = boot(kernel, test_system(busybox, clang, work), work, lambda r: any("VEUXTEST END" in x for x in r), seconds)
    (work / "emulator-system.log").write_text("\n".join(rows) + "\n")
    faults, info, passed = judge_system(rows, bakasu, susfs, khush)
    e.require(not faults, f"emulator {label}, test system: " + "; ".join(faults[:6]))
    check_stock(boot_img, work, label, seconds)
    print(f"EMULATOR {label}=PASS tests={len(passed)}/{len(TESTS)} {json.dumps(info)} stock-init=second-stage; DEVICE_PASS=NO",
          flush=True)
    return {"kernel": label, "boot_sha256": e.digest(boot_img), "tests": passed, "stock_init": "second-stage",
            "versions": info, "status": "PASS"}


def khush_version():
    found = re.findall(r'^#define KHUSH_VERSION\s+"([^"]+)"', (e.REPO / "common/khush/payload/core/core.h").read_text(), re.M)
    e.require(len(found) == 1, "KHush payload has no version")
    return found[0]


def static_boot_and_start(static_boot):
    """Extend the engine's static check: start the image it has just made."""
    def wrapped(image, result, work):
        static_boot(image, result, work)
        work = Path(work)
        clang = sorted(work.glob("source-work/**/clang-r416183b/bin/clang"))
        e.require(len(clang) >= 1, "emulator: the kernel's clang was not found")
        expected = result["expected_versions"]
        result["emulator"] = check(work / "static/boot.img", work / "ak3/tools/busybox", clang[0], work,
                                   result["kernel"], expected["resukisu"], expected["susfs"], khush_version())
    return wrapped


def verify_result(label, row):
    """For the promotion: the published boot.img is the one that was started."""
    report = row.get("emulator") or {}
    e.require(report.get("status") == "PASS" and report.get("kernel") == label
              and report.get("boot_sha256") == row.get("static_boot_sha256")
              and set(report.get("tests", ())) == TESTS, "missing or incomplete emulator start: " + label)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("boot_img", type=Path)
    p.add_argument("--busybox", type=Path)
    p.add_argument("--stock-only", action="store_true", help="only the start with the ramdisk of the boot.img")
    p.add_argument("--clang", default="clang")
    p.add_argument("--work", type=Path, required=True)
    a = p.parse_args(argv)
    try:
        if a.stock_only:
            check_stock(a.boot_img, a.work, a.boot_img.name)
            print(f"EMULATOR {a.boot_img.name} stock-init=second-stage; DEVICE_PASS=NO")
            return 0
        e.require(a.busybox is not None, "--busybox is missing")
        check(a.boot_img, a.busybox, a.clang, a.work, a.boot_img.name)
    except (e.Blocked, OSError, ValueError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
