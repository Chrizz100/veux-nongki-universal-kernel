#!/usr/bin/env python3
"""Config gate: every V4 kernel must fit the stock base and the custom ROM base.

No device is involved, so a PASS means "the configuration has what both bases need", not "it boots".
Checked on the final .config of every build (both variants):

  stock_rom     the kernel requirements captured from the stock Android 13 ROM (VINTF level 5)
  stock_tested  every option of the 5.4.274 configuration that was running on the device
  google_r      Google's required configuration for 5.4 kernels, Android 11 (what veux launched with)
  google_s      the same for Android 12, the last 5.4 rule set Google publishes
  custom        every option of the kernel Evolution-X uses for Android 16 (dereference23 20260301)

Missing options are switched on first (ALIGN). What still differs must be listed with a reason in
common/compat/exceptions.json. "accepted" does not matter for the base; "open" is a real gap of that
kernel: the build goes on, but the kernel is not reported as fitting. Anything unlisted stops it.

The finished Image must also contain the drivers for the hardware nodes of both device trees (our zip
keeps the DTB of the installed ROM): common/compat/hardware-stock.txt and hardware-custom.txt.
The AnyKernel zip accepts Android 13 to 17; the boot.img stays for the stock ROM (stock ramdisk).
"""
import argparse
import hashlib
import json
import re
import sys
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

import veux_update_engine as e

DATA = e.REPO / "common/compat"
DIAG = e.REPO / "common/diagnostics/config-5.4.274-diag10"
ANDROID_VERSIONS = "13-17"
# peux is the Indian model; Xiaomi ships one stock dtbo.img with the device trees of both.
DEVICES = ["veux", "peux"]
GATES = ("stock_rom", "stock_tested", "google_r", "google_s", "custom")
BASES = {"stock": ("stock_rom", "stock_tested", "google_r"), "custom": ("google_s", "custom")}

ALIGN = (
    # Google's rules and the captured stock ROM requirements
    "AUDIT", "MODULES", "MODULE_UNLOAD", "MODVERSIONS", "PROFILING", "DEBUG_KERNEL", "SCHED_DEBUG",
    "STACKPROTECTOR", "STACKPROTECTOR_STRONG", "STRICT_MODULE_RWX", "HARDENED_USERCOPY",
    "ARM64_SW_TTBR0_PAN", "CRYPTO_GCM", "CRYPTO_CTR", "CRYPTO_CMAC", "CRYPTO_XCBC",
    "CRYPTO_CHACHA20POLY1305", "XFRM_MIGRATE", "USERFAULTFD", "CPUSETS", "PROC_PID_CPUSET",
    "NETFILTER_XT_TARGET_TRACE", "PPP", "PPP_BSDCOMP", "PPP_DEFLATE", "PPP_MPPE", "L2TP", "PPPOL2TP",
    "PPTP", "HID_SONY", "SONY_FF",
    # what the Android 14+ kernels have on top
    "NET_ACT_BPF", "NET_ACT_POLICE", "NET_CLS_MATCHALL", "NETFILTER_XT_MATCH_L2TP", "WIREGUARD",
    "USB_NET_CDC_NCM", "USB_NET_CDC_EEM", "USB_NET_AQC111", "USB_RTL8150", "HID_BETOP_FF",
    "JOYSTICK_XPAD_FF", "JOYSTICK_XPAD_LEDS", "EROFS_FS_PCPU_KTHREAD", "EROFS_FS_PCPU_KTHREAD_HIPRI",
    # what the device-tested 5.4.274 has and other sources may switch off
    "RCU_EXPERT", "RCU_FAST_NO_HZ", "RCU_NOCB_CPU", "BLK_DEV_RAM", "EXT4_USE_FOR_EXT2",
    "PRINT_QUOTA_WARNING", "SECURITY_SELINUX_AVC_STATS", "QCOM_RTIC", "XZ_DEC", "XZ_DEC_X86",
    "XZ_DEC_POWERPC", "XZ_DEC_IA64", "XZ_DEC_ARM", "XZ_DEC_ARMTHUMB", "XZ_DEC_SPARC",
)
# Only offered with LTO_CLANG; olddefconfig drops it again where the source is built without LTO.
ALIGN_LTO = ("CFI_CLANG",)
ALIGN_OFF = ("CFI_PERMISSIVE", "MODULE_FORCE_LOAD", "MODULE_FORCE_UNLOAD")
# Values that have to be the same as in the reference kernels.
VALUES = ("CONFIG_ARM64_PAGE_SHIFT", "CONFIG_ARM64_VA_BITS", "CONFIG_PGTABLE_LEVELS",
          "CONFIG_ANDROID_BINDER_DEVICES", "CONFIG_DEFAULT_SECURITY_SELINUX", "CONFIG_LSM")


def options(data):
    """CONFIG_* -> value; "is not set" is n."""
    found = {}
    for line in data.decode().splitlines():
        if line.startswith("CONFIG_") and "=" in line:
            key, value = line.split("=", 1)
        elif line.startswith("# CONFIG_") and line.endswith(" is not set"):
            key, value = line[2:-11], "n"
        else:
            continue
        e.require(key not in found, "duplicate config option: " + key)
        found[key] = value
    return found


def authenticate():
    sums = dict(reversed(line.split(None, 1)) for line in (DATA / "SHA256SUMS").read_text().splitlines())
    names = {p.name for p in DATA.iterdir()} - {"SHA256SUMS"}
    e.require(names == set(sums), "common/compat does not hold exactly the listed files")
    for name, digest in sums.items():
        e.require(hashlib.sha256((DATA / name).read_bytes()).hexdigest() == digest, "compat data drifted: " + name)


def google_rows(release, values):
    """(key, wanted) of the base fragment and of every conditional group that applies."""
    rows = list(options((DATA / f"google-{release}-base.config").read_bytes()).items())
    text = (DATA / f"google-{release}-conditional.xml").read_text()
    root = ET.fromstring("<rules>" + re.sub(r"<\?xml[^>]*\?>", "", text) + "</rules>")
    for group in root.iter("group"):
        conditions = group.find("conditions")
        if conditions is not None and any(
                values.get(c.findtext("key"), "n") != c.findtext("value") for c in conditions.findall("config")):
            continue
        rows += [(c.findtext("key"), c.findtext("value")) for c in group.findall("config")]
    return rows


def rom_rows(label, values):
    """The stock ROM's own matrix; ranges and strings are compared by the reviewed VINTF code."""
    if str(DIAG) not in sys.path:
        sys.path.append(str(DIAG))
    import vintf_kernel
    data = "".join(f"{k}={v}\n" for k, v in values.items()).encode()
    report = vintf_kernel.evaluate(data, kernel=label)
    e.require(report["requirements"] >= 250, "stock ROM matrix applied too few rules")
    return report["requirements"], [(f["key"], f["required"]) for f in report["failures"]]


def reference_rows(path):
    values = options(path.read_bytes())
    return [(k, v) for k, v in values.items() if v == "y" or k in VALUES]


def differences(label, data):
    """gate -> (number of rules, [(key, wanted)] that this configuration does not meet)"""
    values = options(data)
    def unmet(rows):
        return len(rows), [(k, want) for k, want in rows if values.get(k, "n") != want]
    return {"stock_rom": rom_rows(label, values),
            "stock_tested": unmet(reference_rows(DIAG / "diag09-actual.config")),
            "google_r": unmet(google_rows("r", values)),
            "google_s": unmet(google_rows("s", values)),
            "custom": unmet(reference_rows(DATA / "custom-reference.config"))}


def exception(label, gate, key, rows):
    """The entry that covers this difference, or None."""
    for row in rows:
        if (re.fullmatch(row["option"], key.removeprefix("CONFIG_")) and gate in row.get("gates", GATES)
                and label in row.get("kernels", [label])):
            return row
    return None


def evaluate(label, data):
    authenticate()
    values = options(data)
    rows = json.loads((DATA / "exceptions.json").read_text())["exceptions"]
    e.require(values.get("CONFIG_ARM64") == "y", "not an arm64 configuration")
    modules = sorted(k for k, v in values.items() if v == "m")
    e.require(not modules, "loadable modules are not shipped: " + ", ".join(modules))
    report = {"kernel": label, "config_sha256": hashlib.sha256(data).hexdigest(), "gates": {}, "device": False}
    unlisted = []
    for gate, (count, unmet) in differences(label, data).items():
        result = {"rules": count, "accepted": [], "open": []}
        for key, want in unmet:
            row = exception(label, gate, key, rows)
            if row is None:
                unlisted.append(f"{gate}: {key} is {values.get(key, 'n')}, needs {want}")
            else:
                result[row["status"]].append(key.removeprefix("CONFIG_"))
        report["gates"][gate] = result
    e.require(not unlisted, f"{label} differs from stock or custom without a reviewed reason:\n  " + "\n  ".join(unlisted))
    report["bases"] = {base: "OPEN" if any(report["gates"][g]["open"] for g in gates) else "PASS"
                       for base, gates in BASES.items()}
    return report


# SCHED_DEBUG (a stock ROM requirement) does not compile in these sources: PM() uses a macro that is
# not there. Same correction as the reviewed sched-debug-pm.patch of the device-tested 5.4.274.
SCHED_DEBUG_FIX = ("#define   PM(F, M) __PS(#F, p->F & (M))",
                   '#define   PM(F, M) SEQ_printf(m, "%-45s:%21Ld\\n", #F, (long long)(p->F & (M)))')


def fix_sched_debug(src):
    path = Path(src) / "kernel/sched/debug.c"
    text = path.read_text(encoding="utf-8")
    old, new = SCHED_DEBUG_FIX
    if text.count(old) != 1 or re.search(r"^#define\s+__PS\(", text, re.M):
        return False
    path.write_text(text.replace(old, new), encoding="utf-8")
    print("COMPAT: corrected the PM() macro in kernel/sched/debug.c", flush=True)
    return True


IR = "drivers/media/rc"


def add_ir_drivers(src):
    """Infrared sender: the stock DTB calls it "ir-spi" (Xiaomi's driver, used by the stock HAL), custom
    ROM DTBs "ir-spi-led" (mainline LIRC driver). Every source gets both, each with its own name."""
    folder = Path(src) / IR
    main = folder / "ir-spi.c"
    makefile = folder / "Makefile"
    text, make = main.read_text(encoding="utf-8"), makefile.read_text(encoding="utf-8")
    both = '\t{ .compatible = "ir-spi" },\n\t{ .compatible = "ir-spi-xiaomi" },\n'
    if (folder / "ir-spi-xiaomi.c").is_file():
        # newer source: has both drivers, but none takes the stock name
        xiaomi = folder / "ir-spi-xiaomi.c"
        old = xiaomi.read_text(encoding="utf-8")
        name = '#define IR_SPI_DRIVER_NAME\t\t"ir-spi"\n'
        e.require(old.count('\t{ .compatible = "ir-spi-xiaomi" },\n') == 1 and text.count(name) == 1
                  and '"ir-spi-led" }' in text, "infrared drivers changed")
        xiaomi.write_text(old.replace('\t{ .compatible = "ir-spi-xiaomi" },\n', both), encoding="utf-8")
        # SPI also binds by driver name, so the LIRC driver must not be called "ir-spi" any more
        main.write_text(text.replace(name, name.replace('"ir-spi"', '"ir-spi-led"')), encoding="utf-8")
    else:
        line = "obj-$(CONFIG_IR_SPI) += ir-spi.o\n"
        e.require(text.count('\t{ .compatible = "ir-spi" },\n') == 1 and make.count(line) == 1,
                  "infrared driver changed")
        main.write_text(text.replace('\t{ .compatible = "ir-spi" },\n', both), encoding="utf-8")
        makefile.write_text(make.replace(line, line[:-1] + " ir-spi-led.o\n"), encoding="utf-8")
        (folder / "ir-spi-led.c").write_bytes((DATA / "ir-spi-led.c").read_bytes())
    print("COMPAT: infrared drivers for the stock and the custom ROM device tree", flush=True)


def check_hardware(label, image):
    """Every hardware node that a driver has to serve has one in this Image."""
    data, report = Path(image).read_bytes(), {}
    for base in BASES:
        names = (DATA / f"hardware-{base}.txt").read_text().split()
        missing = [n for n in names if not re.search(rb"(?<![\w,.+-])" + re.escape(n.encode()) + rb"\0", data)]
        e.require(not missing, f"{label} has no driver for {base} ROM hardware: " + ", ".join(missing))
        report[base] = len(names)
    print(f"COMPAT {label} hardware: " + " ".join(f"{b}={n}/{n}" for b, n in report.items()), flush=True)
    return report


def open_versions(package_kernel):
    """The frozen packager locks the zip to veux with Android 13; allow DEVICES and 13 to 17 (same Image)."""
    def wrapped(image, targets, result, work, public):
        package = package_kernel(image, targets, result, work, public)
        with zipfile.ZipFile(package) as z:
            members = [(info, z.read(info)) for info in z.infolist()]
        old = b"\ndevice.name1=veux\nsupported.versions=13\n"
        names = "".join(f"device.name{i}={name}\n" for i, name in enumerate(DEVICES, 1))
        new = f"\n{names}supported.versions={ANDROID_VERSIONS}\n".encode()
        e.require([data.count(old) for info, data in members if info.filename == "anykernel.sh"] == [1],
                  "device or Android version lock changed")
        with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for info, data in members:
                z.writestr(info, data.replace(old, new) if info.filename == "anykernel.sh" else data)
        with zipfile.ZipFile(package) as z:
            e.require(z.testzip() is None and new in z.read("anykernel.sh")
                      and z.read("Image") == Path(image).read_bytes(), "invalid package after the version change")
        result.update(package_sha256=e.digest(package), android_versions=ANDROID_VERSIONS, devices=DEVICES)
        e.write_json(Path(public) / "PACKAGE-STATUS.json", result)
        print(f"PACKAGE {result['kernel']} accepts {'/'.join(DEVICES)}, Android {ANDROID_VERSIONS}", flush=True)
        return package
    return wrapped


def align_argv(src, config, values):
    argv = [Path(src) / "scripts/config", "--file", config]
    for key in ALIGN + (ALIGN_LTO if values.get("CONFIG_LTO_CLANG") == "y" else ()):
        argv += ["--enable", key]
    for key in ALIGN_OFF:
        argv += ["--disable", key]
    return argv


def show(report):
    for gate, row in report["gates"].items():
        print(f"COMPAT {report['kernel']} {gate}: {row['rules']} rules, accepted={len(row['accepted'])}, "
              f"open={','.join(row['open']) or 'none'}", flush=True)
    print(f"COMPAT_GATE {report['kernel']} " + " ".join(f"{b}={s}" for b, s in report["bases"].items()) +
          " (configuration only; DEVICE_PASS=NO)", flush=True)


def compile_checked(compile_kernel):
    """Align and check the configuration right after olddefconfig, before anything is compiled."""
    def wrapped(label, state, targets, work, jobs):
        work, original, seen = Path(work), e.run, []
        config = work / "build/.config"

        def run(argv, *args, **kwargs):
            done = original(argv, *args, **kwargs)
            if kwargs.get("log") == work / "configure.log":
                e.require(not seen, "configured twice")
                env = kwargs.get("env")
                fix_sched_debug(state["source"])
                original(align_argv(state["source"], config, options(config.read_bytes())),
                         cwd=Path(state["source"]), env=env)
                original(argv, *args, **dict(kwargs, log=work / "compat-align.log"))
                report = evaluate(label, config.read_bytes())
                show(report)
                seen.append(report)
            return done
        add_ir_drivers(state["source"])
        e.run = run
        try:
            image, result = compile_kernel(label, state, targets, work, jobs)
        finally:
            e.run = original
        e.require(len(seen) == 1, "compat gate did not run")
        e.require(e.digest(config) == seen[0]["config_sha256"], "configuration changed during the build")
        seen[0]["hardware"] = check_hardware(label, image)
        result["compat_gate"] = seen[0]
        return image, result
    return wrapped


def verify_result(label, row):
    """For the promotion: this result went through the gate with today's rules."""
    report = row.get("compat_gate")
    e.require(isinstance(report, dict) and report.get("kernel") == label, "missing compat gate result: " + label)
    e.require(set(report.get("gates", {})) == set(GATES) and set(report.get("bases", {})) == set(BASES)
              and set(report["bases"].values()) <= {"PASS", "OPEN"}
              and set(report.get("hardware", {})) == set(BASES)
              and row.get("android_versions") == ANDROID_VERSIONS
              and row.get("devices") == DEVICES, "incomplete compat gate result: " + label)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--kernel", required=True)
    parser.add_argument("config", type=Path)
    args = parser.parse_args(argv)
    try:
        show(evaluate(args.kernel, args.config.read_bytes()))
    except (e.Blocked, OSError, ValueError, KeyError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
