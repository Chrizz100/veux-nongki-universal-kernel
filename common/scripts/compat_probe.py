#!/usr/bin/env python3
"""TEMPORARY probe: run the real worker up to olddefconfig, print the configs, stop."""
import base64, gzip, shutil, subprocess, sys
from pathlib import Path
import veux_auto_follow as a
import veux_update_engine as e

ALIGN = """USERFAULTFD NET_ACT_BPF NET_ACT_POLICE NET_CLS_MATCHALL XFRM_MIGRATE CPUSETS WIREGUARD
CRYPTO_CHACHA20POLY1305 CRYPTO_XCBC CRYPTO_CMAC CRYPTO_CTR CRYPTO_GCM TRACE_GPU_MEM HID_BETOP_FF SONY_FF
JOYSTICK_XPAD_FF JOYSTICK_XPAD_LEDS USB_NET_AQC111 USB_NET_CDC_EEM USB_RTL8150 EROFS_FS_PCPU_KTHREAD
EROFS_FS_PCPU_KTHREAD_HIPRI AUDIT MODULES MODULE_UNLOAD MODVERSIONS PROFILING DEBUG_KERNEL SCHED_DEBUG
STACKPROTECTOR STACKPROTECTOR_STRONG STRICT_MODULE_RWX CFI_CLANG""".split()

def dump(tag, path):
    data = base64.b64encode(gzip.compress(Path(path).read_bytes(), 9)).decode()
    print(f"@@BEGIN {tag}")
    for i in range(0, len(data), 200):
        print("@@ " + data[i:i+200])
    print(f"@@END {tag}", flush=True)

def main():
    variant, rest = a.take_variant(sys.argv[1:])
    label = rest[rest.index("--kernel") + 1]
    a.install_git_retry(); a.install_susfs_port(); a.install_bakasu_normalizer()
    device = a.install_host_hooks()
    a.install_variant(device, variant)
    real = e.run
    def run(argv, *args, **kw):
        out = real(argv, *args, **kw)
        log = kw.get("log")
        if log is not None and Path(log).name == "configure.log":
            argv = [str(x) for x in argv]
            src = Path(argv[argv.index("-C") + 1]); build = Path(log).parent / "build"
            dump(label + "-before", build / ".config")
            conf = [src / "scripts/config", "--file", build / ".config"]
            for k in ALIGN: conf += ["--enable", k]
            conf += ["--disable", "CFI_PERMISSIVE"]
            real(conf, cwd=src, env=kw.get("env"))
            real(argv, env=kw.get("env"), log=Path(log).with_name("align.log"))
            dump(label + "-after", build / ".config")
            if label in ("5.4.274", "5.4.302"):
                for tag in ("20260301", "20250711", "20240619"):
                    ref = Path(log).parent / ("ref" + tag)
                    subprocess.run(["git", "clone", "-q", "--depth", "1", "-b", tag,
                        "https://github.com/dereference23/kernel_xiaomi_sm6375.git", str(ref)], check=True)
                    ro = Path(log).parent / ("refout" + tag); ro.mkdir()
                    av = [str(ref) if x == str(src) else ("O=" + str(ro) if x.startswith("O=") else x) for x in argv]
                    av = ["veux_defconfig" if x == "olddefconfig" else x for x in av]
                    real(av, env=kw.get("env"), log=Path(log).with_name(f"ref{tag}.log"))
                    dump(f"ref{tag}-by-{label}", ro / ".config")
                    shutil.rmtree(ref)
            raise e.Blocked("PROBE DONE")
        return out
    e.run = run
    sys.argv = ["veux_release_device.py", "worker", *rest]
    return device.main()
main()
