# VEUX BakaSU + SUSFS Kernel Builds

Custom 5.4 kernel builds for **Xiaomi / POCO `veux` (SM6375)** with **BakaSU**, **SUSFS**, **KHush** and **AnyKernel3** packaging.

> ## ⚠️ Only 5.4.274 has been tested on a real phone
>
> |Kernel|Status|
> |-|-|
> |**5.4.274** `fgetPriority`|✅ **Tested** on a real `veux` with stock Global `V816.0.12.0.TKCMIXM` (Android 13), 30 December 2026. Mobile network not tested|
> |**5.4.274** `Nofgetpriority`|🧪 Test version, this variant has not been started on a phone|
> |**5.4.280, 5.4.284, 5.4.286, 5.4.289, 5.4.292, 5.4.293, 5.4.300, 5.4.301, 5.4.302**|🧪 **Test versions, never started on a phone**|
> |Any kernel on a **custom ROM** or on **`peux`**|🧪 Not tested on a phone|
>
> Test versions passed every check that works without a phone (build, configuration, drivers, start in an emulator). That is **no proof** that they start on yours. Flash them only if you have an unlocked bootloader, a backup of your data, your original `boot.img` and a PC with `fastboot`.
> If you try one, please open an issue and say which kernel, variant and ROM it was and whether it started.

## Features

Each build integrates:

* **BakaSU** — KernelSU-based root, built in (driver version and UAPI: see *Supported platform*).
* **SUSFS `2.4.0`** — backported to the 5.4 base.
* **NoMount** (`maxsteeel/nomount`).
* **KHush** — in-tree, kernel-level app- and folder-hiding hooked into binder and the VFS layer, built into every lineage (`CONFIG_KHUSH=y`; version and pin: see *Available builds*).

**fgetpriority — two variants of every kernel:** the updater builds each lineage twice: `…-fgetPriority<rev>` with fgetpriority (`getpriority` hiding, aerath-stuff/fgetpriority) built in, and `…-Nofgetpriority` without it. Because fgetpriority is detectable by some scanners, pick the variant yourself. Both variants come from the same promoted sources and go through the same build, packaging and static boot checks.

Artifact names follow `VEUX_<kernel>-BakaSU<v>-SUSFS<v>-NoMount<v>-KHush<v>-fgetPriority<rev>|Nofgetpriority`.

## Supported platform

The target platform is:

* **Device:** Xiaomi / POCO `veux` (SM6375)
* **Android:** **Android 13** on stock; the ZIP also accepts custom ROMs with Android 13–17 (not tested on a phone)
* **ROM / vendor base:** **Xiaomi / POCO stock ROM / stock vendor**
<!-- veux:auto platform -->
* **BakaSU:** **35353** / `591cb528`
* **UAPI:** **7**
* **SUSFS:** **2.4.0**
* **NoMount:** **24**
* **KHush:** `47505c6b` (built into every kernel)
* **fgetpriority:** `a019fca` (built in only in the `fgetPriority` variant; every kernel is also built without it as `Nofgetpriority`)
<!-- /veux:auto -->
* **Module-load-filter:** excluded

> **Important:** Android 12 and older are **not supported**; the ZIP refuses them.

## Stock kernel vs. stock-vendor compatibility

These builds must not all be described as Xiaomi stock kernels.

* **5.4.274** is the lineage closest to the original VEUX vendor-kernel base used by this project.
* **5.4.280, 5.4.284, 5.4.286, 5.4.289, 5.4.292, 5.4.293, 5.4.300, 5.4.301 and 5.4.302** are newer VEUX-compatible Linux 5.4 lineages / stable ports.
* All are built from the **same vendor source** (dereference23 `20240619`) and the same Clang; they differ in the official Linux 5.4 updates on top.
* All get the same driver fixes for charging, RPM sleep and wakeup that run in the tested 5.4.274.
* **5.4.289** is the version Xiaomi itself ships on the EU stock ROM `OS1.0.13.0.TKCEUXM`.
* The newer kernel versions were **not released by Xiaomi as official VEUX stock kernels**.
* They are built to remain compatible with the **VEUX Android 13 stock ROM / stock vendor environment**; that was checked without a phone only.

Kernel version alone is therefore not a compatibility guarantee.

## Available builds

<!-- veux:auto table -->
|Kernel|BakaSU|UAPI|SUSFS|NoMount|KHush|Variants|Target|Config check|Validation|
|-|-|-:|-:|-:|-|-|-|-|-|
|**5.4.274**|35353 / `591cb528`|7|2.4.0|24|`47505c6b`|fgetPriority `a019fca` / Nofgetpriority|Android 13 stock; custom ROMs 13–17 (untested)|–|**STATIC BOOT PASS – another build of this kernel runs on a phone**|
|**5.4.292**|35353 / `591cb528`|7|2.4.0|24|`47505c6b`|fgetPriority `a019fca` / Nofgetpriority|Android 13 stock; custom ROMs 13–17 (untested)|–|**TEST VERSION – never started on a phone (STATIC BOOT PASS)**|
|**5.4.293**|35353 / `591cb528`|7|2.4.0|24|`47505c6b`|fgetPriority `a019fca` / Nofgetpriority|Android 13 stock; custom ROMs 13–17 (untested)|–|**TEST VERSION – never started on a phone (STATIC BOOT PASS)**|
|**5.4.300**|35353 / `591cb528`|7|2.4.0|24|`47505c6b`|fgetPriority `a019fca` / Nofgetpriority|Android 13 stock; custom ROMs 13–17 (untested)|–|**TEST VERSION – never started on a phone (STATIC BOOT PASS)**|
|**5.4.301**|35353 / `591cb528`|7|2.4.0|24|`47505c6b`|fgetPriority `a019fca` / Nofgetpriority|Android 13 stock; custom ROMs 13–17 (untested)|–|**TEST VERSION – never started on a phone (STATIC BOOT PASS)**|
|**5.4.302**|35353 / `591cb528`|7|2.4.0|24|`47505c6b`|fgetPriority `a019fca` / Nofgetpriority|Android 13 stock; custom ROMs 13–17 (untested)|–|**TEST VERSION – never started on a phone (STATIC BOOT PASS)**|
<!-- /veux:auto -->

## Validation status

All current builds (component versions above), with **KHush** built in — passed the checks below. The `fgetPriority` variant runs through the same checks right after the promotion; its result is shown in the updater run, not here:

* Build
* Packaging
* Static Android Boot v3 validation
* Emulator start of the finished `boot.img`: a test system (programs, memory, CPU hotplug, filesystems, binder, BakaSU, SUSFS and KHush interface) and the stock ramdisk up to Android's second init stage. This proves the kernel core, **not** the phone's hardware (display, modem, storage, touch, camera)
* Ramdisk-preservation validation
* AVB hash-descriptor recalculation / verification
<!-- veux:auto checks -->
* BakaSU 35353 integration checks
* UAPI 7 checks
* SUSFS 2.4.0 integration checks
* KHush source and build checks
* fgetpriority checks (built in for `fgetPriority`, absent from `Nofgetpriority`)
* Configuration check against the stock Android 13 ROM and the Android 16 custom ROM kernel (OPEN: known gap, see `common/compat/exceptions.json`; no boot test)
<!-- /veux:auto -->

**TEST VERSION** in the table means: never started on a phone. The table names a **DEVICE PASS** only for exactly the component versions, the variant and the ROM that were on the phone; the result of an earlier build does not carry over to a newer one.

A **STATIC BOOT PASS** is not the same as a **DEVICE PASS**. Static validation verifies the generated boot image structure and the known VEUX Android 13 boot layout. A DEVICE PASS requires the kernel to be flashed and successfully booted on real VEUX hardware.

### Device validation

**5.4.274 `fgetPriority`** (BakaSU 35354 / SUSFS 2.4.0 / NoMount 24 / KHush 0.2-beta.4) runs on a real VEUX with stock Global `V816.0.12.0.TKCMIXM` (30 December 2026, installed with the AnyKernel3 ZIP, checksum read back on the phone). Not tested there: mobile network. Custom ROMs, PEUX and the other kernels have not been booted on a phone yet.

An earlier **5.4.274** build — **BakaSU 35157 / UAPI 4 / SUSFS 2.3.0**, before KHush — was flashed and booted on real VEUX hardware as well. It predates the current component set.

## Installation

1. Make sure the device is **VEUX** or its Indian model **PEUX** (SM6375).
2. Unlocked bootloader. Stock: **Android 13** (MIUI 14 / HyperOS 1). Custom ROMs: Android 13–17; checked by configuration and drivers, not booted yet.
3. Keep the original `boot.img` of your ROM. It is the way back: `fastboot flash boot original.img`.
4. Pick the file (the current builds are artifacts of the GitHub Actions workflows; the published `v1.0.0-beta1` release is an older component set):

   |Phone|File|
   |-|-|
   |custom ROM, rooted or not|**AnyKernel3 ZIP** in the recovery, see below|
   |stock ROM, already rooted|**AnyKernel3 ZIP** with a kernel flasher app|
   |stock ROM, not rooted|the **`boot.img` for exactly your stock version**, see below|

   The `*_boot.img` in a build package is the one for stock Global `OS1.0.12.0.TKCMIXM` (`V816.0.12.0.TKCMIXM`). Never flash it on a custom ROM or on another stock version.
5. Flash only the file matching the intended installation method.

### First installation without root

**Custom ROM:** the ZIP needs no root and no `boot.img`. It replaces only the kernel and works with the ramdisk that is already on the phone. Boot into the recovery that came with the ROM, choose "Apply update" > "Apply from ADB" and run on the PC:

```
adb sideload VEUX-AnyKernel3.zip
```

The recovery may say that the signature check failed, because the ZIP is not signed by the ROM's maker; confirm to continue. Then reboot.

**Stock ROM:** every region has its own ramdisk and security patch, so the image has to match the version on the phone (Settings > About phone). Update to the latest version first:

|Name|Version|Name|Version|
|-|-|-|-|
|GLOBAL|`OS1.0.12.0.TKCMIXM`|RUSSIA|`OS1.0.9.0.TKCRUXM`|
|EU|`OS1.0.13.0.TKCEUXM`|TAIWAN|`OS1.0.8.0.TKCTWXM`|
|INDIA|`OS1.0.9.0.TKCINXM`|TURKEY|`OS1.0.8.0.TKCTRXM`|
|INDONESIA|`OS1.0.10.0.TKCIDXM`|CHINA|`OS1.0.10.0.TKCCNXM`|
|JAPAN|`OS1.0.8.0.TKCJPXM`|||

* Without a terminal: the workflow **VEUX Boot-Images** (Actions tab) makes the finished images; pick ROM, kernel and variant.
* Or with Python 3 on a PC or in Termux, no root needed. It loads about 34 MB from Xiaomi's server instead of the whole ROM:

```
python tools/veux_make_boot.py EU VEUX-AnyKernel3.zip
```

**Any other ROM without a working recovery:** give the same tool the https link of the full ROM zip, the zip itself or its `boot.img` instead of the name. It must be the version installed on the phone, not an incremental update.

The result is the new image and an `original-…` copy as the way back. Then, on the PC with the phone in fastboot mode:

```
fastboot flash boot boot-5.4.xxx-….img
fastboot reboot
```

After the installation:

1. Reboot and verify:

   * kernel version
   * BakaSU status
   * BakaSU driver version / UAPI
   * SUSFS version
   * root functionality

## Important

* **VEUX / PEUX (SM6375) only**; PEUX is covered by the same driver and emulator checks, not booted yet
* **Tested on a phone: only 5.4.274 `fgetPriority` on stock Global Android 13**; everything else is a test version
* Android 12 and older are **not supported**; custom ROMs with Android 13–17 are not tested on a phone
* A custom ROM may use a compatible vendor base, but that does **not** automatically make it supported
* Kernel version alone is not a compatibility guarantee
* Every kernel except 5.4.274 should be treated as test builds until real-device validation is completed
* Do not describe any of these builds as official Xiaomi stock-kernel releases

## Disclaimer

Flashing a custom kernel modifies the device boot environment. Keep a working recovery / rollback method available before installing.

Use these builds only on the intended VEUX / SM6375 target and only on the ROMs named above. For test versions, keep the way back ready.
