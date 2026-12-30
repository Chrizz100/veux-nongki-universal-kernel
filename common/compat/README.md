# Stock and custom ROM config gate

Data for `common/scripts/veux_compat_gate.py`.

| File | Origin |
|-|-|
| `google-r-*`, `google-s-*` | android.googlesource.com/kernel/configs `bd79f38685cf939ab836dd8ddd2e01506ccff47a`, `r/android-5.4` and `s/android-5.4` |
| `custom-reference.config` | dereference23/kernel_xiaomi_sm6375 tag `20260301`, `veux_defconfig`, configured with the 5.4.274 toolchain (probe run 52556009662). Evolution-X ships this kernel for Android 16. |
| `hardware-stock.txt` | active nodes of Xiaomi's `dtb.img` (Blair) + `dtbo.img` (VEUX, PEUX) that the device-tested kernel has a driver for; from CherishOS-Devices/android_device_xiaomi_veux-kernel `a664b17c` (Xiaomi kernel of 2023-03-22) |
| `hardware-custom.txt` | the same for the `veux`/`peux` device tree of dereference23 `20260301` |
| `ir-spi-led.c` | `drivers/media/rc/ir-spi.c` of dereference23 `20260301`, driver renamed to `ir-spi-led` |
| `exceptions.json` | every accepted or open difference with its reason |

The stock side uses the captured ROM matrix and the device-tested config in `common/diagnostics/config-5.4.274-diag10`.
A PASS is a statement about the configuration, not a boot test.

Nodes without a driver in our kernels and therefore not listed: debugging and crash dump helpers (coresight, mem-dump,
watchdog, tz-log, rdbg, cache error counters) and Xiaomi's sim tray, fuse and touch mode info nodes. The tested
5.4.274 runs without them.

`AnyKernel.zip` keeps the DTB and ramdisk of the installed ROM and accepts Android 13 to 17.
The `*_boot.img` of a build contains the stock Android 13 ramdisk (`V816.0.12.0.TKCMIXM`): stock ROM only.
`tools/veux_make_boot.py` makes one for any other ROM from that ROM's own `boot.img`. The active nodes of all nine
current stock ROMs (Global, EU, India, Indonesia, Japan, Russia, Taiwan, Turkey, China) are the same.
