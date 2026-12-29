# Stock and custom ROM config gate

Data for `common/scripts/veux_compat_gate.py`.

| File | Origin |
|-|-|
| `google-r-*`, `google-s-*` | android.googlesource.com/kernel/configs `bd79f38685cf939ab836dd8ddd2e01506ccff47a`, `r/android-5.4` and `s/android-5.4` |
| `custom-reference.config` | dereference23/kernel_xiaomi_sm6375 tag `20260301`, `veux_defconfig`, configured with the 5.4.274 toolchain (probe run 52556009662). Evolution-X ships this kernel for Android 16. |
| `exceptions.json` | every accepted or open difference with its reason |

The stock side uses the captured ROM matrix and the device-tested config in `common/diagnostics/config-5.4.274-diag10`.
A PASS is a statement about the configuration, not a boot test.
