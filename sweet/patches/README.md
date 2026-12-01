# sweet-r-oss: Upstream 4.14.180 -> 4.14.190

`0001-upstream-4.14.180-to-4.14.190.patch` ist der Stable-Diff `v4.14.180..v4.14.190`
(gregkh/linux), 3-Way auf den Xiaomi-Tree `MiCode/Xiaomi_Kernel_OpenSource`,
Branch `sweet-r-oss`, **Commit `758bb7ef50af360e728662a1ed3b3a1b977a2f13`** angewendet
und mit aufgeloesten Konflikten exportiert. Er passt nur auf genau diesen Commit.

Der Xiaomi-Tree ist ein Squash-Import ohne Stable-Historie, ein normaler `git merge`
ist deshalb nicht moeglich (`refusing to merge unrelated histories`).

## Aufgeloeste Konflikte (21 Dateien)

Bei diesen Dateien gilt die Xiaomi-/CAF-Version, die Stable-Aenderung wurde **nicht** uebernommen:

| Datei(en) | Grund |
|---|---|
| `include/linux/mod_devicetable.h`, `include/uapi/linux/input-event-codes.h`, `include/uapi/linux/xfrm.h` | Qualcomm-/Android-UAPI (`SW_MAX`, `XFRMA_*`) muss mit Userspace uebereinstimmen |
| `drivers/net/ethernet/stmicro/stmmac/*`, `drivers/scsi/ufs/ufs-qcom.c`, `drivers/mmc/host/sdhci-msm.c`, `net/qrtr/qrtr.c`, `drivers/usb/gadget/*` | CAF-spezifischer Code (IPA, Debug-Dumps, QRTR-API, UAC1) |
| `sound/core/rawmidi.c`, `sound/core/compress_offload.c`, `drivers/block/loop.c` | Xiaomi hat die Fixes bereits in anderer Form (z.B. `realloc_mutex`, `kill_bdev`) |
| `drivers/mmc/core/block.c`, `drivers/mmc/core/sdio.c` | Xiaomi hat keinen RPMB-Chardev; `MMC_EMBEDDED_SDIO` ist vendor-spezifisch |
| `arch/arm64/kernel/vmlinux.lds.S` | `.altinstr_replacement` bleibt wie bei Xiaomi |
| `fs/f2fs/xattr.c`, `fs/f2fs/xattr.h` | Xiaomi-f2fs ist neuer (4.19-API); Stable-Fix `XATTR_SIZE(xnid, inode)` passt nicht 1:1 -> **Luecke**, siehe unten |

Zusaetzlich verworfen: `drivers/scsi/ufs/ufshcd.c` (Stable-Fix `ufshcd_release(hba)` kollidiert mit
Xiaomis `ufshcd_release_all(hba)`; Compile-Fehler bzw. doppeltes Release).

Beide Seiten behalten: `drivers/block/virtio_blk.c` (PFK-Felder + `refcount_t refs`),
`Documentation/devicetree/bindings/usb/dwc3.txt`.

## Bekannte Luecken

- f2fs-xattr-Fix (`XATTR_SIZE(xnid, inode)`, Race beim Lesen von `i_xattr_nid`) nicht portiert.
- Weitere Stable-Fixes in den oben genannten Dateien fehlen; keine Sicherheitsgarantie fuer 4.14.190.

## 0002-gsi-genksyms-packed-params.patch

Eigenstaendiger Vendor-Fix (auch ohne Upstream noetig): In `include/linux/msm_gsi.h` und
`drivers/platform/msm/gsi/gsi.c` steht `__packed` in Typ-Verwendungen (`union __packed X val`).
genksyms (MODVERSIONS) kann das nicht parsen; nach dem Syntaxfehler fehlt der CRC von
`gsi_write_channel_scratch`, der Linker meldet `dangerous relocation` (GNU ld) bzw.
`cannot be used against symbol __crc_...` (lld). Der Fix entfernt `__packed` nur an
Verwendungen, nicht an den Definitionen. Der unveraenderte Tree hat denselben Fehler.

## Build-Status (lokal geprueft, Proton-clang 13, Ubuntu 24.04, gcc 13)

- 0001 + 0002 auf `758bb7ef`: vollstaendiger Build, `Image.gz-dtb` (30 MB), `Linux version 4.14.190`.
- Linken mit **`LD=ld.lld`** (Paket `lld`): GNU ld scheitert im Original und im gepatchten Tree
  an `relocation truncated ... against .bss.rtic` (SELinux/RTIC), lld nicht.
- `CC` explizit auf Proton-clang setzen; Host-Tools mit `HOSTCC=gcc HOSTCFLAGS=-fcommon`.
- Nicht getestet: BakaSU, SUSFS, NoMount, defconfig-Zusaetze, Boot auf dem Geraet.

## Abgleich mit der Geraete-ROM (boot.img, Android 13, Kernel 4.14.190)

- Touch: `vendor.panel.touch_vendor = 2` = Goodix GT9896. `sweet-r-oss` bringt den Treiber `gt9896`
  mit (gleiche DT-Kennung `goodix,gt9896` wie der K6-Treiber der ROM). Branch `sweet_k6a-r-oss` ist
  ein anderes Geraet (Redmi Note 12 Pro) und wird nicht verwendet.
- Boot-Image: Header v2, kein A/B, Boot-Partition `/dev/block/bootdevice/by-name/boot`,
  DTB-Bereich getrennt (Basis-DTBs), Geraete-Overlay liegt in der dtbo-Partition.
- Aus der ROM-Config uebernommen: `CONFIG_CMDLINE` mit `cgroup_disable=pressure`,
  Kernel-LMK aus, `ZRAM_WRITEBACK=y`. Nicht in den oeffentlichen Quellen vorhanden
  (MIUI 14): `SF_BINDER`, `MILLET`, `MIHW`, `MI_RECLAIM`, `UFSHPB`, `UFSTW`.

## 0003-arm64-lds-rtic-bss-in-bss.patch (Ursache des Bootloops)

Im Linkerskript `arch/arm64/kernel/vmlinux.lds.S` stand `RTIC_BSS` in einem zweiten
`.bss`-Ausgabeabschnitt hinter `_end`. GNU ld (mit dem Xiaomi den ROM-Kernel baut) fuegt
gleichnamige Ausgabeabschnitte zusammen, `ld.lld` nicht. Mit lld lag `.bss.rtic`
(u.a. `selinux_enforcing_boot`) **hinter `_end`**: ausserhalb des Kernel-Images, nicht
reserviert, nicht genullt. Ergebnis: Bootloop, auch ohne BakaSU/SUSFS/NoMount.
Der Patch legt `.bss.rtic` innerhalb von `__bss_start..__bss_stop` ab. `boot_audit.py`
prueft das jetzt anhand der `System.map` (Check "Linker-Layout").

## Befund: Stock-Module (MIUI 14, Android 13) passen zu keinem oeffentlichen Branch

Aus dem pstore-Log: alle 37 Vendor-Module (Audio, WLAN, Fingerabdruck, exfat) werden mit
"disagrees about version of symbol module_layout" abgelehnt. Gemessene CRC von module_layout
(nur kernel/module.c mit exakter ROM-Config uebersetzt):

| Quelle | module_layout |
|---|---|
| ROM-Kernel (aus boot.img ausgelesen) | 0xe3ee273e |
| sweet-r-oss | 0x43849fdb |
| sweet_k6a-r-oss, courbet-r-oss, phoenix-r-oss | 0xc067e47d |

Die Config ist nicht die Ursache (gleiche CRC mit exakter ROM-Config). Der Android-13-Quellstand
von Xiaomi ist nicht oeffentlich.

`0004-module-force-vendor-crc.patch` (experimentell, NICHT im Workflow): laedt Module trotz
CRC-Abweichung (wie `modprobe --force`). Funktioniert nur, wenn die von den Modulen benutzten
Strukturen gleich aufgebaut sind; nur mit `fastboot boot` testen.
