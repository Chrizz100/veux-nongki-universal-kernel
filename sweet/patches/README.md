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

## 0009-stock-struktur-aufbau.patch (und 0005): Aufbau der Strukturen

Die Vendor-Module werden trotz abweichender CRCs geladen. Das geht nur gut, wenn die
Strukturen gleich aufgebaut sind. Das war bis Dezember 2026 nicht der Fall:

- `0005-migt-hooks.patch` legte `struct migt_task_info` mitten in `task_struct`. Alle
  Felder dahinter (z.B. `pid`, `comm`) lagen 16 Byte weiter hinten als im Stock-Kernel.
  Jetzt steht das Feld ganz am Ende.
- Xiaomis Android-13-Kernel hat Felder, die in `sweet-r-oss` fehlen: `critical_rt_task` und
  `sf_binder_task` (`task_struct`), `sysctl_tcp_default_init_rwnd` (`netns_ipv4`),
  Binder-/Speicherzeiten (`task_delay_info`), `is_ext4` (`bio_crypt_ctx`). Die Felder sind
  nur angelegt, sie werden nicht benutzt.

Beleg: genksyms-CRCs aus dem originalen boot.img (V14.0.9.0.TKFMIXM; Indien V14.0.1.0 ist
gleich). `sweet/tools/struktur_pruefen.py` vergleicht sie bei jedem Bau. Uebrig bleiben nur
Unterschiede in Block-, BPF- und fscrypt-Strukturen; Audio, WLAN und Fingerabdruck benutzen
sie nur als Zeiger.

## 0010-focaltech-touch-ln8000.patch: zweiter Touchscreen, zweiter Ladechip

Das sweet wird mit unterschiedlichen Bauteilen ausgeliefert. Der Stock-Kernel hat Treiber fuer
beide Varianten, `sweet-r-oss` nur fuer Goodix GT9896 und BQ2597x. Quelle der fehlenden Treiber:
crdroidandroid/android_kernel_xiaomi_sm6150, Commit `e03e5ba2`. Anpassungen:

- Bildschirm-Benachrichtigung auf die Schnittstelle von `sweet-r-oss` (`drm_notifier.h`)
- automatisches Aktualisieren der Touch-Firmware ausgeschaltet (`FTS_AUTO_UPGRADE_EN 0`)

## 0011-miui-speichererweiterung.patch

zram-Treiber mit Auslagerung und den MIUI-Schnittstellen. Quelle: Xiaomi,
MiCode/Xiaomi_Kernel_OpenSource, Zweig `sunstone-u-oss` (5.4), zurueckgebaut auf 4.14. Dabei
behoben: Speicherleck und Absturz beim Lesen von `pages_life` nach einem Reset, falscher
Rueckgabewert beim Schreiben. Die Ausgabe von `mm_stat` ist wie im Stock-Kernel (11 Spalten).

Stand: im Emulator geprueft, noch nicht auf einem Geraet.
