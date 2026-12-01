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

## Status

- Patch liegt sauber auf Basis-Commit an; `sweet_user_defconfig` ok; alle Objekte kompilieren (Proton-clang 13).
- Linkschritt `vmlinux`: `dangerous relocation` in `drivers/platform/msm/gsi/gsi.o` - Ursache noch offen (Vergleich mit unveraendertem Basis-Tree laeuft).
