# exFAT-Treiber (Upstream-Backport)

Diese Dateien sind der Upstream-Linux-exFAT-Treiber (GPL-2.0-or-later,
urspruenglich von Samsung in Linux 5.7 gemerged), wie er auch in LineageOS'
Kernelbaeumen fuer sm6150 mitgefuehrt wird (z.B.
`riarumoda/android_kernel_xiaomi_sm6150`, Branch `lineage-24.0`).

## Warum das hier liegt

Der offizielle Xiaomi-OSS-Zweig `sweet-r-oss` (Commit
`758bb7ef50af360e728662a1ed3b3a1b977a2f13`) enthaelt KEINEN exFAT-Treiber in
`fs/`. MIUI/HyperOS liefert exFAT-Unterstuetzung stattdessen als vorgebautes,
geschlossenes Vendor-Modul (`exfat.ko`) aus, das zur stock-Kernel-ABI (exakte
Symbol-CRCs, nur mit `CONFIG_MODVERSIONS=y` erreichbar) passt. Ein selbst
gebauter Kernel hat zwangslaeufig andere CRCs als das echte Xiaomi-Build -
das Vendor-`exfat.ko` wuerde beim Laden mit "disagrees about version of
symbol module_layout" abgelehnt (dasselbe Problem, das wir bei den anderen
Vendor-Modulen schon gesehen haben).

Statt zu versuchen, exakt dieselben CRCs zu treffen (praktisch nicht
reproduzierbar ohne Xiaomis echten Build), binden wir hier den echten
Upstream-Treiber fest in den Kernel ein (`CONFIG_EXFAT_FS=y`, kein Modul).
Dann wird das Vendor-`exfat.ko` gar nicht erst gebraucht - exFAT-Unterstuetzung
kommt direkt aus dem Kernel-Image.

## Einordnung

Das loest NUR die exFAT-Modul-Abhaengigkeit. Es ist keine Garantie, dass der
urspruengliche Bootloop ("bleibt beim Bootlogo haengen") dadurch behoben
wird - dessen tatsaechliche Ursache wurde nie durch ein Log aus dem
fastboot-boot-Testlauf selbst bestaetigt, nur vermutet. Andere
Vendor-Module (Audio: `swr_dlkm`/`snd_event_dlkm`, Fingerabdruck:
teilweise bereits in `sweet-r-oss` als Quelle vorhanden) sind davon nicht
betroffen und muessten separat betrachtet werden.

## Quelle

Kopiert aus `riarumoda/android_kernel_xiaomi_sm6150` (Branch `lineage-24.0`),
Pfad `fs/exfat/`, unveraendert. Lizenz: GPL-2.0-or-later (siehe SPDX-Header
in den Dateien).
