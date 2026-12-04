# MIUI-Scheduler-Hooks & UFS-Feature (MILLET/RTMM/MI_RECLAIM/MIGT/UFS-HPB-TW)

Dieser Satz an Treibern/Patches rekonstruiert mehrere MIUI-interne
Subsysteme, die im offiziellen Xiaomi-OSS-Zweig `sweet-r-oss` (Commit
`758bb7ef50af360e728662a1ed3b3a1b977a2f13`) NUR als Kconfig-Huelle bzw.
gar nicht vorhanden sind, auf dem echten Geraet aber von MIUI/HyperOS
aktiv genutzt werden (bestaetigt durch Abgleich mit dem echten
`stock.config` des Geraets).

## Warum das hier liegt

`sweet-r-oss` ist strukturell unvollstaendig: etliche Subsysteme, die auf
dem echten Stock-Kernel als Kconfig-Symbol existieren, fehlen im
offiziellen Quellcode komplett. Die betroffenen Treiber sind aber nicht
proprietaer - sie liegen quelloffen in einem anderen, neueren sm6150-Zweig
(`riarumoda/android_kernel_xiaomi_sm6150`, Branch `lineage-24.0`,
Kernel 4.14.357-openela) vor. Wegen des Versions-Drifts zwischen
4.14.190 (dieser Baum) und 4.14.357 (Quelle) wurden alle Hooks in
bestehende Dateien von Hand gegen unseren Stand abgeglichen, nicht
blind uebernommen.

## Inhalt

- **`sweet/millet/`** - Event-Reporting-Framework (Signal-Zustellung,
  Binder-Transaktionen, Cgroup-Freezer) ueber Netlink an den Userspace;
  Basis fuer MIUIs App-Freeze-/Hintergrund-Ueberwachung.
- **`sweet/rtmm/`** - Laufzeit-Speicheroptimierung / anonyme
  Reclaim-Steuerung, exponiert unter `/sys/kernel/mi_reclaim`.
- **`sweet/migt/`** ("Mi Game Turbo") - CPU-Affinitaet/Frequenz-Tuning
  fuer Vordergrund-/Render-Threads.
- **`sweet/ufs-feature/`** - UFS HPB (Host Performance Booster, JEDEC
  UFS 3.1 Standard-Feature), Turbo-Write und die SK-Hynix-eigene
  HPB-Variante (`SCSI_SKHPB`).

Alle vier wurden lokal mit genau dem Toolchain/Build-Befehl aus diesem
Workflow fehlerfrei kompiliert (jede betroffene Datei bzw. jedes
betroffene Verzeichnis einzeln), bevor sie hierher uebernommen wurden.

## Risikoeinordnung - bitte vor dem Flashen lesen

**MILLET, RTMM/MI_RECLAIM und MIGT** greifen in Scheduler/Speicher-
Verwaltung und Binder ein. Ein Fehler dort fuehrt im schlimmsten Fall zu
einem Absturz/Hang - unangenehm, aber folgenlos behebbar durch Neustart
bzw. erneutes Flashen.

**UFS-HPB/Turbo-Write/Feature ist anders einzustufen.** Die Hooks liegen
mitten im heissen I/O-Pfad des Storage-Treibers (`ufshcd_queuecommand`,
d.h. in der Funktion, die JEDEN Lese-/Schreibzugriff auf den Flash-Speicher
abwickelt). Ein Fehler dort koennte theoretisch zu stillem Datenverlust
oder einem dauerhaft blockierten Storage-Zugriff fuehren, nicht nur zu
einem Bootloop. Zur Einordnung, warum das Risiko dennoch vertretbar
erscheint:

- Der Code stammt unveraendert aus Qualcomms eigenem Referenz-BSP-Muster
  (dasselbe Vorgehen findet sich in vielen SDM-Geraete-Kernelbaeumen),
  nicht aus einem Ad-hoc-Hack.
- Jeder Hook ist durch eine Laufzeit-Erkennung des tatsaechlichen
  UFS-Chip-Herstellers abgesichert (`ufsf_device_check()` bzw. der
  Abgleich von `w_manufacturer_id` gegen Samsung/Micron/SK Hynix): Nur
  wenn der echte Flash-Chip das Feature per UFS-Deskriptor-Abfrage
  tatsaechlich meldet, wird der riskante Codepfad ueberhaupt aktiv -
  andernfalls ist der gesamte Block ein Noop.
- Alle beruehrten Dateien (`ufshcd.c`, `ufshcd.h`, `ufs.h`,
  `ufs_quirks.h`, `blkdev.h`) wurden Hunk fuer Hunk einzeln gegen den
  bestehenden Code dieses Baums verifiziert (21 Hunks in `ufshcd.c`,
  nicht blind uebernommen) und kompilieren fehlerfrei.
- Dennoch: Ein Compile-Erfolg validiert **keine Laufzeitkorrektheit**
  dieser Hot-Path-Hooks. Anders als bei den Scheduler-Features gibt es
  hier keinen "schlimmstenfalls bootet er halt nicht"-Fallback.

**Empfehlung:** Nach dem ersten Flash mit diesem Feature-Satz den
Speicher besonders im Blick behalten (z.B. wichtige Daten vorher
sichern, nach dem ersten Boot `dmesg`/`logcat` auf UFS-Fehler pruefen,
ggf. einen Dateisystem-Check laufen lassen), statt sofort in den
Normalbetrieb zu gehen.

## Quelle

Kopiert aus `riarumoda/android_kernel_xiaomi_sm6150` (Branch
`lineage-24.0`), mit Anpassungen an den 4.14.190-Stand dieses Baums
(siehe `sweet/patches/0003`-`0006`). Lizenz: GPL-2.0 (siehe SPDX-Header
in den Dateien).
