# boot.img und AnyKernel3-Zip

Der Workflow baut **beides**: `boot.img` (Schritt "boot.img erzeugen") und zusaetzlich ein
AnyKernel3-Zip (Schritt "AnyKernel3-Zip packen", flashbar aus dem Recovery; behaelt Cmdline, Ramdisk
und DTB der installierten Boot-Partition). `boot.img` nutzt:

- `params.json`: Header-Werte aus der Original-`boot.img` des Geraets (Header v2, Page 4096,
  Kernel 0x8000, Ramdisk 0x1000000, Tags 0x100, DTB 0x1f00000, OS 13.0.0 / 2023-11, Cmdline).
- `ramdisk.cpio.gz`, `dtb.img`: unveraendert aus der Original-`boot.img`.
- `--pad-to 134217728`: Datei wird mit Nullen auf die Partitionsgroesse (128 MiB) aufgefuellt, wie das Original.
- Ersetzt wird nur der Kernel (`Image.gz`, ohne angehaengte DTB, wie im Original).
- `mkboot.py`: Packer. Geprueft: Rebuild mit dem Original-Kernel ist **bytegleich** zur Original-Datei
  (22 269 952 Bytes, ohne AVB-Footer).

Flashen (Geraet: sweet, kein A/B, Bootloader muss entsperrt sein):

    fastboot flash boot boot.img

Wegen AVB (der Hash der Boot-Partition steht in `vbmeta`) kann zusaetzlich noetig sein:

    fastboot --disable-verity --disable-verification flash vbmeta vbmeta.img

(`vbmeta.img` aus der eigenen ROM.) Rueckweg: Original-`boot.img` mit `fastboot flash boot` zurueckspielen.
