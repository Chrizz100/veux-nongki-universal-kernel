#!/usr/bin/env python3
"""Unabhaengige Pruefung des neu gepackten sweet-boot.img gegen das Stock-boot.img.

Aufruf: boot_pruefen.py <neu-boot.img> <stock-boot.img> <Image.gz>

Prueft (Boot-Header v2, sweet):
  * Header-Version, Seitengroesse, Adressen, cmdline, os_version wie Stock
  * Kernel im neuen boot.img == gebautes Image.gz (entpackt verglichen)
  * Ramdisk byte-identisch zu Stock
  * dtb-Abschnitt vorhanden und byte-identisch zu Stock
    (ein verlorener dtb-Abschnitt hat frueher den Bootfehler verursacht)
  * neues Image nicht groesser als Stock (passt in die Partition)
"""
import gzip
import struct
import sys

BOOT_MAGIC = b"ANDROID!"


def fehler(msg):
    print(f"::error::{msg}")
    sys.exit(1)


def ausrichten(n, page):
    return (n + page - 1) // page * page


def lesen(pfad):
    data = open(pfad, "rb").read()
    if data[:8] != BOOT_MAGIC:
        fehler(f"{pfad}: kein Android-boot.img (Magic fehlt)")
    (kernel_size, kernel_addr, ramdisk_size, ramdisk_addr, second_size,
     second_addr, tags_addr, page_size, header_version,
     os_version) = struct.unpack_from("<10I", data, 8)
    if header_version != 2:
        fehler(f"{pfad}: Header-Version {header_version}, erwartet 2")
    name = data[48:64]
    cmdline = data[64:576]
    extra_cmdline = data[608:1632]
    recovery_dtbo_size, = struct.unpack_from("<I", data, 1632)
    header_size, dtb_size = struct.unpack_from("<II", data, 1644)
    dtb_addr, = struct.unpack_from("<Q", data, 1652)

    off = page_size  # Header belegt eine Seite
    kernel = data[off:off + kernel_size]
    off += ausrichten(kernel_size, page_size)
    ramdisk = data[off:off + ramdisk_size]
    off += ausrichten(ramdisk_size, page_size)
    second = data[off:off + second_size]
    off += ausrichten(second_size, page_size)
    off += ausrichten(recovery_dtbo_size, page_size)
    dtb = data[off:off + dtb_size]
    off += ausrichten(dtb_size, page_size)

    avb = len(data) >= 64 and data[-64:-60] == b"AVBf"
    return {
        "groesse": len(data), "nutzlast_ende": off, "avb_footer": avb,
        "kernel": kernel, "ramdisk": ramdisk, "second": second, "dtb": dtb,
        "felder": {
            "kernel_addr": kernel_addr, "ramdisk_addr": ramdisk_addr,
            "second_addr": second_addr, "tags_addr": tags_addr,
            "page_size": page_size, "os_version": os_version,
            "name": name, "cmdline": cmdline, "extra_cmdline": extra_cmdline,
            "header_size": header_size, "dtb_addr": dtb_addr,
            "recovery_dtbo_size": recovery_dtbo_size,
        },
    }


def entpacken(blob, was):
    if blob[:2] != b"\x1f\x8b":
        return blob  # bereits unkomprimiert
    try:
        return gzip.decompress(blob)
    except Exception as e:  # noqa: BLE001
        fehler(f"{was}: gzip nicht lesbar ({e})")


def kernel_version(img):
    i = img.find(b"Linux version ")
    if i < 0:
        return "?"
    return img[i:img.find(b"\n", i)].decode(errors="replace")


def main():
    if len(sys.argv) != 4:
        fehler(__doc__)
    neu, stock = lesen(sys.argv[1]), lesen(sys.argv[2])
    image_gz = open(sys.argv[3], "rb").read()

    for k, v in stock["felder"].items():
        if neu["felder"][k] != v:
            fehler(f"Header-Feld {k} weicht von Stock ab")

    kern_neu = entpacken(neu["kernel"], "Kernel im neuen boot.img")
    kern_bau = entpacken(image_gz, "gebautes Image.gz")
    if kern_neu != kern_bau:
        fehler("Kernel im boot.img ist nicht das gebaute Image")
    if neu["ramdisk"] != stock["ramdisk"]:
        fehler("Ramdisk weicht von Stock ab")
    if neu["second"] != stock["second"]:
        fehler("second-Abschnitt weicht von Stock ab")
    if not stock["dtb"]:
        fehler("Stock-boot.img hat keinen dtb-Abschnitt - falsche Vorlage?")
    if neu["dtb"] != stock["dtb"]:
        fehler("dtb-Abschnitt fehlt oder weicht von Stock ab")
    if neu["groesse"] > stock["groesse"] and stock["avb_footer"]:
        fehler("neues boot.img groesser als Stock-Partition")

    print("Stock-Kernel: " + kernel_version(entpacken(stock["kernel"], "Stock-Kernel")))
    print("Neuer Kernel: " + kernel_version(kern_neu))
    print(f"BOOT_PRUEFUNG=OK; boot.img={neu['groesse']} Bytes "
          f"(Stock {stock['groesse']}); kernel={len(neu['kernel'])} Bytes; "
          f"ramdisk=Stock ({len(stock['ramdisk'])} Bytes); "
          f"dtb=Stock ({len(stock['dtb'])} Bytes); "
          f"AVB-Footer={'ja' if neu['avb_footer'] else 'nein'}")


if __name__ == "__main__":
    main()
