#!/usr/bin/env python3
"""Prueft, ob die Kernstrukturen (task_struct, net, sock, ...) so aufgebaut sind wie im Stock-Kernel.

Aufruf: struktur_pruefen.py <out/Module.symvers> <stock_crc.txt>

Die Vendor-Module von MIUI 14 (Audio, WLAN, Fingerabdruck) sind gegen Xiaomis Kernel uebersetzt
und werden hier trotz abweichender Symbol-CRCs geladen (kernel/module.c). Ein Feld an falscher
Stelle meldet der Kernel deshalb nicht mehr. genksyms rechnet den Aufbau aller beteiligten
Strukturen in die CRC ein: gleiche CRC wie im Stock-Kernel = gleicher Aufbau.
"""
import sys


def main():
    symvers, liste = sys.argv[1:3]
    neu = {}
    for zeile in open(symvers):
        crc, name = zeile.split("\t")[:2]
        neu[name] = int(crc, 16)
    soll = {}
    for zeile in open(liste):
        if zeile.strip() and not zeile.startswith("#"):
            crc, name = zeile.split()
            soll[name] = int(crc, 16)
    fehlt = [n for n in soll if n not in neu]
    anders = [n for n in soll if n in neu and neu[n] != soll[n]]
    if fehlt or anders or not soll:
        print(f"::error::Aufbau weicht vom Stock-Kernel ab: {len(anders)} von {len(soll)} "
              f"Symbolen anders, {len(fehlt)} fehlen")
        print("anders:", " ".join(anders[:40]))
        print("fehlt:", " ".join(fehlt[:40]))
        sys.exit(1)
    print(f"STRUKTUR_PRUEFUNG=OK ({len(soll)} Symbole wie im Stock-Kernel)")


if __name__ == "__main__":
    main()
