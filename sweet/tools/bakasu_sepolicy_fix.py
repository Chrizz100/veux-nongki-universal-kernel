#!/usr/bin/env python3
"""BakaSU: SELinux-Regeln "type_transition ... <Dateiname>" auf Kerneln < 5.7 reparieren.

Aufruf: bakasu_sepolicy_fix.py <KernelSU/kernel/selinux/sepolicy.c>

In add_filename_trans() gilt fuer Kernel < 5.7 (struct filename_trans):
  1. key.stype wird nie gesetzt. Gesucht wird spaeter mit dem echten Quelltyp,
     die Regel wird also nie gefunden.
  2. filename_trans_ttypes bekommt das Bit des Quelltyps statt des Zieltyps.
     filename_compute_type() fragt dort ttype ohne Verschiebung ab und
     bricht ohne gesetztes Bit sofort ab.
BakaSU meldet trotzdem Erfolg. Ist der Fehler upstream behoben, passiert nichts.
"""
import re
import sys


def main():
    pfad = sys.argv[1]
    text = open(pfad).read()
    m = re.search(r"\n    struct filename_trans key;\n.*?\n#endif\n", text, re.S)
    if not m:
        print("::warning::BakaSU-sepolicy-Fix: Codestelle nicht gefunden, nichts geaendert")
        return
    neu = alt = m.group(0)
    if "key.stype" not in neu:
        neu = neu.replace("    key.ttype = tgt->value;\n",
                          "    key.stype = src->value;\n    key.ttype = tgt->value;\n", 1)
    neu = neu.replace("ebitmap_set_bit(&db->filename_trans_ttypes, src->value - 1, 1)",
                      "ebitmap_set_bit(&db->filename_trans_ttypes, tgt->value, 1)", 1)
    if "key.stype = src->value;" not in neu or \
       "&db->filename_trans_ttypes, tgt->value, 1)" not in neu:
        print("::warning::BakaSU-sepolicy-Fix: Code sieht anders aus als erwartet, nichts geaendert")
        return
    if neu == alt:
        print("BAKASU_SEPOLICY_FIX=nicht noetig (upstream behoben)")
        return
    open(pfad, "w").write(text[:m.start()] + neu + text[m.end():])
    print("BAKASU_SEPOLICY_FIX=eingebaut")


if __name__ == "__main__":
    main()
