#!/usr/bin/env python3
"""Prueft, dass alle Speicher belegenden Sektionen von vmlinux im Kernel-Image
(_text .. _end) liegen.

Aufruf: vmlinux_pruefen.py <vmlinux>

Hintergrund: Der Xiaomi-Tree (sweet-r-oss) legte .bss.rtic (u.a.
selinux_enforcing_boot) per Linkerskript HINTER _end. Der Kernel bildet beim
Start aber nur _text.._end ab; der erste Zugriff (Cmdline-Auswertung in
enforcing_setup) fuehrt dann zum Absturz noch vor der Konsole -> Mi-Logo,
Sofort-Neustart. GNU ld bricht dabei mit "relocation truncated" ab, LLD
linkt es stillschweigend.
"""
import struct
import sys

SHF_ALLOC = 0x2


def main():
    d = open(sys.argv[1], "rb").read()
    if d[:4] != b"\x7fELF" or d[4] != 2:
        sys.exit("kein ELF64")
    e_shoff, = struct.unpack_from("<Q", d, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x3A)
    secs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        name, typ, flags, addr, off, size, link = struct.unpack_from("<IIQQQQI", d, o)
        secs.append((name, typ, flags, addr, off, size, link))
    stroff = secs[e_shstrndx][4]

    def sname(n):
        return d[stroff + n:d.index(b"\0", stroff + n)].decode()

    # Symboltabelle -> _text, _end
    sym = {}
    for name, typ, flags, addr, off, size, link in secs:
        if typ != 2:  # SHT_SYMTAB
            continue
        strtab = secs[link][4]
        for j in range(size // 24):
            st_name, = struct.unpack_from("<I", d, off + j * 24)
            st_value, = struct.unpack_from("<Q", d, off + j * 24 + 8)
            n = d[strtab + st_name:d.index(b"\0", strtab + st_name)]
            if n in (b"_text", b"_end"):
                sym[n.decode()] = st_value
    if "_text" not in sym or "_end" not in sym:
        sys.exit("_text/_end nicht gefunden")
    lo, hi = sym["_text"], sym["_end"]
    print(f"_text=0x{lo:x} _end=0x{hi:x}")

    fehler = []
    for name, typ, flags, addr, off, size, link in secs:
        if not (flags & SHF_ALLOC) or size == 0:
            continue
        if addr < lo or addr + size > hi:
            fehler.append(f"{sname(name)} 0x{addr:x}+0x{size:x}")
    if fehler:
        for f in fehler:
            print(f"::error::Sektion ausserhalb _text.._end: {f}")
        sys.exit(1)
    print("VMLINUX_PRUEFUNG=OK (alle belegten Sektionen innerhalb des Images)")


if __name__ == "__main__":
    main()
