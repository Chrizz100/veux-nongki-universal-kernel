#!/usr/bin/env python3
"""boot.img aus einem entfernten ROM-Zip holen, ohne das ganze ROM zu laden.

Aufruf: boot_aus_rom.py <ziel> <url> [<url> ...]

Alle URLs muessen auf dieselbe Datei zeigen (Spiegel). Es werden nur das
Zip-Verzeichnis und der boot.img-Eintrag per HTTP-Range geladen, in kleinen
Stuecken mit Wiederholungen (der Xiaomi-CDN bricht lange Verbindungen gern ab).
Die CRC32 aus dem Zip-Verzeichnis wird am Ende geprueft.
"""
import struct
import subprocess
import sys
import zlib

STUECK = 4 * 1024 * 1024
VERSUCHE = 8


def log(msg):
    print(msg, flush=True)


def curl(args):
    return subprocess.run(
        ["curl", "-fsSL", "--connect-timeout", "30", "--max-time", "300"] + args,
        capture_output=True)


def groesse(url):
    r = curl(["-r", "0-0", "-D", "-", "-o", "/dev/null", url])
    if r.returncode != 0:
        return None
    for zeile in r.stdout.decode(errors="replace").splitlines():
        if zeile.lower().startswith("content-range:") and "/" in zeile:
            return int(zeile.rsplit("/", 1)[1].strip())
    return None


def bereich(urls, start, ende):
    """Bytes [start, ende) laden, stueckweise, mit Spiegel-Rotation."""
    teile = []
    pos = start
    while pos < ende:
        bis = min(pos + STUECK, ende)
        for versuch in range(VERSUCHE):
            url = urls[versuch % len(urls)]
            r = curl(["-r", f"{pos}-{bis - 1}", url])
            if r.returncode == 0 and len(r.stdout) == bis - pos:
                teile.append(r.stdout)
                break
            log(f"  Stueck {pos}-{bis - 1}: Versuch {versuch + 1} fehlgeschlagen "
                f"(curl {r.returncode}, {len(r.stdout)} Bytes)")
        else:
            sys.exit(f"Bereich {pos}-{bis - 1} nicht ladbar")
        pos = bis
        if (pos - start) % (32 * 1024 * 1024) < STUECK:
            log(f"  {(pos - start) // (1024 * 1024)} / {(ende - start) // (1024 * 1024)} MiB")
    return b"".join(teile)


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    ziel, kandidaten = sys.argv[1], sys.argv[2:]

    urls, gesamt = [], None
    for u in kandidaten:
        g = groesse(u)
        log(f"{u}: {'nicht erreichbar' if g is None else f'{g} Bytes'}")
        if g is not None and (gesamt is None or g == gesamt):
            gesamt = g
            urls.append(u)
    if not urls:
        sys.exit("kein Spiegel erreichbar oder ohne Range-Unterstuetzung")

    # Ende des Zips: End-of-Central-Directory (ggf. Zip64)
    schwanz_start = max(0, gesamt - 128 * 1024)
    schwanz = bereich(urls, schwanz_start, gesamt)
    i = schwanz.rfind(b"PK\x05\x06")
    if i < 0:
        sys.exit("End-of-Central-Directory nicht gefunden")
    cd_groesse, cd_offset = struct.unpack_from("<II", schwanz, i + 12)
    if cd_offset == 0xFFFFFFFF or cd_groesse == 0xFFFFFFFF:
        j = schwanz.rfind(b"PK\x06\x07", 0, i)
        z64_offset, = struct.unpack_from("<Q", schwanz, j + 8)
        z64 = bereich(urls, z64_offset, z64_offset + 56)
        cd_groesse, cd_offset = struct.unpack_from("<QQ", z64, 40)

    if cd_offset >= schwanz_start:
        cd = schwanz[cd_offset - schwanz_start:cd_offset - schwanz_start + cd_groesse]
    else:
        cd = bereich(urls, cd_offset, cd_offset + cd_groesse)

    # Zentralverzeichnis nach boot.img durchsuchen
    p, treffer, namen = 0, None, []
    while p + 46 <= len(cd) and cd[p:p + 4] == b"PK\x01\x02":
        (methode, _zeit, _datum, crc, csize, usize, nlen, elen,
         klen) = struct.unpack_from("<HHHIIIHHH", cd, p + 10)
        lh_offset, = struct.unpack_from("<I", cd, p + 42)
        name = cd[p + 46:p + 46 + nlen].decode(errors="replace")
        extra = cd[p + 46 + nlen:p + 46 + nlen + elen]
        namen.append(name)
        if name.rsplit("/", 1)[-1] == "boot.img":
            # Zip64-Extra: Reihenfolge usize, csize, offset (nur die auf 0xFFFFFFFF)
            q = 0
            while q + 4 <= len(extra):
                tag, laenge = struct.unpack_from("<HH", extra, q)
                if tag == 1:
                    werte = list(struct.unpack_from(f"<{laenge // 8}Q", extra, q + 4))
                    if usize == 0xFFFFFFFF:
                        usize = werte.pop(0)
                    if csize == 0xFFFFFFFF:
                        csize = werte.pop(0)
                    if lh_offset == 0xFFFFFFFF:
                        lh_offset = werte.pop(0)
                q += 4 + laenge
            treffer = (name, methode, crc, csize, usize, lh_offset)
            break
        p += 46 + nlen + elen + klen
    if treffer is None:
        sys.exit("kein boot.img im ROM; Eintraege: " + ", ".join(namen[:40]))
    name, methode, crc, csize, usize, lh_offset = treffer
    log(f"{name}: Methode {methode}, {csize} -> {usize} Bytes, CRC {crc:08x}")

    lh = bereich(urls, lh_offset, lh_offset + 30)
    if lh[:4] != b"PK\x03\x04":
        sys.exit("lokaler Header ungueltig")
    nlen, elen = struct.unpack_from("<HH", lh, 26)
    daten_start = lh_offset + 30 + nlen + elen
    roh = bereich(urls, daten_start, daten_start + csize)

    if methode == 0:
        daten = roh
    elif methode == 8:
        daten = zlib.decompress(roh, -15)
    else:
        sys.exit(f"Kompressionsmethode {methode} nicht unterstuetzt")
    if len(daten) != usize or (zlib.crc32(daten) & 0xFFFFFFFF) != crc:
        sys.exit("boot.img: Groesse/CRC32 stimmt nicht")
    with open(ziel, "wb") as f:
        f.write(daten)
    log(f"boot.img OK ({usize} Bytes, CRC32 geprueft)")


if __name__ == "__main__":
    main()
