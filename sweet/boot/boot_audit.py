#!/usr/bin/env python3
"""Statische Boot-Pruefung fuer Android-Boot-Images (Header v2).

  boot_audit.py make-reference <original-boot.img> -o rom-reference.json
  boot_audit.py check <boot.img> --reference rom-reference.json

Prueft Struktur, Kernel-Image, Ramdisk, DTB und den Abgleich mit dem Original-Kernel
(Version/vermagic, Treiber fuer die Kennungen im SoC-Gerätebaum). Es ist KEIN Start auf
echter Hardware: es erkennt formale Fehler und Abweichungen, keine Laufzeitfehler.
Exit-Code 1, wenn mindestens ein FAIL auftritt.
"""
import argparse, gzip, hashlib, json, re, struct, sys, zlib

HDR = '<8s10I16s512s32s1024sIQIIQ'; HDR_SIZE = struct.calcsize(HDR)
COMPAT = re.compile(rb'[a-z0-9][a-z0-9_.+-]*,[A-Za-z0-9][A-Za-z0-9_.+/-]*')

def pad(n, page): return n + (-n % page)

def parse(d):
    (magic, ksz, kaddr, rsz, raddr, ssz, saddr, taddr, page, hver, osver, name, cmd, _id, extra,
     rdsz, rdoff, hsz, dsz, daddr) = struct.unpack_from(HDR, d, 0)
    ko = page; ro = ko + pad(ksz, page); do = ro + pad(rsz, page)
    return dict(magic=magic, ksz=ksz, kaddr=kaddr, rsz=rsz, raddr=raddr, ssz=ssz, saddr=saddr, taddr=taddr,
                page=page, hver=hver, osver=osver, cmdline=cmd.rstrip(b'\0').decode(), extra=extra.rstrip(b'\0').decode(),
                rdsz=rdsz, hsz=hsz, dsz=dsz, daddr=daddr, ko=ko, ro=ro, do=do, end=do + pad(dsz, page),
                kernel=d[ko:ko+ksz], ramdisk=d[ro:ro+rsz], dtb=d[do:do+dsz])

def kernel_info(gz):
    img = zlib.decompressobj(31).decompress(gz)
    t, isz, fl = struct.unpack_from('<QQQ', img, 8)
    m = re.search(rb'Linux version ([^ ]+)', img); vm = re.search(rb'(\d+\.\d+\.\d+[-\w.+]*) SMP [\w ]*aarch64', img)
    return dict(img=img, magic=img[0x38:0x3c], text_offset=t, image_size=isz, flags=fl,
                release=m.group(1).decode() if m else None, vermagic=vm.group(0).decode() if vm else None)

def split_dtbs(blob):
    out = []; p = 0
    while True:
        i = blob.find(b'\xd0\x0d\xfe\xed', p)
        if i < 0: break
        if i + 8 <= len(blob):
            sz = struct.unpack_from('>I', blob, i + 4)[0]
            if 0x40 < sz <= len(blob) - i: out.append(blob[i:i+sz]); p = i + sz; continue
        p = i + 4
    return out

def dtb_compats(blobs):
    s = set()
    for b in blobs:
        s |= {x.decode() for x in COMPAT.findall(b)}
    return s

def kernel_strings(img): return {x.decode() for x in COMPAT.findall(img)}

def cpio_names(raw):
    names = []; p = 0
    while p + 110 <= len(raw) and raw[p:p+6] == b'070701':
        fs = int(raw[p+54:p+62], 16); ns = int(raw[p+94:p+102], 16)
        n = raw[p+110:p+110+ns-1].decode(errors='replace')
        if n == 'TRAILER!!!': break
        names.append(n); p = (p + 110 + ns + 3) & ~3; p = (p + fs + 3) & ~3
    return names

def make_reference(a):
    d = open(a.image, 'rb').read(); h = parse(d); k = kernel_info(h['kernel']); blobs = split_dtbs(h['dtb'])
    soc = [b for b in blobs if b'qcom,sdmmagpie' in b]
    ks = kernel_strings(k['img'])
    ref = dict(header={x: h[x] for x in ('kaddr','raddr','saddr','taddr','page','hver','osver','cmdline','extra','daddr')},
               kernel=dict(release=k['release'], vermagic=k['vermagic'], text_offset=k['text_offset'],
                           image_size=k['image_size'], flags=k['flags'], gz_size=len(h['kernel'])),
               ramdisk_sha256=hashlib.sha256(h['ramdisk']).hexdigest(), dtb_sha256=hashlib.sha256(h['dtb']).hexdigest(),
               dtb_count=len(blobs), soc_dtb_count=len(soc),
               dtb_compat_supported=sorted(dtb_compats(soc) & ks))
    json.dump(ref, open(a.output, 'w'), indent=1); print('Referenz geschrieben:', a.output, '| unterstuetzte DT-Kennungen:', len(ref['dtb_compat_supported']))

def check(a):
    ref = json.load(open(a.reference)); d = open(a.image, 'rb').read(); res = []
    def r(level, name, msg): res.append((level, name, msg))
    try: h = parse(d)
    except Exception as e: print('FAIL Header nicht lesbar:', e); return 1
    ok = h['magic'] == b'ANDROID!' and h['hver'] == 2 and h['hsz'] == HDR_SIZE and h['page'] == 4096
    r('PASS' if ok else 'FAIL', 'Header', f"Magic/Version/Page ok (v{h['hver']}, Page {h['page']})" if ok else f"unerwartet: {h['magic']} v{h['hver']} page {h['page']}")
    r('PASS' if len(d) >= h['end'] else 'FAIL', 'Dateigroesse', f"{len(d):,} Bytes, Inhalt endet bei {h['end']:,}")
    tail = d[h['end']:]
    r('PASS' if not any(tail) else 'WARN', 'Auffuellung', 'Rest ist nur Nullen' if not any(tail) else 'Daten hinter dem Image (z.B. alter AVB-Footer)')
    ho = {x: h[x] for x in ref['header']}; diff = {x: (ho[x], ref['header'][x]) for x in ho if ho[x] != ref['header'][x]}
    r('PASS' if not diff else 'FAIL', 'Header-Werte', 'identisch zum Original (Cmdline, Offsets, OS-Version)' if not diff else f'Abweichung: {diff}')
    try:
        k = kernel_info(h['kernel']); rk = ref['kernel']
        r('PASS' if k['magic'] == b'ARMd' else 'FAIL', 'Kernel-Format', 'ARM64-Image (gzip), Magic ARMd' if k['magic'] == b'ARMd' else 'kein ARM64-Image')
        same = k['text_offset'] == rk['text_offset'] and k['flags'] == rk['flags']
        r('PASS' if same else 'FAIL', 'Kernel-Layout', f"text_offset {hex(k['text_offset'])}, flags {hex(k['flags'])}" + ('' if same else ' weichen vom Original ab'))
        fits = k['image_size'] <= rk['image_size']
        r('PASS' if fits else 'WARN', 'Kernel-Groesse', f"entpackt {hex(k['image_size'])} <= Original {hex(rk['image_size'])}" if fits else f"groesser als Original ({hex(k['image_size'])} > {hex(rk['image_size'])})")
        vm = k['vermagic'] == rk['vermagic']
        r('PASS' if vm else 'FAIL', 'vermagic', f"{k['vermagic']}" + ('' if vm else f"  !=  Original: {rk['vermagic']} -> Vendor-Module (z.B. WLAN) wuerden abgelehnt"))
        ks = kernel_strings(k['img']); miss = sorted(set(ref['dtb_compat_supported']) - ks)
        r('PASS' if not miss else 'FAIL', 'Treiber fuer Gerätebaum', f"alle {len(ref['dtb_compat_supported'])} Kennungen des SoC-DTB, die der Original-Kernel kann, sind enthalten" if not miss else f'{len(miss)} fehlen: {miss[:10]}')
        feats = {'KernelSU/BakaSU': b'ksu_' in k['img'], 'SUSFS': b'susfs_' in k['img']}
        for n, v in feats.items(): r('PASS' if v else 'WARN', 'Funktion ' + n, 'im Kernel gefunden' if v else 'nicht gefunden')
    except Exception as e: r('FAIL', 'Kernel', f'nicht pruefbar: {e}')
    try:
        raw = gzip.decompress(h['ramdisk']); names = cpio_names(raw)
        r('PASS' if 'init' in names else 'FAIL', 'Ramdisk', f"gzip+cpio ok, {len(names)} Eintraege, init vorhanden" if 'init' in names else 'init fehlt')
    except Exception as e: r('FAIL', 'Ramdisk', f'defekt: {e}')
    r('PASS' if hashlib.sha256(h['ramdisk']).hexdigest() == ref['ramdisk_sha256'] else 'WARN', 'Ramdisk-Hash', 'identisch zum Original' if hashlib.sha256(h['ramdisk']).hexdigest() == ref['ramdisk_sha256'] else 'weicht vom Original ab')
    blobs = split_dtbs(h['dtb']); soc = [b for b in blobs if b'qcom,sdmmagpie' in b]
    r('PASS' if len(blobs) == ref['dtb_count'] and soc else 'FAIL', 'DTB', f'{len(blobs)} Geraetebaeume, davon {len(soc)} sdmmagpie (sweet)')
    r('PASS' if hashlib.sha256(h['dtb']).hexdigest() == ref['dtb_sha256'] else 'WARN', 'DTB-Hash', 'identisch zum Original' if hashlib.sha256(h['dtb']).hexdigest() == ref['dtb_sha256'] else 'weicht vom Original ab')
    if getattr(a, 'system_map', None):
        sm = {}
        for line in open(a.system_map):
            parts = line.split()
            if len(parts) == 3: sm[parts[2]] = int(parts[0], 16)
        need = ('__bss_start', '__bss_stop', '_end')
        if all(x in sm for x in need):
            rs, re_ = sm.get('__bss_rtic_start'), sm.get('__bss_rtic_end')
            ok = sm['__bss_start'] <= sm['__bss_stop'] <= sm['_end'] and (rs is None or (sm['__bss_start'] <= rs and re_ <= sm['__bss_stop']))
            r('PASS' if ok else 'FAIL', 'Linker-Layout', 'BSS inkl. .bss.rtic liegt innerhalb __bss_start..__bss_stop, vor _end' if ok else
              f"Daten ausserhalb des Kernel-Images: __bss_rtic {hex(rs or 0)}..{hex(re_ or 0)}, __bss_stop {hex(sm['__bss_stop'])}, _end {hex(sm['_end'])} -> Bootloop-Gefahr")
        else:
            r('FAIL', 'Linker-Layout', 'System.map unvollstaendig')
    w = max(len(n) for _, n, _ in res)
    for lv, n, m in res: print(f'{lv:4}  {n:<{w}}  {m}')
    f = sum(1 for lv, _, _ in res if lv == 'FAIL'); wn = sum(1 for lv, _, _ in res if lv == 'WARN')
    print(f"\nErgebnis: {len(res)-f-wn} PASS, {wn} WARN, {f} FAIL")
    return 1 if f else 0

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('make-reference'); m.add_argument('image'); m.add_argument('-o', '--output', required=True)
    c = sub.add_parser('check'); c.add_argument('image'); c.add_argument('--reference', required=True)
    c.add_argument('--system-map', help='System.map des Kernels: prueft, dass alle BSS-Daten (inkl. .bss.rtic) vor _end liegen')
    a = ap.parse_args(); sys.exit(check(a) if a.cmd == 'check' else make_reference(a) or 0)
