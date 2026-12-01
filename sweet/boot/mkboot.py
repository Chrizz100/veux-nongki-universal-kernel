#!/usr/bin/env python3
"""Minimaler Packer fuer Android-Boot-Images (Header v2), kompatibel zu AOSP mkbootimg.

  mkboot.py unpack <boot.img> <ausgabeverzeichnis>   # zerlegt ein Image, schreibt params.json
  mkboot.py pack --params params.json --kernel K --ramdisk R --dtb D -o boot.img
"""
import argparse, hashlib, json, os, struct, sys

HDR = '<8s10I16s512s32s1024sIQIIQ'
HDR_SIZE = struct.calcsize(HDR)  # 1660 fuer Header v2
assert HDR_SIZE == 1660

def pad(b, page):
    return b + b'\0' * (-len(b) % page)

def unpack(path, outdir):
    d = open(path, 'rb').read()
    (magic, ksz, kaddr, rsz, raddr, ssz, saddr, taddr, page, hver, osver, name, cmd,
     _id, extra, rdsz, rdoff, hsz, dsz, daddr) = struct.unpack_from(HDR, d, 0)
    assert magic == b'ANDROID!' and hver == 2 and hsz == HDR_SIZE, 'nur Header v2 unterstuetzt'
    assert ssz == 0 and rdsz == 0, 'second/recovery_dtbo nicht unterstuetzt'
    ko = page; ro = ko + len(pad(b'\0' * ksz, page)); do = ro + len(pad(b'\0' * rsz, page))
    os.makedirs(outdir, exist_ok=True)
    open(f'{outdir}/kernel', 'wb').write(d[ko:ko + ksz])
    open(f'{outdir}/ramdisk', 'wb').write(d[ro:ro + rsz])
    open(f'{outdir}/dtb', 'wb').write(d[do:do + dsz])
    params = dict(kernel_addr=kaddr, ramdisk_addr=raddr, second_addr=saddr, tags_addr=taddr,
                  page_size=page, header_version=hver, os_version=osver,
                  name=name.rstrip(b'\0').decode(), cmdline=cmd.rstrip(b'\0').decode(),
                  extra_cmdline=extra.rstrip(b'\0').decode(), dtb_addr=daddr)
    json.dump(params, open(f'{outdir}/params.json', 'w'), indent=2)
    print('entpackt:', params)

def add_avb_footer(img, template, part_size):
    """Unsigniertes AVB-Footer wie im Original: vbmeta direkt hinter dem Image,
    Hash-Descriptor mit gleichem Salt und neuem SHA-256, Footer in den letzten 64 Bytes."""
    mg, vmaj, vmin, _orig, vboff, vbsz = struct.unpack_from('>4sIIQQQ', template, len(template) - 64)
    assert mg == b'AVBf', 'Vorlage hat keinen AVB-Footer'
    vb = bytearray(template[vboff:vboff + vbsz])
    magic, _a, _b, auth_sz, aux_sz, alg = struct.unpack_from('>4sIIQQI', vb, 0)
    assert magic == b'AVB0' and alg == 0 and auth_sz == 0, 'nur unsignierte vbmeta (Algorithmus NONE) unterstuetzt'
    desc_off, desc_sz = struct.unpack_from('>QQ', vb, 32 + 8 * 8)
    base = 256 + auth_sz + desc_off; p = base; done = False
    while p < base + desc_sz:
        tag, nb = struct.unpack_from('>QQ', vb, p)
        if tag == 2:  # Hash-Descriptor
            pnl, sl, dl, _fl = struct.unpack_from('>IIII', vb, p + 56)
            q = p + 16 + 8 + 32 + 16 + 60
            salt = bytes(vb[q + pnl:q + pnl + sl])
            struct.pack_into('>Q', vb, p + 16, len(img))
            vb[q + pnl + sl:q + pnl + sl + dl] = hashlib.sha256(salt + img).digest()
            done = True
        p += (16 + nb + 7) & ~7
    assert done, 'kein Hash-Descriptor in der Vorlage'
    out = img + bytes(vb)
    assert len(out) + 64 <= part_size
    out += b'\0' * (part_size - 64 - len(out))
    out += struct.pack('>4sIIQQQ', b'AVBf', vmaj, vmin, len(img), len(img), vbsz) + b'\0' * 28
    return out

def pack(a):
    p = json.load(open(a.params))
    k, r, dt = (open(x, 'rb').read() for x in (a.kernel, a.ramdisk, a.dtb))
    page = p['page_size']
    sha = hashlib.sha1()
    for blob in (k, r, b''):            # kernel, ramdisk, second
        sha.update(blob); sha.update(struct.pack('<I', len(blob)))
    sha.update(b''); sha.update(struct.pack('<I', 0))   # recovery_dtbo
    sha.update(dt); sha.update(struct.pack('<I', len(dt)))
    img_id = sha.digest().ljust(32, b'\0')
    cmd = p['cmdline'].encode(); extra = p['extra_cmdline'].encode()
    assert len(cmd) < 512 and len(extra) < 1024
    hdr = struct.pack(HDR, b'ANDROID!', len(k), p['kernel_addr'], len(r), p['ramdisk_addr'],
                      0, p['second_addr'], p['tags_addr'], page, p['header_version'], p['os_version'],
                      p['name'].encode(), cmd, img_id, extra, 0, 0, HDR_SIZE, len(dt), p['dtb_addr'])
    out = pad(hdr, page) + pad(k, page) + pad(r, page) + pad(dt, page)
    if getattr(a, 'avb_footer_from', None):
        assert a.pad_to, '--avb-footer-from braucht --pad-to (Partitionsgroesse)'
        out = add_avb_footer(out, open(a.avb_footer_from, 'rb').read(), a.pad_to)
    elif a.pad_to:
        assert len(out) <= a.pad_to, f'Image ({len(out)}) groesser als Partition ({a.pad_to})'
        out += b'\0' * (a.pad_to - len(out))
    open(a.output, 'wb').write(out)
    print(f'{a.output}: {len(out)} Bytes (Kernel {len(k)}, Ramdisk {len(r)}, DTB {len(dt)}), id {img_id[:20].hex()}')

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest='cmd', required=True)
    u = sub.add_parser('unpack'); u.add_argument('image'); u.add_argument('outdir')
    k = sub.add_parser('pack'); k.add_argument('--params', required=True); k.add_argument('--kernel', required=True)
    k.add_argument('--avb-footer-from', help='AVB-Footer (unsigniert) nach Vorlage dieser boot.img neu erzeugen; braucht --pad-to')
    k.add_argument('--pad-to', type=int, default=0, help='Datei mit Nullen auf diese Groesse auffuellen (Partitionsgroesse)')
    k.add_argument('--ramdisk', required=True); k.add_argument('--dtb', required=True); k.add_argument('-o', '--output', required=True)
    a = ap.parse_args()
    unpack(a.image, a.outdir) if a.cmd == 'unpack' else pack(a)
