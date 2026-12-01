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
    if a.pad_to:
        assert len(out) <= a.pad_to, f'Image ({len(out)}) groesser als Partition ({a.pad_to})'
        out += b'\0' * (a.pad_to - len(out))
    open(a.output, 'wb').write(out)
    print(f'{a.output}: {len(out)} Bytes (Kernel {len(k)}, Ramdisk {len(r)}, DTB {len(dt)}), id {img_id[:20].hex()}')

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest='cmd', required=True)
    u = sub.add_parser('unpack'); u.add_argument('image'); u.add_argument('outdir')
    k = sub.add_parser('pack'); k.add_argument('--params', required=True); k.add_argument('--kernel', required=True)
    k.add_argument('--pad-to', type=int, default=0, help='Datei mit Nullen auf diese Groesse auffuellen (Partitionsgroesse)')
    k.add_argument('--ramdisk', required=True); k.add_argument('--dtb', required=True); k.add_argument('-o', '--output', required=True)
    a = ap.parse_args()
    unpack(a.image, a.outdir) if a.cmd == 'unpack' else pack(a)
