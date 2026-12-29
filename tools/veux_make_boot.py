#!/usr/bin/env python3
"""Put a VEUX kernel into the boot.img of your own ROM. No root, only Python 3.8+ (PC or Termux).

    python veux_make_boot.py ROM KERNEL [-o OUT]

ROM     one of
          the stock ROM by name: GLOBAL EU INDIA INDONESIA JAPAN RUSSIA TAIWAN TURKEY CHINA
            (loads about 34 MB from Xiaomi; the phone has to run exactly the version that is printed)
          the https link of a full ROM zip (loads only its boot part, if the server allows it)
          the ROM zip that is installed on the phone (with payload.bin or boot.img inside), or its boot.img
KERNEL  a VEUX AnyKernel3 zip, a VEUX *_boot.img or a raw Image

Ramdisk, Android version, security patch and command line stay those of the ROM; only the kernel changes.
"""
import argparse, bz2, hashlib, io, lzma, re, struct, sys, time, urllib.error, urllib.request, zipfile
from pathlib import Path

PAGE, PARTITION = 4096, 134217728
ARM64_MAGIC = b"ARM\x64"

# Xiaomi's current stock ROMs for veux (all Android 13): version, file on Xiaomi's server, SHA-256 of the boot.img inside.
STOCK_SERVER = "https://cdnorg.d.miui.com"
STOCK = {
    "GLOBAL": ("OS1.0.12.0.TKCMIXM", "miui_VEUXGlobal_OS1.0.12.0.TKCMIXM_c42114b47d_13.0.zip",
        "ac6522e4eed55782dd2ae61362e9d345d01a1f229c87333818511d5537fa79c5"),
    "EU": ("OS1.0.13.0.TKCEUXM", "miui_VEUXEEAGlobal_OS1.0.13.0.TKCEUXM_82c98a1644_13.0.zip",
        "2215941c9731fbc7d8e3ae3fc0ed02cf65f6ca7062b8bdd934bf6668cfbaaea5"),
    "INDIA": ("OS1.0.9.0.TKCINXM", "miui_VEUXINGlobal_OS1.0.9.0.TKCINXM_51ad1ccfae_13.0.zip",
        "27686a2a9b701eebd45497a038977c6cc77e855a3c43820421b6d7e7f0d573a4"),
    "INDONESIA": ("OS1.0.10.0.TKCIDXM", "miui_VEUXIDGlobal_OS1.0.10.0.TKCIDXM_a37aebc08f_13.0.zip",
        "7370d1175b176dc44a82976372f3e77cb3dd8424039fde4ec217b3c01363c0af"),
    "JAPAN": ("OS1.0.8.0.TKCJPXM", "miui_VEUXJPGlobal_OS1.0.8.0.TKCJPXM_7a4a66f1da_13.0.zip",
        "2cc7e7a38d292bae35c7fbad2515204f1c7bfcda9fde057fed12fc8b1dcbb023"),
    "RUSSIA": ("OS1.0.9.0.TKCRUXM", "miui_VEUXRUGlobal_OS1.0.9.0.TKCRUXM_a429c6acfe_13.0.zip",
        "41277b00daada6887a63ea094b3962a4713bd041e8b6ba0313cdcdc126b65264"),
    "TAIWAN": ("OS1.0.8.0.TKCTWXM", "miui_VEUXTWGlobal_OS1.0.8.0.TKCTWXM_f3804ef840_13.0.zip",
        "e4177b13a4abd9d2d1bfc04148d010dd4353a9678d4fb4426c7ddbb700d53697"),
    "TURKEY": ("OS1.0.8.0.TKCTRXM", "miui_VEUXTRGlobal_OS1.0.8.0.TKCTRXM_8e88f0e91f_13.0.zip",
        "21a8ea826f26f52acba6d551d3c622fd01e78cb7fa055e4d992dfeed1438b5bc"),
    "CHINA": ("OS1.0.10.0.TKCCNXM", "miui_VEUX_OS1.0.10.0.TKCCNXM_ab3d587cf1_13.0.zip",
        "0518f333cf5b29a3c82e8c9b929786d24c35df61f63bfdbacb266bc5a6cdbe80"),
}


class Refused(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Refused(why)


def pad(data, size=PAGE):
    return data + b"\0" * (-len(data) % size)


# --- boot.img, header version 3 ---------------------------------------------------------------------------

def parse_boot(data, what):
    need(data[:8] == b"ANDROID!", f"{what}: not a boot image")
    kernel, ramdisk = struct.unpack_from("<II", data, 8)
    version = struct.unpack_from("<I", data, 40)[0]
    need(version == 3, f"{what}: boot header version {version}, veux uses 3 (wrong device or vendor_boot.img?)")
    start = PAGE + len(pad(b"\0" * kernel))
    need(kernel > 0 and start + ramdisk <= len(data), f"{what}: truncated")
    return {"header": data[:PAGE], "kernel": data[PAGE:PAGE + kernel], "ramdisk": data[start:start + ramdisk]}


def rom_text(boot):
    v = struct.unpack_from("<I", boot["header"], 16)[0]
    return f"security patch {2000 + (v >> 4 & 127)}-{v & 15:02d}, ramdisk {len(boot['ramdisk'])} bytes"


# --- AVB: keep the ROM's properties, write the new hash, unsigned (needs an unlocked bootloader anyway) ----

def avb_parts(data):
    """Salt and property descriptors of an existing hash footer, or None."""
    foot = data[-64:]
    if foot[:4] != b"AVBf":
        return None
    offset, size = struct.unpack_from(">QQ", foot, 20)
    meta = data[offset:offset + size]
    need(meta[:4] == b"AVB0", "ROM boot.img: damaged AVB data")
    auth = struct.unpack_from(">Q", meta, 12)[0]
    desc_offset, desc_size = struct.unpack_from(">QQ", meta, 96)
    pos, end = 256 + auth + desc_offset, 256 + auth + desc_offset + desc_size
    need(end <= len(meta), "ROM boot.img: damaged AVB data")
    salt, props = None, []
    while pos < end:
        tag, following = struct.unpack_from(">QQ", meta, pos)
        raw = meta[pos:pos + 16 + following]
        if tag == 0:
            props.append(raw)
        elif tag == 2:
            name, salt_len, _ = struct.unpack_from(">III", raw, 56)
            need(raw[132:132 + name] == b"boot", "ROM boot.img: the AVB data is for another partition")
            salt = raw[132 + name:132 + name + salt_len]
        pos += 16 + following
    return (salt, props) if salt is not None else None


def add_footer(image, salt, props):
    digest = hashlib.sha256(salt + image).digest()
    body = struct.pack(">Q32sIIII60s", len(image), b"sha256", 4, len(salt), len(digest), 0, b"") + b"boot" + salt + digest
    body = pad(body, 8)
    descriptors = struct.pack(">QQ", 2, len(body)) + body + b"".join(props)
    aux = pad(descriptors, 64)
    header = bytearray(256)
    struct.pack_into(">4sIIQQI", header, 0, b"AVB0", 1, 0, 0, len(aux), 0)
    for at in (64, 80):   # no key, no key metadata: both point behind the descriptors
        struct.pack_into(">QQ", header, at, len(descriptors), 0)
    struct.pack_into(">QQ", header, 96, 0, len(descriptors))
    header[128:128 + 13] = b"avbtool 1.2.0"
    meta = bytes(header) + aux
    need(len(image) + len(pad(meta)) + PAGE <= PARTITION, "the kernel does not fit into the boot partition")
    footer = struct.pack(">4sIIQQQ28s", b"AVBf", 1, 0, len(image), len(image), len(meta), b"")
    return image + meta + b"\0" * (PARTITION - len(image) - len(meta) - 64) + footer


# --- input files --------------------------------------------------------------------------------------------

def varint(buf, pos):
    value = shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
        shift += 7


def fields(buf):
    """Minimal protobuf reader: (field number, value)."""
    pos = 0
    while pos < len(buf):
        key, pos = varint(buf, pos)
        kind = key & 7
        if kind == 0:
            value, pos = varint(buf, pos)
        elif kind == 2:
            size, pos = varint(buf, pos)
            value, pos = buf[pos:pos + size], pos + size
        else:
            size = {1: 8, 5: 4}.get(kind)
            need(size, "payload.bin: unknown format")
            value, pos = buf[pos:pos + size], pos + size
        yield key >> 3, value


def boot_from_payload(f, partition=b"boot"):
    head = f.read(24)
    need(head[:4] == b"CrAU", "payload.bin: unknown format")
    version, manifest_size, signature_size = struct.unpack(">QQI", head[4:])
    need(version == 2, f"payload.bin: unknown version {version}")
    manifest = list(fields(f.read(manifest_size)))
    base = 24 + manifest_size + signature_size
    block = next((v for k, v in manifest if k == 3), 4096)
    for part in (list(fields(v)) for k, v in manifest if k == 13):
        if next(v for k, v in part if k == 1) != partition:
            continue
        info = dict(fields(next(v for k, v in part if k == 7)))
        out = bytearray(info[1])
        for op in (list(fields(v)) for k, v in part if k == 8):
            one = dict(op)
            kind = one.get(1, 0)
            need(kind in (0, 1, 6, 7, 8), "this is an incremental update or uses an unknown compression; use the full ROM zip or its boot.img")
            data = b""
            if kind in (0, 1, 8):
                f.seek(base + one.get(2, 0))
                data = f.read(one[3])
                need(8 not in one or hashlib.sha256(data).digest() == one[8], "payload.bin: damaged, download it again")
                data = {0: bytes, 1: bz2.decompress, 8: lzma.decompress}[kind](data)
            at = 0
            for extent in (dict(fields(v)) for k, v in op if k == 6):
                size = extent[2] * block
                chunk = data[at:at + size]
                start = extent.get(1, 0) * block
                out[start:start + len(chunk)] = chunk
                at += size
        need(hashlib.sha256(out).digest() == info[2], "boot.img from payload.bin: checksum mismatch")
        return bytes(out)
    raise Refused(f"payload.bin: no {partition.decode()} partition inside")


class Remote(io.RawIOBase):
    """A file on a web server, read in pieces, so that only the boot part of a 4 GB ROM is downloaded."""

    def __init__(self, url):
        super().__init__()
        need(url.startswith("https://"), "only https links")
        self.url, self.pos, self.loaded = url, 0, 0
        self.size = int(self._get(0, 0)[1].rsplit("/", 1)[1])

    def _get(self, first, last):
        for attempt in range(5):
            try:
                ask = urllib.request.Request(self.url, headers={"Range": f"bytes={first}-{last}", "User-Agent": "veux-make-boot"})
                with urllib.request.urlopen(ask, timeout=60) as answer:
                    need(answer.status == 206, "the server cannot send parts of the file; download the ROM zip yourself")
                    data = answer.read()
                    if len(data) == last - first + 1:
                        return data, answer.headers["Content-Range"]
            except urllib.error.HTTPError as error:
                need(error.code >= 500, f"the server answers {error.code} for {self.url}")
            except OSError:
                pass
            time.sleep(2 * attempt + 1)
        raise Refused(f"no connection to {self.url}")

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        self.pos = offset + (0, self.pos, self.size)[whence]
        return self.pos

    def readinto(self, buffer):
        count = min(len(buffer), self.size - self.pos)
        if count <= 0:
            return 0
        buffer[:count] = self._get(self.pos, self.pos + count - 1)[0]
        self.pos += count
        self.loaded += count
        return count


class Window:
    """A stored (uncompressed) zip member as a file; ZipExtFile would read everything in between."""

    def __init__(self, f, start):
        self.f, self.start = f, start
        f.seek(start)

    def seek(self, offset):
        self.f.seek(self.start + offset)

    def read(self, count):
        data = self.f.read(count)
        need(len(data) == count, "payload.bin: truncated")
        return data


def boot_from_zip(f, name, partition=b"boot"):
    with zipfile.ZipFile(f) as z:
        names = z.namelist()
        need("anykernel.sh" not in names, f"{name} is a kernel zip; the ROM comes first, then the kernel")
        if "payload.bin" in names:
            info = z.getinfo("payload.bin")
            if info.compress_type != zipfile.ZIP_STORED:
                with z.open(info) as member:
                    return boot_from_payload(member, partition)
            f.seek(info.header_offset)
            head = f.read(30)
            need(head[:4] == b"PK\3\4", f"{name}: damaged zip")
            return boot_from_payload(Window(f, info.header_offset + 30 + sum(struct.unpack_from("<HH", head, 26))), partition)
        found = [n for n in names if n.split("/")[-1] == "boot.img"]
        need(len(found) == 1, f"{name}: no payload.bin and no single boot.img inside")
        return z.read(found[0])


def read_stock(name):
    version, file, digest = STOCK[name]
    print(f"Stock:    {name} {version} - only for a phone with exactly this version (Settings > About phone)")
    data = read_url(f"{STOCK_SERVER}/{version}/{file}")
    need(hashlib.sha256(data).hexdigest() == digest, "Xiaomi's file has changed; not used")
    return data


def read_url(url):
    remote = Remote(url)
    data = boot_from_zip(io.BufferedReader(remote, 1 << 20), url.rsplit("/", 1)[-1])
    print(f"Loaded:   {remote.loaded >> 20} of {remote.size >> 20} MB from {url.split('/')[2]}")
    return data


def read_rom(path):
    with path.open("rb") as f:
        magic = f.read(8)
    if magic == b"ANDROID!":
        return path.read_bytes()
    need(zipfile.is_zipfile(path), f"{path.name}: neither a ROM zip nor a boot.img")
    with path.open("rb") as f:
        return boot_from_zip(f, path.name)


def read_kernel(path):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            need("Image" in z.namelist(), f"{path.name}: no Image inside; use the VEUX AnyKernel3 zip")
            data = z.read("Image")
    else:
        data = path.read_bytes()
        if data[:8] == b"ANDROID!":
            data = parse_boot(data, path.name)["kernel"]
    need(data[56:60] == ARM64_MAGIC, f"{path.name}: no arm64 kernel")
    banner = re.search(rb"Linux version (5\.4\.\d+[^ ]*)", data)
    need(banner, f"{path.name}: not a Linux 5.4 kernel, wrong device")
    return data, banner.group(1).decode()


def build(rom, kernel):
    old = parse_boot(rom, "ROM boot.img")
    need(old["kernel"][56:60] != ARM64_MAGIC or re.search(rb"Linux version 5\.4\.", old["kernel"]),
         "ROM boot.img: its kernel is not 5.4, this is not a veux ROM")
    header = bytearray(old["header"])
    struct.pack_into("<I", header, 8, len(kernel))
    image = bytes(header) + pad(kernel) + pad(old["ramdisk"])
    salt, props = avb_parts(rom) or (hashlib.sha256(old["ramdisk"]).digest(), [])
    result = add_footer(image, salt, props)
    new = parse_boot(result, "result")
    need(new["kernel"] == kernel and new["ramdisk"] == old["ramdisk"] and new["header"][12:] == old["header"][12:]
         and len(result) == PARTITION, "self check failed")
    return result, old


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("rom")
    p.add_argument("kernel", type=Path)
    p.add_argument("-o", "--output", type=Path)
    args = p.parse_args(argv)
    try:
        stock, link = args.rom.upper() in STOCK, args.rom.startswith(("https://", "http://"))
        for path in (args.kernel, *([] if stock or link else [Path(args.rom)])):
            need(path.is_file(), f"file not found: {path}")
        kernel, version = read_kernel(args.kernel)
        rom = read_stock(args.rom.upper()) if stock else read_url(args.rom) if link else read_rom(Path(args.rom))
        name = f"{args.rom.upper()}-{STOCK[args.rom.upper()][0]}" if stock else Path(args.rom.split("?")[0]).stem
        result, old = build(rom, kernel)
        out = args.output or Path(f"boot-{version.split('-')[0]}-{name}.img")
        backup = out.with_name("original-" + out.name)
        for path in (out, backup):
            need(not path.exists(), f"{path} already exists")
        backup.write_bytes(rom)
        out.write_bytes(result)
    except (Refused, zipfile.BadZipFile, lzma.LZMAError, struct.error, IndexError, KeyError, StopIteration) as error:
        print(f"STOPPED: {error or type(error).__name__}", file=sys.stderr)
        return 1
    print(f"ROM:      {rom_text(old)}\nKernel:   {version}\nNew:      {out}\n          sha256 {hashlib.sha256(result).hexdigest()}"
          f"\nOriginal: {backup} (keep it, this is the way back)\n\nfastboot flash boot {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
