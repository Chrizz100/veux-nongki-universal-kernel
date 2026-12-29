#!/usr/bin/env python3
"""tools/veux_make_boot.py: only the kernel may change, everything else has to be the ROM's."""
import contextlib, bz2, hashlib, importlib.util, io, lzma, struct, sys, tempfile, unittest, zipfile
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
TOOL = Path(__file__).resolve().parents[2] / "tools/veux_make_boot.py"
spec = importlib.util.spec_from_file_location("veux_make_boot", TOOL)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def kernel(version="5.4.292-qgki", size=300000):
    head = bytearray(64)
    head[56:60] = b"ARM\x64"
    body = b"Linux version " + version.encode() + b" (builder)"
    return bytes(head) + body + bytes(i % 251 for i in range(size - 64 - len(body)))


RAMDISK = b"\x02\x21\x4c\x18" + b"ramdisk of the rom" * 5000
PROP = struct.pack(">QQQQ", 0, 40, 3, 5) + b"key\0value\0" + b"\0" * 14


def rom(version=3, linux="5.4.302-rom", android=17, footer=True):
    k = kernel(linux, 200001)
    header = bytearray(4096)
    struct.pack_into("<8sIII", header, 0, b"ANDROID!", len(k), len(RAMDISK), android << 25 | (26 << 4) | 11)
    struct.pack_into("<II", header, 20, 1580, 0)
    struct.pack_into("<I", header, 40, version)
    image = bytes(header) + m.pad(k) + m.pad(RAMDISK)
    return m.add_footer(image, b"\x11" * 32, [PROP]) if footer else image


def vint(n):
    out = b""
    while n > 127:
        out, n = out + bytes([n & 127 | 128]), n >> 7
    return out + bytes([n])


def field(number, value):
    if isinstance(value, int):
        return vint(number << 3) + vint(value)
    return vint(number << 3 | 2) + vint(len(value)) + value


def payload(image, kind=None):
    """payload.bin with an unrelated partition first and boot split into raw, bz2, xz and zero operations."""
    step = 4096 * 20
    data, ops, at = b"other", b"", 0
    while at < len(image):
        chunk = image[at:at + step]
        n = (at // step) % 3
        op, packed = ((6, b"") if not any(chunk) else
                      [(0, chunk), (1, bz2.compress(chunk)), (8, lzma.compress(chunk))][n])
        row = field(1, op if kind is None else kind)
        if packed:
            row += field(2, len(data)) + field(3, len(packed)) + field(8, hashlib.sha256(packed).digest())
        row += field(6, (field(1, at // 4096) if at else b"") + field(2, len(chunk) // 4096))
        ops += field(8, row)
        data, at = data + packed, at + step
    boot = field(1, b"boot") + field(7, field(1, len(image)) + field(2, hashlib.sha256(image).digest())) + ops
    manifest = field(3, 4096) + field(13, field(1, b"system")) + field(13, boot)
    return b"CrAU" + struct.pack(">QQI", 2, len(manifest), 7) + manifest + b"signed!" + data


class MakeBootTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.ak3 = self.dir / "VEUX-AK3.zip"
        with zipfile.ZipFile(self.ak3, "w") as z:
            z.writestr("anykernel.sh", "")
            z.writestr("Image", kernel())

    def run_tool(self, rom_path, kernel_path=None):
        self.err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(self.err):
            return m.main([str(rom_path), str(kernel_path or self.ak3), "-o", str(self.dir / "new.img")])

    def write(self, name, data):
        (self.dir / name).write_bytes(data)
        return self.dir / name

    def check(self, original):
        new = (self.dir / "new.img").read_bytes()
        a, b = m.parse_boot(original, "a"), m.parse_boot(new, "b")
        self.assertEqual(b["kernel"], kernel())
        self.assertEqual(b["ramdisk"], RAMDISK)
        self.assertEqual(a["header"][12:], b["header"][12:])
        self.assertEqual(len(new), m.PARTITION)
        self.assertEqual((self.dir / "original-new.img").read_bytes(), original)
        return m.avb_parts(new)

    def test_boot_img(self):
        original = rom()
        self.assertEqual(self.run_tool(self.write("boot.img", original)), 0, self.err.getvalue())
        self.assertEqual(self.check(original), (b"\x11" * 32, [PROP]))

    def test_same_kernel_gives_the_same_image(self):
        original = rom()
        path = self.write("boot.img", original)
        self.assertEqual(self.run_tool(path, path), 0)
        self.assertEqual((self.dir / "new.img").read_bytes(), original)

    def test_image_without_avb(self):
        original = rom(footer=False)
        self.assertEqual(self.run_tool(self.write("boot.img", original)), 0, self.err.getvalue())
        self.check(original)

    def test_rom_zip_with_payload(self):
        original = rom()
        with zipfile.ZipFile(self.dir / "rom.zip", "w") as z:
            z.writestr("payload.bin", payload(original))
        self.assertEqual(self.run_tool(self.dir / "rom.zip"), 0, self.err.getvalue())
        self.check(original)

    def test_rom_zip_with_boot_img(self):
        original = rom()
        with zipfile.ZipFile(self.dir / "rom.zip", "w") as z:
            z.writestr("images/boot.img", original)
            z.writestr("images/vendor_boot.img", b"x")
        self.assertEqual(self.run_tool(self.dir / "rom.zip"), 0, self.err.getvalue())
        self.check(original)

    def test_refusals_write_nothing(self):
        good = self.write("boot.img", rom())
        damaged = bytearray(payload(rom()))
        damaged[-5000] ^= 1
        cases = {
            "header version 4": (self.write("v4.img", rom(version=4)), None, "header version 4"),
            "vendor_boot": (self.write("vb.img", b"VNDRBOOT" + b"\0" * 9000), None, "neither"),
            "other device": (self.write("other.img", rom(linux="4.19.1")), None, "not 5.4"),
            "swapped order": (self.ak3, good, "kernel zip"),
            "foreign kernel": (good, self.write("Image", kernel("4.14.190")), "not a Linux 5.4"),
            "too big": (good, self.write("Big", kernel(size=m.PARTITION)), "does not fit"),
        }
        for name, data in (("damaged", bytes(damaged)), ("incremental", payload(rom(), kind=4))):
            with zipfile.ZipFile(self.dir / f"{name}.zip", "w") as z:
                z.writestr("payload.bin", data)
            cases[name] = (self.dir / f"{name}.zip", None, "damaged" if name == "damaged" else "incremental")
        for name, (rom_path, kernel_path, words) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.run_tool(rom_path, kernel_path), 1)
                self.assertIn(words, self.err.getvalue())
                self.assertFalse((self.dir / "new.img").exists())

    def test_link_loads_only_the_boot_part(self):
        original, memory = rom(), io.BytesIO()
        with zipfile.ZipFile(memory, "w") as z:
            z.writestr("system.bin", bytes(40_000_000))
            z.writestr("payload.bin", payload(original))
            z.writestr("other.bin", bytes(40_000_000))
        blob, loaded = memory.getvalue(), []

        def get(remote, first, last):
            loaded.append(last - first + 1)
            return blob[first:last + 1], f"bytes {first}-{last}/{len(blob)}"
        with mock.patch.object(m.Remote, "_get", get):
            self.assertEqual(self.run_tool("https://example.org/rom.zip"), 0, self.err.getvalue())
            self.check(original)
            self.assertLess(sum(loaded), 10_000_000)
            self.assertEqual(self.run_tool("http://example.org/rom.zip"), 1)
            with mock.patch.dict(m.STOCK, {"EU": ("V", "f.zip", "0" * 64)}):
                (self.dir / "new.img").unlink(); (self.dir / "original-new.img").unlink()
                self.assertEqual(self.run_tool("eu"), 1)
                self.assertIn("has changed", self.err.getvalue())

    def test_stock_table(self):
        self.assertEqual(len({row[2] for row in m.STOCK.values()}), 9)
        root = TOOL.parents[1]
        workflow, readme = (root / ".github/workflows/veux-boot-images.yml").read_text(), (root / "README.md").read_text()
        for name, (version, file, digest) in m.STOCK.items():
            self.assertIn(f"        - {name} {version}\n", workflow)
            self.assertIn(f'"{name}"', workflow)
            self.assertIn(f"|{name}|`{version}`|", readme)
            self.assertIn(f"_{version}_", file)
            self.assertRegex(digest, "^[0-9a-f]{64}$")

    def test_existing_files_are_kept(self):
        self.write("new.img", b"mine")
        self.assertEqual(self.run_tool(self.write("boot.img", rom())), 1)
        self.assertEqual((self.dir / "new.img").read_bytes(), b"mine")


if __name__ == "__main__":
    unittest.main()
