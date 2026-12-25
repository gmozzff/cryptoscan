"""Tests for cryptoscan container parsing, crypto signatures, entropy, packers, and CLI."""

from __future__ import annotations

import io
import json
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from cryptoscan.cli import main
from cryptoscan.entropy import sliding_entropy_regions
from cryptoscan.formats import detect_container
from cryptoscan.scanner import scan_bytes
from cryptoscan.signatures import AES_SBOX_16, BLOWFISH_P, CRC32_IEEE, SHA1_IV, SHA256_IV


def _build_synthetic_pe64(sec_name: bytes, payload: bytes) -> bytes:
    mz = bytearray(0x80)
    mz[0:2] = b"MZ"
    struct.pack_into("<I", mz, 0x3C, 0x80)

    pe_hdr = b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt_hdr = bytearray(0xF0)
    struct.pack_into("<H", opt_hdr, 0, 0x20B)
    struct.pack_into("<Q", opt_hdr, 24, 0x140000000)

    raw_ptr = 0x200
    sec_hdr = bytearray(40)
    sec_hdr[0 : len(sec_name)] = sec_name[:8]
    struct.pack_into(
        "<IIIIIIHHI",
        sec_hdr,
        8,
        len(payload),
        0x1000,
        len(payload),
        raw_ptr,
        0,
        0,
        0,
        0,
        0x60000020,  # IMAGE_SCN_MEM_EXECUTE
    )
    head = bytes(mz) + pe_hdr + bytes(opt_hdr) + bytes(sec_hdr)
    return head.ljust(raw_ptr, b"\x00") + payload


class TestCryptoscan(unittest.TestCase):
    def test_pe64_upx_and_crypto_detection(self) -> None:
        rng = random.Random(42)
        high_ent = bytes(rng.randrange(256) for _ in range(1024))
        payload = b"UPX!" + AES_SBOX_16 + struct.pack("<4I", *BLOWFISH_P) + high_ent
        pe = _build_synthetic_pe64(b"UPX0", payload)

        report = scan_bytes(pe, "packed.exe", window_size=256, step=128, entropy_threshold=7.2)
        self.assertEqual(report.container.format_name, "PE64")
        self.assertEqual(report.container.sections[0].name, "UPX0")

        algos = {c.algorithm for c in report.crypto_hits}
        self.assertIn("AES", algos)
        self.assertIn("Blowfish", algos)
        for c in report.crypto_hits:
            self.assertEqual(c.section, "UPX0")
            self.assertIsNotNone(c.vaddr)

        packers = {p.name for p in report.packer_hits}
        self.assertIn("UPX", packers)
        self.assertGreater(len(report.high_entropy_regions), 0)
        self.assertGreater(len(report.sparkline), 0)

    def test_sha1_suppresses_md5_and_esp32_detection(self) -> None:
        esp_hdr = bytearray(24)
        esp_hdr[0] = 0xE9
        esp_hdr[1] = 2
        blob = (
            bytes(esp_hdr)
            + struct.pack("<5I", *SHA1_IV)
            + struct.pack("<4I", *SHA256_IV)
            + struct.pack("<4I", *CRC32_IEEE)
            + b"expand 32-byte k"
            + b"MEI\x0c\x0b\x0a\x0b\x0e"
        )
        info = detect_container(blob)
        self.assertEqual(info.format_name, "ESP32")

        report = scan_bytes(blob, "fw.bin")
        algos = {c.algorithm for c in report.crypto_hits}
        self.assertIn("SHA-1", algos)
        self.assertNotIn("MD5", algos)
        self.assertIn("SHA-256", algos)
        self.assertIn("CRC32", algos)
        self.assertIn("ChaCha20/Salsa20", algos)
        self.assertIn("PyInstaller", {p.name for p in report.packer_hits})

    def test_sliding_entropy_validation_and_empty(self) -> None:
        self.assertEqual(sliding_entropy_regions(b""), ([], ""))
        with self.assertRaises(ValueError):
            sliding_entropy_regions(b"a" * 32, window_size=4)
        with self.assertRaises(ValueError):
            sliding_entropy_regions(b"a" * 32, step=0)
        with self.assertRaises(ValueError):
            sliding_entropy_regions(b"a" * 32, threshold=9.0)

    @unittest.skipUnless(shutil.which("gcc") is not None, "gcc not available")
    def test_elf64_gcc_binary_and_cli_modes(self) -> None:
        src_code = r"""
        #include <stdint.h>
        #include <stdio.h>
        const uint8_t sbox[16] = {
            0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76
        };
        int main(void) { printf("%02x\n", sbox[0]); return 0; }
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            src = tmp / "aes.c"
            exe = tmp / "aes"
            md = tmp / "report.md"
            src.write_text(src_code, encoding="utf-8")
            subprocess.run(["gcc", str(src), "-o", str(exe)], check=True, capture_output=True)

            out_json = io.StringIO()
            with redirect_stdout(out_json):
                rc = main([str(exe), "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out_json.getvalue())
            self.assertEqual(payload["format"], "ELF64")
            self.assertTrue(any(c["algorithm"] == "AES" for c in payload["crypto_hits"]))

            rc_md = main([str(exe), "--markdown", "-o", str(md)])
            self.assertEqual(rc_md, 0)
            self.assertIn("### Crypto Constants", md.read_text(encoding="utf-8"))

            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(main([str(exe), "--json", "--markdown"]), 2)
                self.assertEqual(main([str(tmp / "missing")]), 1)

    def test_single_byte_xor_detection(self) -> None:
        secret = b"flag{xor_scanner_ok_2026_test_msg}"
        encoded = b"\x00" * 32 + bytes(b ^ 0x5A for b in secret) + b"\x00" * 32
        report = scan_bytes(encoded, "xor.bin")
        self.assertEqual(len(report.xor_hits), 1)
        self.assertEqual(report.xor_hits[0]["key"], "0x5a")
        self.assertEqual(report.xor_hits[0]["marker"], "flag{")
        self.assertTrue(report.xor_hits[0]["preview"].startswith("flag{xor_scanner_ok"))


if __name__ == "__main__":
    unittest.main()
