<div align="center">

<h1>cryptoscan</h1>

<p>
  <b>Zero-dependency crypto signature, sliding-window entropy &amp; packer scanner for ELF, PE, and raw firmware</b>
</p>

<p>
  <img src="https://img.shields.io/badge/Version-0.2.0-0D1117?style=flat-square&logoColor=F85149" alt="Version 0.2.0" />
  <img src="https://img.shields.io/badge/Python-3.9%2B-0D1117?style=flat-square&logo=python&logoColor=58A6FF" alt="Python 3.9+" />
  <img src="https://img.shields.io/badge/Dependencies-0-0D1117?style=flat-square&logoColor=3FB950" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/License-MIT-0D1117?style=flat-square&logoColor=C9D1D9" alt="MIT License" />
</p>

</div>

## 1. Project Overview

`cryptoscan` helps reverse engineers and CTF players quickly identify embedded cryptographic routines, encoding tables, single-byte XOR-obfuscated markers, high-entropy encrypted payloads, and common packers across **ELF32/ELF64**, **PE32/PE64**, **ESP32 (`0xE9`)**, and **raw firmware** binaries—with zero runtime dependencies.

## 2. Features

- **Multi-Format Container Awareness:** Parses ELF and PE section tables to report both file offsets and virtual addresses for every match, and gracefully handles ESP32 images and raw dumps.
- **Broad Crypto Constant Coverage:** Detects AES (S-box, InvS-box, Te0, Rcon), SHA-256/512/1, MD5 (suppressing duplicate IV matches inside SHA-1), Blowfish P-array, CRC32 IEEE/Castagnoli, ChaCha20/Salsa20, RC4 identity S-box, and Base64 standard/URL-safe alphabets.
- **Single-Byte XOR Marker Detector:** Scans keys `0x01..0xFF` for obfuscated ASCII markers (`flag{`, `FLAG{`, `CTF{`, `http://`, `https://`, `/bin/sh`, PE stub text) with printable-ratio filtering to suppress false positives.
- **Sliding-Window Entropy &amp; Sparkline:** Computes configurable sliding-window Shannon entropy, merges contiguous high-entropy regions, and prints a compact ASCII entropy profile.
- **Packer &amp; Bundler Detection:** Flags UPX, PyInstaller, NSIS, Inno Setup, VMProtect/Themida/ASPack sections, and high-entropy executable sections.
- **Multiple Output Formats:** Clean terminal report, batch `--json`, and writeup-ready `--markdown`.

## 3. Demo

```console
$ cryptoscan ./sample.bin
=== cryptoscan :: ./sample.bin ===
  Format  : ELF64 | Size: 16,120 bytes
  Entropy : 3.45 / 8.00 | Profile: [.:=-=++.. :-=.]

[Crypto Signatures (1)]
  [HIGH  ] AES              AES Forward S-box        sec=.rodata off=0x2000 vaddr=0x2000
```

## 4. Architecture

```text
CLI (cli.py)
  └── scanner.py
        ├── formats.py     -> ELF, PE, ESP32, and RAW section extraction
        ├── entropy.py     -> Overall & sliding-window entropy + sparkline
        ├── signatures.py  -> Crypto constant & lookup-table matcher
        ├── xor_scan.py    -> Fast single-byte XOR obfuscation marker detector
        ├── packers.py     -> Packer markers & high-entropy exec heuristics
        └── formatter.py   -> Terminal, JSON, and Markdown rendering
```

## 5. Installation

Requires **Python 3.9+** (zero runtime dependencies).

```bash
git clone https://github.com/gmozzff/cryptoscan.git
cd cryptoscan
pip install -e .
```

## 6. Usage

```bash
cryptoscan [OPTIONS] <file1> [file2 ...]
```

| Flag | Description |
| :--- | :--- |
| `--window N` | Sliding-window size in bytes (default: `1024`) |
| `--step N` | Sliding-window step in bytes (default: `512`) |
| `--entropy-threshold F` | High-entropy threshold `0.0–8.0` (default: `7.2`) |
| `--no-xor` | Skip single-byte XOR marker scan |
| `--json` | Output structured JSON report |
| `--markdown` | Output Markdown report for writeups |
| `-o, --output PATH` | Write report to a file |
| `-V, --version` | Show installed version |

## 7. Examples

Scan a firmware dump with finer entropy resolution:

```bash
cryptoscan firmware.bin --window 512 --step 256 --entropy-threshold 7.0
```

Batch-scan multiple samples to JSON:

```bash
cryptoscan ./a.elf ./b.exe --json | jq '.[].crypto_hits'
```

## 8. Configuration

No configuration files or environment variables are required.

## 9. Testing

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
ruff check src tests
mypy src/cryptoscan
```

## 10. Roadmap

- [x] Add single-byte XOR candidate marker detector (`v0.2.0`).
- [ ] Add Mach-O section parsing (`v0.3.0`).
- [ ] Add custom YARA-lite JSON signature packs (`v0.3.0`).

## 11. Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## 12. Security &amp; Ethical Use

See [SECURITY.md](SECURITY.md).

## 13. License

Released under the [MIT License](LICENSE).
