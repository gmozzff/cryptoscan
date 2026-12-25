# Changelog

## [0.2.0] - 2026-12-22

### Added
- Fast single-byte XOR obfuscation marker detector (`xor_scan.py`, keys `0x01..0xFF`) for `flag{`, `FLAG{`, `CTF{`, `http://`, `https://`, `/bin/sh`, and PE stub markers, plus `--no-xor` CLI flag.
- Updated CI workflow to use isolated `pip install -e .` for Python 3.12+ runners.

## [0.1.0] - 2026-12-22

### Added
- Multi-format container detection and section mapping for ELF32/ELF64, PE32/PE64, ESP32 (`0xE9`), and raw firmware (`formats.py`).
- Cryptographic constant scanner covering AES S-box/InvS-box/Te0/Rcon, SHA-256/512/1, MD5 (with SHA-1 IV overlap suppression), Blowfish P-array, CRC32/CRC32C, ChaCha20/Salsa20, RC4 identity S-box, and Base64 alphabets (`signatures.py`).
- Packer and bundler indicator detection for UPX, PyInstaller, NSIS, Inno Setup, VMProtect/Themida/ASPack sections, and high-entropy executable sections (`packers.py`).
- Sliding-window Shannon entropy analyzer merging adjacent high-entropy regions plus compact ASCII sparkline output (`entropy.py`).
- Terminal, JSON, and Markdown formatters, batch CLI (`cli.py`), unit/integration tests (`tests/`), and GitHub Actions CI with `ruff` and strict `mypy`.
