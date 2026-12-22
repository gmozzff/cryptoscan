"""Cryptographic constant and lookup-table signature scanner."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .models import SectionSpan, SignatureHit


@dataclass(frozen=True)
class _Sig:
    sig_id: str
    algorithm: str
    signature: str
    pattern: bytes
    confidence: str
    detail: str
    suppress_if_present: tuple[str, ...] = ()


def _w32(words: tuple[int, ...], endian: str) -> bytes:
    return struct.pack(f"{endian}{len(words)}I", *words)


def _w64(words: tuple[int, ...], endian: str) -> bytes:
    return struct.pack(f"{endian}{len(words)}Q", *words)


AES_SBOX_16 = bytes(
    [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76]
)
AES_INV_SBOX_16 = bytes(
    [0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB]
)
AES_RCON = bytes([0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36])
AES_TE0_4 = (0xC66363A5, 0xF87C7C84, 0xEE777799, 0xF67B7B8D)

SHA256_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A)
SHA256_K = (0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
SHA512_IV = (0x6A09E667F3BCC908, 0xBB67AE8584CAA73B)
SHA1_IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
MD5_IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
MD5_T = (0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)
BLOWFISH_P = (0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344)
CRC32_IEEE = (0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA)
CRC32C = (0x00000000, 0xF26B8303, 0xE13B70F7, 0x1350F3F4)
RC4_IDENTITY = bytes(range(256))
BASE64_STD = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
BASE64_URL = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

SIGNATURES: tuple[_Sig, ...] = (
    _Sig("aes_sbox", "AES", "AES Forward S-box", AES_SBOX_16, "HIGH", "Rijndael S-box prefix (16 bytes)."),
    _Sig("aes_inv_sbox", "AES", "AES Inverse S-box", AES_INV_SBOX_16, "HIGH", "Rijndael inverse S-box prefix."),
    _Sig("aes_te0_le", "AES", "AES Te0 Table (LE)", _w32(AES_TE0_4, "<"), "HIGH", "AES T-table Te0 (LE)."),
    _Sig("aes_te0_be", "AES", "AES Te0 Table (BE)", _w32(AES_TE0_4, ">"), "HIGH", "AES T-table Te0 (BE)."),
    _Sig("aes_rcon", "AES", "AES Rcon Table", AES_RCON, "MEDIUM", "Rijndael round constants 0x01..0x36."),
    _Sig("sha256_iv_le", "SHA-256", "SHA-256 IV (LE)", _w32(SHA256_IV, "<"), "HIGH", "H0..H3 initial hash (LE)."),
    _Sig("sha256_iv_be", "SHA-256", "SHA-256 IV (BE)", _w32(SHA256_IV, ">"), "HIGH", "H0..H3 initial hash (BE)."),
    _Sig("sha256_k_le", "SHA-256", "SHA-256 K Table (LE)", _w32(SHA256_K, "<"), "HIGH", "Round constants K0..K3 (LE)."),
    _Sig("sha256_k_be", "SHA-256", "SHA-256 K Table (BE)", _w32(SHA256_K, ">"), "HIGH", "Round constants K0..K3 (BE)."),
    _Sig("sha512_iv_le", "SHA-512", "SHA-512 IV (LE)", _w64(SHA512_IV, "<"), "HIGH", "H0..H1 initial hash (LE)."),
    _Sig("sha512_iv_be", "SHA-512", "SHA-512 IV (BE)", _w64(SHA512_IV, ">"), "HIGH", "H0..H1 initial hash (BE)."),
    _Sig("sha1_iv_le", "SHA-1", "SHA-1 IV (LE)", _w32(SHA1_IV, "<"), "HIGH", "H0..H4 initial hash (LE)."),
    _Sig("sha1_iv_be", "SHA-1", "SHA-1 IV (BE)", _w32(SHA1_IV, ">"), "HIGH", "H0..H4 initial hash (BE)."),
    _Sig("md5_iv_le", "MD5", "MD5 IV (LE)", _w32(MD5_IV, "<"), "HIGH", "A..D initial state (LE).", ("sha1_iv_le",)),
    _Sig("md5_iv_be", "MD5", "MD5 IV (BE)", _w32(MD5_IV, ">"), "HIGH", "A..D initial state (BE).", ("sha1_iv_be",)),
    _Sig("md5_t_le", "MD5", "MD5 Sine Table (LE)", _w32(MD5_T, "<"), "HIGH", "Round constants T1..T4 (LE)."),
    _Sig("md5_t_be", "MD5", "MD5 Sine Table (BE)", _w32(MD5_T, ">"), "HIGH", "Round constants T1..T4 (BE)."),
    _Sig("blowfish_p_le", "Blowfish", "Blowfish P-array (LE)", _w32(BLOWFISH_P, "<"), "HIGH", "Pi digits P0..P3 (LE)."),
    _Sig("blowfish_p_be", "Blowfish", "Blowfish P-array (BE)", _w32(BLOWFISH_P, ">"), "HIGH", "Pi digits P0..P3 (BE)."),
    _Sig("crc32_le", "CRC32", "CRC32 IEEE Table (LE)", _w32(CRC32_IEEE, "<"), "HIGH", "0xEDB88320 lookup table (LE)."),
    _Sig("crc32_be", "CRC32", "CRC32 IEEE Table (BE)", _w32(CRC32_IEEE, ">"), "HIGH", "0xEDB88320 lookup table (BE)."),
    _Sig("crc32c_le", "CRC32C", "CRC32C Table (LE)", _w32(CRC32C, "<"), "HIGH", "0x82F63B78 lookup table (LE)."),
    _Sig("crc32c_be", "CRC32C", "CRC32C Table (BE)", _w32(CRC32C, ">"), "HIGH", "0x82F63B78 lookup table (BE)."),
    _Sig("chacha_sigma", "ChaCha20/Salsa20", "Sigma Constant", b"expand 32-byte k", "HIGH", "256-bit key constant."),
    _Sig("chacha_tau", "ChaCha20/Salsa20", "Tau Constant", b"expand 16-byte k", "HIGH", "128-bit key constant."),
    _Sig("rc4_identity", "RC4", "Identity 256B S-box", RC4_IDENTITY, "MEDIUM", "Sequential 0x00..0xFF lookup table."),
    _Sig("base64_std", "Base64", "Standard Alphabet", BASE64_STD, "MEDIUM", "RFC 4648 standard Base64 table."),
    _Sig("base64_url", "Base64", "URL-Safe Alphabet", BASE64_URL, "MEDIUM", "RFC 4648 URL-safe Base64 table."),
)


def _locate_section(offset: int, sections: list[SectionSpan]) -> tuple[str, int | None]:
    for sec in sections:
        if sec.offset <= offset < sec.offset + sec.size:
            vaddr = (sec.vaddr + (offset - sec.offset)) if sec.vaddr is not None else None
            return sec.name, vaddr
    return "<raw>", None


def scan_crypto_signatures(
    data: bytes,
    sections: list[SectionSpan],
    *,
    max_hits_per_sig: int = 8,
) -> list[SignatureHit]:
    """Scan binary bytes for known cryptographic constants and attribute hits to sections."""
    hits: list[SignatureHit] = []
    matched_by_sig: dict[str, set[int]] = {}

    for sig in SIGNATURES:
        if len(data) < len(sig.pattern):
            continue
        pos = 0
        count = 0
        while count < max_hits_per_sig:
            idx = data.find(sig.pattern, pos)
            if idx == -1:
                break
            if any(idx in matched_by_sig.get(parent, ()) for parent in sig.suppress_if_present):
                pos = idx + 1
                continue
            matched_by_sig.setdefault(sig.sig_id, set()).add(idx)
            sec_name, vaddr = _locate_section(idx, sections)
            hits.append(
                SignatureHit(
                    algorithm=sig.algorithm,
                    signature=sig.signature,
                    section=sec_name,
                    offset=idx,
                    vaddr=vaddr,
                    confidence=sig.confidence,
                    detail=sig.detail,
                )
            )
            count += 1
            pos = idx + len(sig.pattern)

    hits.sort(key=lambda h: (h.offset, h.algorithm, h.signature))
    return hits
