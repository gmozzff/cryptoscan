"""Packer, bundler, and high-entropy executable section detector."""

from __future__ import annotations

from .models import PackerHit, SectionSpan

_BYTE_SIGNATURES: tuple[tuple[str, bytes, str, str], ...] = (
    ("UPX", b"UPX!", "HIGH", "UPX packer magic marker"),
    ("PyInstaller", b"MEI\x0c\x0b\x0a\x0b\x0e", "HIGH", "PyInstaller CArchive magic cookie"),
    ("PyInstaller", b"PYZ-00.pyz", "MEDIUM", "Embedded PyInstaller PYZ archive"),
    ("NSIS", b"NullsoftInst", "HIGH", "Nullsoft Scriptable Install System marker"),
    ("Inno Setup", b"Inno Setup Setup Data", "HIGH", "Inno Setup installer signature"),
)

_PACKER_SECTIONS: dict[str, str] = {
    "upx0": "UPX",
    "upx1": "UPX",
    "upx2": "UPX",
    ".upx0": "UPX",
    ".upx1": "UPX",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
    ".themida": "Themida",
    ".aspack": "ASPack",
}


def detect_packers(
    data: bytes,
    sections: list[SectionSpan],
    *,
    exec_entropy_threshold: float = 7.2,
) -> list[PackerHit]:
    """Detect known packer/installer signatures and high-entropy executable sections."""
    hits: list[PackerHit] = []
    seen: set[tuple[str, str]] = set()

    for name, marker, conf, desc in _BYTE_SIGNATURES:
        idx = data.find(marker)
        if idx != -1:
            hits.append(PackerHit(name=name, indicator=desc, confidence=conf, offset=idx))
            seen.add((name, desc))

    for sec in sections:
        lower = sec.name.lower()
        if lower in _PACKER_SECTIONS:
            packer_name = _PACKER_SECTIONS[lower]
            ind = f"Packer section '{sec.name}'"
            if (packer_name, ind) not in seen:
                hits.append(PackerHit(name=packer_name, indicator=ind, confidence="HIGH", offset=sec.offset))
                seen.add((packer_name, ind))
        if sec.executable and sec.size >= 256 and sec.entropy >= exec_entropy_threshold:
            ind = f"High-entropy executable section '{sec.name}' ({sec.entropy:.2f})"
            hits.append(PackerHit(name="High-Entropy Exec", indicator=ind, confidence="MEDIUM", offset=sec.offset))

    return hits
