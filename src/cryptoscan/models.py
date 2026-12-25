"""Typed dataclasses for cryptoscan container metadata, crypto hits, packers, and entropy."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class SectionSpan:
    name: str
    offset: int
    size: int
    vaddr: int | None
    executable: bool = False
    entropy: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "offset": hex(self.offset),
            "size": self.size,
            "vaddr": hex(self.vaddr) if self.vaddr is not None else None,
            "executable": self.executable,
            "entropy": round(self.entropy, 4),
        }


@dataclass(frozen=True)
class ContainerInfo:
    format_name: str  # "ELF32", "ELF64", "PE32", "PE64", "ESP32", "RAW"
    file_size: int
    sections: list[SectionSpan] = field(default_factory=list)


@dataclass(frozen=True)
class SignatureHit:
    algorithm: str
    signature: str
    section: str
    offset: int
    vaddr: int | None
    confidence: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "signature": self.signature,
            "section": self.section,
            "offset": hex(self.offset),
            "vaddr": hex(self.vaddr) if self.vaddr is not None else None,
            "confidence": self.confidence,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class PackerHit:
    name: str
    indicator: str
    confidence: str
    offset: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "indicator": self.indicator,
            "confidence": self.confidence,
            "offset": hex(self.offset) if self.offset is not None else None,
        }


@dataclass(frozen=True)
class EntropyRegion:
    start_offset: int
    end_offset: int
    max_entropy: float
    avg_entropy: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "start_offset": hex(self.start_offset),
            "end_offset": hex(self.end_offset),
            "size": self.end_offset - self.start_offset,
            "max_entropy": round(self.max_entropy, 4),
            "avg_entropy": round(self.avg_entropy, 4),
        }


@dataclass(frozen=True)
class ScanReport:
    path: str
    container: ContainerInfo
    overall_entropy: float
    sparkline: str
    crypto_hits: list[SignatureHit] = field(default_factory=list)
    packer_hits: list[PackerHit] = field(default_factory=list)
    high_entropy_regions: list[EntropyRegion] = field(default_factory=list)
    xor_hits: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.path,
            "format": self.container.format_name,
            "file_size": self.container.file_size,
            "overall_entropy": round(self.overall_entropy, 4),
            "sparkline": self.sparkline,
            "sections": [s.to_dict() for s in self.container.sections],
            "crypto_hits": [c.to_dict() for c in self.crypto_hits],
            "packer_hits": [p.to_dict() for p in self.packer_hits],
            "high_entropy_regions": [r.to_dict() for r in self.high_entropy_regions],
            "xor_hits": self.xor_hits,
        }
