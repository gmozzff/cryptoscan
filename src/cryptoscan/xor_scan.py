"""Single-byte XOR obfuscated ASCII marker detector for reverse engineering triage."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

_KNOWN_MARKERS: tuple[bytes, ...] = (
    b"flag{",
    b"FLAG{",
    b"CTF{",
    b"http://",
    b"https://",
    b"/bin/sh",
    b"This program cannot be run",
)


@dataclass(frozen=True)
class XorHit:
    key: int
    marker: str
    offset: int
    preview: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": hex(self.key),
            "marker": self.marker,
            "offset": hex(self.offset),
            "preview": self.preview,
        }


def scan_single_byte_xor(
    data: bytes,
    *,
    max_scan_bytes: int = 262144,
    max_hits: int = 16,
) -> list[XorHit]:
    """Search for single-byte XOR-encoded high-signal ASCII markers (keys 0x01..0xFF)."""
    if not data:
        return []
    sample = data[:max_scan_bytes]
    hits: list[XorHit] = []
    seen: set[tuple[int, int]] = set()

    for key in range(1, 256):
        # Fast marker transformation avoids XOR-ing the entire buffer 255 times.
        for marker in _KNOWN_MARKERS:
            needle = bytes(b ^ key for b in marker)
            idx = sample.find(needle)
            if idx == -1 or (key, idx) in seen:
                continue
            # Ensure decoded preview around hit is mostly printable ASCII to reduce false positives.
            end = min(len(sample), idx + max(len(marker), 32))
            decoded = bytes(b ^ key for b in sample[idx:end])
            printable = sum(1 for b in decoded if 0x20 <= b <= 0x7E)
            if printable / max(1, len(decoded)) < 0.75:
                continue
            preview = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in decoded)
            seen.add((key, idx))
            hits.append(
                XorHit(
                    key=key,
                    marker=marker.decode("ascii"),
                    offset=idx,
                    preview=preview,
                )
            )
            if len(hits) >= max_hits:
                return hits

    hits.sort(key=lambda h: (h.offset, h.key))
    return hits
