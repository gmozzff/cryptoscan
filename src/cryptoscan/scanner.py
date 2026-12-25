"""Pipeline orchestrating container parsing, entropy, crypto signatures, XOR, and packer checks."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from .entropy import shannon_entropy, sliding_entropy_regions
from .formats import detect_container
from .models import ContainerInfo, ScanReport
from .packers import detect_packers
from .signatures import scan_crypto_signatures
from .xor_scan import scan_single_byte_xor


def scan_bytes(
    data: bytes,
    path_label: str = "<memory>",
    *,
    window_size: int = 1024,
    step: int = 512,
    entropy_threshold: float = 7.2,
    enable_xor_scan: bool = True,
) -> ScanReport:
    """Analyze raw ELF, PE, ESP32, or firmware bytes for crypto, packers, XOR hints, and entropy."""
    raw_container = detect_container(data)
    annotated_sections = [
        replace(sec, entropy=shannon_entropy(data[sec.offset : sec.offset + sec.size]))
        for sec in raw_container.sections
    ]
    container = ContainerInfo(
        format_name=raw_container.format_name,
        file_size=raw_container.file_size,
        sections=annotated_sections,
    )
    overall = shannon_entropy(data)
    regions, sparkline = sliding_entropy_regions(
        data,
        window_size=window_size,
        step=step,
        threshold=entropy_threshold,
    )
    crypto_hits = scan_crypto_signatures(data, container.sections)
    packer_hits = detect_packers(data, container.sections, exec_entropy_threshold=entropy_threshold)
    xor_hits = [h.to_dict() for h in scan_single_byte_xor(data)] if enable_xor_scan else []

    return ScanReport(
        path=path_label,
        container=container,
        overall_entropy=overall,
        sparkline=sparkline,
        crypto_hits=crypto_hits,
        packer_hits=packer_hits,
        high_entropy_regions=regions,
        xor_hits=xor_hits,
    )


def scan_file(
    path: str | Path,
    *,
    window_size: int = 1024,
    step: int = 512,
    entropy_threshold: float = 7.2,
    enable_xor_scan: bool = True,
) -> ScanReport:
    """Read a file from disk and run the full cryptoscan pipeline."""
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")
    if file_path.is_dir():
        raise IsADirectoryError(f"Path is a directory: {file_path}")
    return scan_bytes(
        file_path.read_bytes(),
        str(file_path),
        window_size=window_size,
        step=step,
        entropy_threshold=entropy_threshold,
        enable_xor_scan=enable_xor_scan,
    )
