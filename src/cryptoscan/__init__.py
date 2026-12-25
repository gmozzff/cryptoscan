"""cryptoscan: Multi-format crypto constant, sliding-window entropy, XOR, and packer scanner."""

from .models import ContainerInfo, EntropyRegion, PackerHit, ScanReport, SectionSpan, SignatureHit
from .scanner import scan_file
from .xor_scan import XorHit, scan_single_byte_xor

__all__ = [
    "ContainerInfo",
    "EntropyRegion",
    "PackerHit",
    "ScanReport",
    "SectionSpan",
    "SignatureHit",
    "XorHit",
    "scan_file",
    "scan_single_byte_xor",
    "__version__",
]
__version__ = "0.2.0"
