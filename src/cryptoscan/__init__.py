"""cryptoscan: Multi-format crypto constant, sliding-window entropy, and packer scanner."""

from .models import ContainerInfo, EntropyRegion, PackerHit, ScanReport, SectionSpan, SignatureHit
from .scanner import scan_file

__all__ = [
    "ContainerInfo",
    "EntropyRegion",
    "PackerHit",
    "ScanReport",
    "SectionSpan",
    "SignatureHit",
    "scan_file",
    "__version__",
]
__version__ = "0.1.0"
