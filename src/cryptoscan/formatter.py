"""Terminal, JSON, and Markdown formatters for cryptoscan reports."""

from __future__ import annotations

import json

from .models import ScanReport


def format_terminal(report: ScanReport) -> str:
    lines = [
        f"=== cryptoscan :: {report.path} ===",
        f"  Format  : {report.container.format_name} | Size: {report.container.file_size:,} bytes",
        f"  Entropy : {report.overall_entropy:.2f} / 8.00 | Profile: [{report.sparkline}]",
    ]
    if report.packer_hits:
        lines.append("")
        lines.append(f"[Packers / Anomalies ({len(report.packer_hits)})]")
        for p in report.packer_hits:
            off_s = hex(p.offset) if p.offset is not None else "-"
            lines.append(f"  [{p.confidence:<6}] {p.name:<18} off={off_s:<10} {p.indicator}")

    if report.crypto_hits:
        lines.append("")
        lines.append(f"[Crypto Signatures ({len(report.crypto_hits)})]")
        for c in report.crypto_hits:
            va_s = hex(c.vaddr) if c.vaddr is not None else "-"
            lines.append(
                f"  [{c.confidence:<6}] {c.algorithm:<16} {c.signature:<24} "
                f"sec={c.section} off={hex(c.offset)} vaddr={va_s}"
            )
    else:
        lines.append("")
        lines.append("[Crypto Signatures (0)]")
        lines.append("  None detected.")

    if report.high_entropy_regions:
        lines.append("")
        lines.append(f"[High-Entropy Regions ({len(report.high_entropy_regions)})]")
        for r in report.high_entropy_regions:
            lines.append(
                f"  {hex(r.start_offset):>10} .. {hex(r.end_offset):<10} "
                f"({r.end_offset - r.start_offset:,} B) avg={r.avg_entropy:.2f} max={r.max_entropy:.2f}"
            )

    if report.xor_hits:
        lines.append("")
        lines.append(f"[Single-Byte XOR Hits ({len(report.xor_hits)})]")
        for x in report.xor_hits:
            lines.append(f"  key={x['key']:<5} off={x['offset']:<10} marker={x['marker']!r} preview={x['preview']!r}")

    return "\n".join(lines)


def format_markdown(report: ScanReport) -> str:
    lines = [
        f"## Crypto & Entropy Report: `{report.path}`",
        "",
        f"- **Format:** `{report.container.format_name}` ({report.container.file_size:,} bytes)",
        f"- **Overall Entropy:** `{report.overall_entropy:.2f}` / 8.00",
        f"- **Entropy Profile:** `{report.sparkline}`",
    ]
    if report.packer_hits:
        lines.extend(["", "### Packer / Anomaly Indicators", "", "| Confidence | Name | Offset | Indicator |"])
        lines.append("| :--- | :--- | :--- | :--- |")
        for p in report.packer_hits:
            off_s = f"`{hex(p.offset)}`" if p.offset is not None else "-"
            lines.append(f"| **{p.confidence}** | {p.name} | {off_s} | {p.indicator} |")

    if report.crypto_hits:
        lines.extend(
            ["", "### Crypto Constants", "", "| Confidence | Algorithm | Signature | Section | Offset | VAddr |"]
        )
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for c in report.crypto_hits:
            va_s = f"`{hex(c.vaddr)}`" if c.vaddr is not None else "-"
            lines.append(
                f"| **{c.confidence}** | {c.algorithm} | {c.signature} | `{c.section}` | `{hex(c.offset)}` | {va_s} |"
            )

    if report.high_entropy_regions:
        lines.extend(["", "### High-Entropy Regions", "", "| Start | End | Size | Avg | Max |"])
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for r in report.high_entropy_regions:
            lines.append(
                f"| `{hex(r.start_offset)}` | `{hex(r.end_offset)}` | {r.end_offset - r.start_offset:,} B "
                f"| {r.avg_entropy:.2f} | {r.max_entropy:.2f} |"
            )

    if report.xor_hits:
        lines.extend(["", "### Single-Byte XOR Hints", "", "| Key | Offset | Marker | Preview |"])
        lines.append("| :--- | :--- | :--- | :--- |")
        for x in report.xor_hits:
            lines.append(f"| `{x['key']}` | `{x['offset']}` | `{x['marker']}` | `{x['preview']}` |")

    return "\n".join(lines)


def format_json(reports: list[ScanReport]) -> str:
    payload = reports[0].to_dict() if len(reports) == 1 else [r.to_dict() for r in reports]
    return json.dumps(payload, indent=2, ensure_ascii=False)
