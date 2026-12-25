"""Command-line interface for cryptoscan."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .formatter import format_json, format_markdown, format_terminal
from .models import ScanReport
from .scanner import scan_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptoscan",
        description="Zero-dependency crypto constant, sliding-window entropy, and packer scanner.",
    )
    parser.add_argument("files", nargs="+", help="Binary file(s) to scan (ELF, PE, ESP32, or raw firmware).")
    parser.add_argument("--window", type=int, default=1024, help="Sliding-window size in bytes (default: 1024).")
    parser.add_argument("--step", type=int, default=512, help="Sliding-window step in bytes (default: 512).")
    parser.add_argument(
        "--entropy-threshold",
        type=float,
        default=7.2,
        help="High-entropy threshold (0.0-8.0, default: 7.2).",
    )
    parser.add_argument("--no-xor", action="store_true", help="Skip single-byte XOR marker scan.")
    parser.add_argument("--json", action="store_true", help="Output report as JSON.")
    parser.add_argument("--markdown", action="store_true", help="Output report as Markdown.")
    parser.add_argument("-o", "--output", type=str, default=None, help="Write report output to a file.")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.json and args.markdown:
        print("Error: --json and --markdown cannot be used together.", file=sys.stderr)
        return 2

    reports: list[ScanReport] = []
    had_errors = False
    for target in args.files:
        try:
            reports.append(
                scan_file(
                    target,
                    window_size=args.window,
                    step=args.step,
                    entropy_threshold=args.entropy_threshold,
                    enable_xor_scan=not args.no_xor,
                )
            )
        except (OSError, ValueError) as exc:
            print(f"Error scanning '{target}': {exc}", file=sys.stderr)
            had_errors = True

    if not reports:
        return 1

    if args.json:
        rendered = format_json(reports)
    elif args.markdown:
        rendered = "\n\n---\n\n".join(format_markdown(r) for r in reports)
    else:
        rendered = "\n\n".join(format_terminal(r) for r in reports)

    if args.output:
        try:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"Error writing '{args.output}': {exc}", file=sys.stderr)
            return 1
    else:
        print(rendered)

    return 1 if had_errors else 0
