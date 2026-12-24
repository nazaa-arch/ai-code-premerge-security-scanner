"""Command-line interface for premerge_scanner."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .config import load_config, parse_severity
from .reporters import format_report
from .scanner import scan_paths


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="premerge_scanner",
        description="Pre-merge security scanner for AI-generated code (hallucinated packages, secrets, unsafe patterns).",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="File or directory to scan (default: current directory).",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json", "sarif", "markdown"),
        default="text",
        help="Output report format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        default=None,
        help="Minimum severity that fails the gate: critical, high, medium, low, info, or none.",
    )
    parser.add_argument(
        "--diff-base",
        default=None,
        help="Only scan files changed relative to this git ref (e.g. origin/main).",
    )
    parser.add_argument(
        "--online",
        action="store_true",
        help="Query public PyPI/npm registries to verify unknown package names.",
    )
    parser.add_argument(
        "--no-undeclared-check",
        action="store_true",
        help="Skip checking for imported packages missing from manifests.",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to .premerge-scanner.json configuration file.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Write formatted report to this file path in addition to stdout.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    base_dir = target_path.parent if target_path.is_file() else target_path

    try:
        config = load_config(config_path=args.config, base_dir=base_dir)
        if args.fail_on is not None:
            config.fail_on = parse_severity(args.fail_on)
        if args.online:
            config.online = True
        if args.no_undeclared_check:
            config.check_undeclared_imports = False

        result = scan_paths(target_path, config=config, diff_base=args.diff_base)
        rendered = format_report(result, args.output_format)
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(rendered)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")

    return 0 if result.passed else 1
