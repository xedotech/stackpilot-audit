"""Command-line interface for StackPilot Audit."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from stackpilot_audit import __version__
from stackpilot_audit.reporter import format_report
from stackpilot_audit.rules import Severity
from stackpilot_audit.scanner import scan_path


def _parse_severity(raw: str) -> Severity:
    """Parse case-insensitive severity value for --fail-on."""
    normalized = raw.strip().upper()
    try:
        return Severity(normalized)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Invalid severity '{raw}'. Choose from: P0, HIGH, MEDIUM, LOW."
        ) from exc


def build_parser() -> argparse.ArgumentParser:
    """Build and configure the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="stackpilot-audit",
        description=(
            "Zero-dependency repository secret scanner, security anti-pattern detector, "
            "and launch-readiness scorer."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"stackpilot-audit {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")
    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a directory, repository, or file for secrets, risks, and launch hygiene.",
    )
    scan_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        metavar="PATH",
        help="Path to repository, directory, or file to scan (default: current directory).",
    )
    scan_parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output report format (default: text).",
    )
    scan_parser.add_argument(
        "--fail-on",
        type=_parse_severity,
        default=None,
        metavar="P0|HIGH|MEDIUM|LOW",
        help="Exit with code 1 if any finding meets or exceeds this severity threshold.",
    )
    scan_parser.add_argument(
        "--out",
        default=None,
        metavar="FILE",
        help="Write the formatted report to FILE instead of stdout.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command is None:
        parser.print_help()
        return 0

    if args.command == "scan":
        try:
            result = scan_path(args.path)
        except FileNotFoundError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        rendered = format_report(result, args.format)
        if args.out is not None:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            print(f"Wrote {args.format} report to {out_path}", file=sys.stderr)
        else:
            sys.stdout.write(rendered)

        if args.fail_on is not None and result.has_findings_at_or_above(args.fail_on):
            return 1
        return 0

    parser.print_help()
    return 2
