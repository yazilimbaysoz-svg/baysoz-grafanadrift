"""Command-line interface for baysoz-grafanadrift.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .engine import analyze_path
from .model import Report
from .report import threshold_from_name, to_json, to_text
from .rules import RULE_CATALOG, rule_metadata
from .sarif import to_sarif
from .version import ATTRIBUTION, TOOL_NAME, version_line

_EXIT_CLEAN = 0
_EXIT_FINDINGS = 1
_EXIT_ERROR = 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "Offline Grafana observability-asset drift and reference-integrity "
            f"oracle. {ATTRIBUTION}"
        ),
        epilog=(
            "Example: baysoz-grafanadrift ./grafana-assets --format sarif "
            "--fail-on warning\n"
            f"Maintained by {ATTRIBUTION}."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="JSON file or directory of Grafana assets to audit (default: .)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="report format (default: text)",
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        help="write the report to FILE instead of stdout",
    )
    parser.add_argument(
        "--fail-on",
        choices=("error", "warning", "note", "never"),
        default="error",
        help="minimum severity that yields exit code 1 (default: error)",
    )
    parser.add_argument(
        "--rule",
        action="append",
        choices=sorted(RULE_CATALOG),
        metavar="ID",
        help="only evaluate this rule ID (repeatable)",
    )
    parser.add_argument(
        "--ignore",
        action="append",
        choices=sorted(RULE_CATALOG),
        metavar="ID",
        help="suppress this rule ID (repeatable)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print the rule catalog and exit",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=version_line(),
        help="print version and attribution, then exit",
    )
    return parser


def _print_rules() -> None:
    print(f"{TOOL_NAME} rule catalog — {ATTRIBUTION}")
    for meta in rule_metadata():
        print(f"{meta.rule_id}  {meta.severity.value:<7}  {meta.title}")


def _render(report: Report, fmt: str) -> str:
    if fmt == "json":
        return to_json(report)
    if fmt == "sarif":
        return to_sarif(report)
    return to_text(report)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        _print_rules()
        return _EXIT_CLEAN

    only = set(args.rule) if args.rule else None
    ignore = set(args.ignore) if args.ignore else None

    try:
        report = analyze_path(args.path, only=only, ignore=ignore)
    except FileNotFoundError as exc:
        print(f"{TOOL_NAME}: error: {exc}", file=sys.stderr)
        return _EXIT_ERROR

    rendered = _render(report, args.format)

    if args.output:
        try:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"{TOOL_NAME}: error: cannot write report: {exc}", file=sys.stderr)
            return _EXIT_ERROR
    else:
        print(rendered)

    threshold = threshold_from_name(args.fail_on)
    if threshold is not None and report.has_at_or_above(threshold):
        return _EXIT_FINDINGS
    return _EXIT_CLEAN


if __name__ == "__main__":
    sys.exit(main())
