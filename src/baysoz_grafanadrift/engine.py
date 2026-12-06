"""High-level orchestration: load, classify, evaluate, aggregate.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from collections.abc import Iterable

from .inventory import build_inventory
from .loader import load_path
from .model import Document, Finding, Report
from .rules import run_rules
from .version import ATTRIBUTION, TOOL_NAME, __version__


def _filter(
    findings: Iterable[Finding],
    only: set[str] | None,
    ignore: set[str] | None,
) -> list[Finding]:
    selected: list[Finding] = []
    for finding in findings:
        if only and finding.rule_id not in only:
            continue
        if ignore and finding.rule_id in ignore:
            continue
        selected.append(finding)
    return selected


def analyze_documents(
    documents: list[Document],
    *,
    only: set[str] | None = None,
    ignore: set[str] | None = None,
) -> Report:
    """Analyze already-loaded documents into a :class:`Report`."""
    inventory = build_inventory(documents)
    findings = _filter(run_rules(inventory), only, ignore)
    return Report(
        findings=findings,
        inventory_counts=inventory.counts(),
        tool=TOOL_NAME,
        version=__version__,
        attribution=ATTRIBUTION,
    )


def analyze_path(
    path: str,
    *,
    only: set[str] | None = None,
    ignore: set[str] | None = None,
) -> Report:
    """Load ``path`` from disk and analyze it.

    Raises :class:`FileNotFoundError` when the path does not exist.
    """
    return analyze_documents(load_path(path), only=only, ignore=ignore)
