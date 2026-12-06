"""Human-readable and machine-readable (JSON) report renderers.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json

from .model import Finding, Report, Severity
from .rules import RULE_CATALOG


def _asset_summary(counts: dict[str, int]) -> str:
    order = (
        "datasources",
        "folders",
        "dashboards",
        "alert_rules",
        "contact_points",
        "library_panels",
        "notification_receivers",
        "unclassified_documents",
    )
    parts = [f"{counts[key]} {key.replace('_', ' ')}" for key in order if counts.get(key)]
    return ", ".join(parts) if parts else "none"


def _render_finding(finding: Finding) -> list[str]:
    title = RULE_CATALOG[finding.rule_id].title if finding.rule_id in RULE_CATALOG else ""
    header = (
        f"{finding.severity.value.upper()} {finding.rule_id} "
        f"[{finding.asset}] {finding.path}"
    )
    lines = [header, f"  {finding.message}"]
    if title:
        lines.append(f"  rule: {title}")
    if finding.evidence:
        lines.append(f"  evidence: {finding.evidence}")
    return lines


def to_text(report: Report) -> str:
    """Render a stable, human-friendly text report."""
    severity = report.by_severity()
    total = len(report.findings)
    status = "FAIL" if total else "PASS"
    lines = [
        f"{report.tool} {report.version} — {report.attribution}",
        f"assets: {_asset_summary(report.inventory_counts)}",
        (
            f"result: {status} — {total} finding(s): "
            f"{severity['error']} error(s), {severity['warning']} warning(s), "
            f"{severity['note']} note(s)"
        ),
    ]
    findings = report.sorted_findings()
    if findings:
        lines.append("")
        for index, finding in enumerate(findings):
            if index:
                lines.append("")
            lines.extend(_render_finding(finding))
    return "\n".join(lines)


def to_json(report: Report) -> str:
    """Render a stable machine-readable JSON report."""
    payload = {
        "tool": report.tool,
        "version": report.version,
        "attribution": report.attribution,
        "summary": {
            "status": "fail" if report.findings else "pass",
            "total": len(report.findings),
            "by_severity": report.by_severity(),
            "assets": report.inventory_counts,
        },
        "findings": [
            {
                "rule": finding.rule_id,
                "severity": finding.severity.value,
                "title": RULE_CATALOG[finding.rule_id].title,
                "message": finding.message,
                "path": finding.path,
                "asset": finding.asset,
                "evidence": finding.evidence,
            }
            for finding in report.sorted_findings()
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def threshold_from_name(name: str) -> Severity | None:
    """Map a CLI ``--fail-on`` value to a severity, or ``None`` for ``never``."""
    mapping = {
        "error": Severity.ERROR,
        "warning": Severity.WARNING,
        "note": Severity.NOTE,
        "never": None,
    }
    return mapping[name]
