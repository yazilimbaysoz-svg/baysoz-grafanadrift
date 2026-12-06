"""SARIF 2.1.0 renderer for GitHub code-scanning and CI gates.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from typing import Any

from .model import Finding, Report, Severity
from .rules import rule_metadata
from .version import PROJECT_URL

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_LEVEL = {
    Severity.ERROR: "error",
    Severity.WARNING: "warning",
    Severity.NOTE: "note",
}


def _rule_descriptor(meta: Any) -> dict[str, Any]:
    return {
        "id": meta.rule_id,
        "name": meta.rule_id,
        "shortDescription": {"text": meta.title},
        "fullDescription": {"text": meta.description},
        "defaultConfiguration": {"level": _LEVEL[meta.severity]},
        "helpUri": f"{PROJECT_URL}#rules",
        "properties": {
            "tags": ["observability", "grafana", "drift", "reliability"],
            "precision": "high",
        },
    }


def _result(finding: Finding, rule_index: int) -> dict[str, Any]:
    return {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": _LEVEL[finding.severity],
        "message": {"text": finding.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.path},
                }
            }
        ],
        "properties": {
            "asset": finding.asset,
            "evidence": finding.evidence,
        },
    }


def to_sarif(report: Report) -> str:
    """Render a valid SARIF 2.1.0 log with deterministic rule indices."""
    metas = rule_metadata()
    index = {meta.rule_id: position for position, meta in enumerate(metas)}
    results = [
        _result(finding, index[finding.rule_id])
        for finding in report.sorted_findings()
        if finding.rule_id in index
    ]
    payload = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool,
                        "version": report.version,
                        "informationUri": PROJECT_URL,
                        "rules": [_rule_descriptor(meta) for meta in metas],
                        "properties": {"attribution": report.attribution},
                    }
                },
                "results": results,
                "invocations": [{"executionSuccessful": True}],
                "properties": {"attribution": report.attribution},
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
