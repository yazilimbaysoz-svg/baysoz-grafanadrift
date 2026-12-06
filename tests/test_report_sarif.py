"""Report and SARIF tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json

from baysoz_grafanadrift.engine import analyze_documents
from baysoz_grafanadrift.model import Document, Severity
from baysoz_grafanadrift.report import threshold_from_name, to_json, to_text
from baysoz_grafanadrift.sarif import to_sarif
from baysoz_grafanadrift.version import ATTRIBUTION, TOOL_NAME, __version__


def _clean_report():
    return analyze_documents([Document("d.json", {"uid": "d", "title": "D", "panels": []})])


def _finding_report():
    return analyze_documents(
        [
            Document(
                "d.json",
                {
                    "uid": "d",
                    "title": "D",
                    "panels": [{"id": 1, "title": "Q", "targets": [{"expr": "$nope"}]}],
                },
            )
        ]
    )


def test_text_contains_attribution_and_pass() -> None:
    text = to_text(_clean_report())
    assert TOOL_NAME in text
    assert __version__ in text
    assert ATTRIBUTION in text
    assert "PASS" in text


def test_text_contains_findings() -> None:
    text = to_text(_finding_report())
    assert "FAIL" in text
    assert "GDR006" in text
    assert "Undefined variable referenced by panel" in text


def test_json_payload_shape() -> None:
    payload = json.loads(to_json(_finding_report()))
    assert payload["tool"] == TOOL_NAME
    assert payload["version"] == __version__
    assert payload["attribution"] == ATTRIBUTION
    assert payload["summary"]["status"] == "fail"
    assert payload["summary"]["by_severity"]["warning"] == 1
    finding = payload["findings"][0]
    assert finding["rule"] == "GDR006"
    assert finding["severity"] == "warning"
    assert finding["title"] == "Undefined variable referenced by panel"


def test_json_clean_status() -> None:
    payload = json.loads(to_json(_clean_report()))
    assert payload["summary"]["status"] == "pass"
    assert payload["summary"]["total"] == 0
    assert payload["findings"] == []


def test_sarif_is_valid_and_consistent() -> None:
    payload = json.loads(to_sarif(_finding_report()))
    assert payload["version"] == "2.1.0"
    assert payload["$schema"].endswith("sarif-2.1.0.json")
    assert len(payload["runs"]) == 1
    run = payload["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == TOOL_NAME
    assert driver["version"] == __version__
    assert driver["properties"]["attribution"] == ATTRIBUTION
    assert run["properties"]["attribution"] == ATTRIBUTION
    rules = driver["rules"]
    assert {rule["id"] for rule in rules} >= {"GDR006"}
    for result in run["results"]:
        assert result["level"] in {"error", "warning", "note"}
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "d.json"


def test_sarif_empty_results_for_clean() -> None:
    payload = json.loads(to_sarif(_clean_report()))
    assert payload["runs"][0]["results"] == []
    assert payload["runs"][0]["invocations"][0]["executionSuccessful"] is True


def test_threshold_mapping() -> None:
    assert threshold_from_name("error") is Severity.ERROR
    assert threshold_from_name("warning") is Severity.WARNING
    assert threshold_from_name("note") is Severity.NOTE
    assert threshold_from_name("never") is None
