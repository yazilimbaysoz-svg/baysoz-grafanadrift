"""Adversarial robustness tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from typing import Any

from baysoz_grafanadrift.engine import analyze_documents
from baysoz_grafanadrift.loader import load_text
from baysoz_grafanadrift.model import Document
from baysoz_grafanadrift.report import to_json, to_text
from baysoz_grafanadrift.sarif import to_sarif


def _analyze(*objects: Any):
    docs = [Document(f"adv{index}.json", obj) for index, obj in enumerate(objects)]
    return analyze_documents(docs)


def test_scalar_and_null_documents_do_not_crash() -> None:
    report = _analyze(None, True, 42, "string", 3.14, [], {})
    assert report.findings == []


def test_malformed_panel_shapes_do_not_crash() -> None:
    dashboard = {
        "uid": "d",
        "title": "D",
        "panels": [
            {
                "id": 1,
                "title": "Q",
                "datasource": 123,
                "targets": "not-a-list",
                "libraryPanel": "nope",
            },
            {
                "id": 2,
                "datasource": {"type": 5, "uid": ["x"]},
                "targets": [None, 7, {"datasource": {"uid": 9}, "expr": None}],
            },
        ],
        "templating": {"list": [None, 7, {"name": 3}, {"name": "v", "query": 9}]},
    }
    report = _analyze(dashboard)
    assert isinstance(report.findings, list)


def test_malformed_alert_and_contact_shapes_do_not_crash() -> None:
    report = _analyze(
        {
            "uid": 5,
            "title": None,
            "condition": 7,
            "data": [None, 3, {"refId": 5, "datasourceUid": {"a": 1}}],
            "noDataState": 9,
            "execErrState": [],
        },
        {"uid": "cp", "name": 5, "type": [], "settings": "nope"},
        {"receiver": 5, "routes": "nope"},
    )
    assert isinstance(report.findings, list)


def test_deeply_nested_panels_do_not_crash() -> None:
    panel: dict[str, Any] = {"id": 0, "targets": [{"expr": "$deep"}]}
    for index in range(150):
        panel = {"id": index + 1, "panels": [panel]}
    report = _analyze({"uid": "d", "title": "Deep", "panels": [panel]})
    assert any(f.rule_id == "GDR006" for f in report.findings)


def test_mixed_asset_list_is_classified() -> None:
    report = _analyze(
        [
            {"uid": "prom", "name": "Prom", "type": "prometheus"},
            {"uid": "d", "title": "D", "panels": []},
            {"uid": "f", "title": "F"},
            "garbage",
        ]
    )
    assert report.inventory_counts["datasources"] == 1
    assert report.inventory_counts["dashboards"] == 1
    assert report.inventory_counts["folders"] == 1
    assert report.inventory_counts["unclassified_documents"] == 1


def test_unicode_assets_are_supported() -> None:
    report = _analyze(
        {
            "uid": "d",
            "title": "Überwachung — 監視",
            "panels": [{"id": 1, "title": "Ångström", "targets": [{"expr": "$nope"}]}],
        }
    )
    text = to_text(report)
    assert "Überwachung" in text


def test_secret_values_never_leak_to_any_report() -> None:
    password = "S3CRET_password_value"
    token = "T0KEN_value_should_not_leak"
    report = _analyze(
        {
            "uid": "prom",
            "name": "Prom",
            "type": "prometheus",
            "secureJsonData": {"password": password},
        },
        {"uid": "cp", "name": "oncall", "type": "email", "settings": {"token": token}},
    )
    for rendered in (to_text(report), to_json(report), to_sarif(report)):
        assert password not in rendered
        assert token not in rendered
    assert any(f.rule_id == "GDR018" for f in report.findings)


def test_loader_rejects_invalid_and_accepts_valid_text() -> None:
    assert load_text("x.json", "{oops").error is not None
    valid = load_text("x.json", '{"uid": "d", "title": "D", "panels": []}')
    assert valid.error is None
    assert isinstance(valid.data, dict)


def test_empty_directory_style_report_is_clean() -> None:
    report = analyze_documents([Document("empty.json", [])])
    assert report.findings == []
    assert report.by_severity() == {"note": 0, "warning": 0, "error": 0}
