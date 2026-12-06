"""Rule-engine tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from typing import Any

from baysoz_grafanadrift.engine import analyze_documents
from baysoz_grafanadrift.model import Document, Report


def _report(
    *objects: Any,
    only: set[str] | None = None,
    ignore: set[str] | None = None,
) -> Report:
    docs = [Document(f"assets/doc{index}.json", obj) for index, obj in enumerate(objects)]
    return analyze_documents(docs, only=only, ignore=ignore)


def _ids(report: Report) -> list[str]:
    return [finding.rule_id for finding in report.findings]


def _dashboard(panels: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    payload = {"uid": "dash", "title": "Dash", "panels": panels}
    payload.update(extra)
    return payload


def test_gdr001_unresolved_panel_datasource() -> None:
    report = _report(
        [{"uid": "prom", "name": "Prom", "type": "prometheus"}],
        _dashboard(
            [
                {
                    "id": 1,
                    "title": "Q",
                    "datasource": {"type": "prometheus", "uid": "gone"},
                    "targets": [],
                }
            ]
        ),
    )
    assert "GDR001" in _ids(report)


def test_gdr001_resolves_by_name_and_type() -> None:
    by_name = _report(
        [{"uid": "prom", "name": "Prometheus", "type": "prometheus"}],
        _dashboard([{"id": 1, "datasource": "Prometheus", "targets": []}]),
    )
    by_type = _report(
        [{"uid": "prom", "name": "Prometheus", "type": "prometheus"}],
        _dashboard([{"id": 1, "datasource": {"type": "prometheus"}, "targets": []}]),
    )
    assert "GDR001" not in _ids(by_name)
    assert "GDR001" not in _ids(by_type)


def test_gdr001_skipped_without_datasource_inventory() -> None:
    report = _report(
        _dashboard([{"id": 1, "datasource": {"type": "prometheus", "uid": "gone"}}]),
    )
    assert "GDR001" not in _ids(report)


def test_gdr004_variable_datasource_unresolved() -> None:
    report = _report(
        [{"uid": "prom", "name": "Prom", "type": "prometheus"}],
        _dashboard(
            [],
            templating={
                "list": [
                    {
                        "name": "ds",
                        "type": "datasource",
                        "datasource": {"type": "prometheus", "uid": "gone"},
                    }
                ]
            },
        ),
    )
    assert "GDR004" in _ids(report)


def test_gdr005_duplicate_variable_name() -> None:
    report = _report(
        _dashboard(
            [],
            templating={"list": [{"name": "env"}, {"name": "env"}]},
        )
    )
    assert "GDR005" in _ids(report)


def test_gdr006_undefined_and_defined_variables() -> None:
    undefined = _report(
        _dashboard(
            [{"id": 1, "title": "Q", "targets": [{"expr": "up{job=\"$missing\"}"}]}],
            templating={"list": [{"name": "job"}]},
        )
    )
    defined = _report(
        _dashboard(
            [
                {
                    "id": 1,
                    "title": "Q",
                    "targets": [
                        {"expr": "rate(x[$__rate_interval]) + $job + $DS_PROM"},
                    ],
                }
            ],
            templating={"list": [{"name": "job"}]},
            __inputs=[{"name": "DS_PROM"}],
        )
    )
    assert "GDR006" in _ids(undefined)
    assert "GDR006" not in _ids(defined)


def test_gdr007_chained_variable_undefined() -> None:
    report = _report(
        _dashboard(
            [],
            templating={
                "list": [
                    {"name": "region"},
                    {"name": "zone", "query": "label_values($missing)"},
                ]
            },
        )
    )
    assert "GDR007" in _ids(report)


def test_gdr002_and_gdr003_datasource_integrity() -> None:
    report = _report(
        [
            {"uid": "dup", "name": "A", "type": "prometheus", "isDefault": True},
            {"uid": "dup", "name": "B", "type": "prometheus", "isDefault": True},
        ]
    )
    ids = _ids(report)
    assert "GDR002" in ids
    assert "GDR003" in ids


def test_gdr018_datasource_and_contact_secrets() -> None:
    report = _report(
        {
            "uid": "prom",
            "name": "Prom",
            "type": "prometheus",
            "secureJsonData": {"password": "hunter2"},
        },
        {"uid": "cp", "name": "oncall", "type": "email", "settings": {"token": "abc"}},
    )
    findings = [f for f in report.findings if f.rule_id == "GDR018"]
    assert len(findings) == 2
    assert all("hunter2" not in f.evidence for f in findings)


def test_gdr012_duplicate_contact_point_name() -> None:
    report = _report(
        {"uid": "a", "name": "oncall", "type": "email", "settings": {}},
        {"uid": "b", "name": "oncall", "type": "slack", "settings": {}},
    )
    assert "GDR012" in _ids(report)


def test_gdr013_policy_receiver_unresolved_and_gdr014_orphan() -> None:
    report = _report(
        {"uid": "cp1", "name": "root", "type": "email", "settings": {}},
        {"uid": "cp2", "name": "unused", "type": "email", "settings": {}},
        {"receiver": "root", "routes": [{"receiver": "ghost"}]},
    )
    ids = _ids(report)
    assert "GDR013" in ids
    assert "GDR014" in ids


def test_gdr013_rule_receiver_unresolved() -> None:
    report = _report(
        {"uid": "cp1", "name": "oncall", "type": "email", "settings": {}},
        {
            "uid": "r",
            "title": "Rule",
            "condition": "A",
            "data": [{"refId": "A", "datasourceUid": "__expr__"}],
            "notification_settings": {"receiver": "ghost"},
        },
    )
    assert "GDR013" in _ids(report)


def test_gdr008_condition_missing_refid() -> None:
    report = _report(
        {
            "uid": "r",
            "title": "Rule",
            "condition": "C",
            "data": [
                {"refId": "A", "datasourceUid": "__expr__"},
                {"refId": "B", "datasourceUid": "__expr__"},
            ],
        }
    )
    assert "GDR008" in _ids(report)


def test_gdr009_alert_datasource_unresolved() -> None:
    report = _report(
        [{"uid": "prom", "name": "Prom", "type": "prometheus"}],
        {
            "uid": "r",
            "title": "Rule",
            "condition": "A",
            "data": [{"refId": "A", "datasourceUid": "gone"}],
        },
    )
    assert "GDR009" in _ids(report)


def test_gdr010_alert_folder_unresolved() -> None:
    report = _report(
        {"uid": "f1", "title": "Platform"},
        {
            "uid": "r",
            "title": "Rule",
            "folderUID": "missing",
            "condition": "A",
            "data": [{"refId": "A", "datasourceUid": "__expr__"}],
        },
    )
    assert "GDR010" in _ids(report)


def test_gdr011_invalid_states() -> None:
    report = _report(
        {
            "uid": "r",
            "title": "Rule",
            "condition": "A",
            "data": [{"refId": "A", "datasourceUid": "__expr__"}],
            "noDataState": "Bogus",
            "execErrState": "Nope",
        }
    )
    findings = [f for f in report.findings if f.rule_id == "GDR011"]
    assert len(findings) == 2


def test_gdr015_library_missing_and_gdr016_drift() -> None:
    library = [{"uid": "lib1", "name": "Latency", "version": 5, "model": {}}]
    missing = _report(
        library,
        _dashboard([{"id": 1, "libraryPanel": {"uid": "nope", "name": "X"}}]),
    )
    drift = _report(
        library,
        _dashboard(
            [
                {
                    "id": 1,
                    "libraryPanel": {"uid": "lib1", "name": "Latency", "version": 2},
                }
            ]
        ),
    )
    assert "GDR015" in _ids(missing)
    assert "GDR016" in _ids(drift)


def test_gdr017_duplicate_dashboard_uid() -> None:
    report = _report(
        _dashboard([], uid="same", title="A"),
        _dashboard([], uid="same", title="B"),
    )
    assert "GDR017" in _ids(report)


def test_gdr019_mixed_target_missing_datasource() -> None:
    report = _report(
        [{"uid": "prom", "name": "Prom", "type": "prometheus"}],
        _dashboard(
            [
                {
                    "id": 1,
                    "title": "Mixed",
                    "datasource": "-- Mixed --",
                    "targets": [{"expr": "up"}],
                }
            ]
        ),
    )
    assert "GDR019" in _ids(report)


def test_gdr020_dashboard_folder_unresolved() -> None:
    report = _report(
        {"uid": "f1", "title": "Platform"},
        _dashboard([], folderUid="missing"),
    )
    assert "GDR020" in _ids(report)


def test_rule_filters_only_and_ignore() -> None:
    objects = (
        _dashboard(
            [{"id": 1, "title": "Q", "targets": [{"expr": "$missing"}]}],
            templating={"list": [{"name": "env"}, {"name": "env"}]},
        ),
    )
    only = _report(*objects, only={"GDR005"})
    ignored = _report(*objects, ignore={"GDR005"})
    assert _ids(only) == ["GDR005"]
    assert "GDR005" not in _ids(ignored)
    assert "GDR006" in _ids(ignored)


def test_findings_are_deterministic() -> None:
    objects = (
        _dashboard(
            [{"id": 1, "title": "Q", "targets": [{"expr": "$a $b"}]}],
            templating={"list": [{"name": "x"}, {"name": "x"}]},
        ),
    )
    first = _report(*objects)
    second = _report(*objects)
    assert [f.sort_key() for f in first.findings] == [f.sort_key() for f in second.findings]
