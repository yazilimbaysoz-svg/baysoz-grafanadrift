"""Inventory classification tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from baysoz_grafanadrift.inventory import (
    build_inventory,
    dashboard_variable_names,
    extract_variable_refs,
    is_mixed_datasource,
    iter_panels,
    normalize_datasource_ref,
    scan_secret_keys,
    variable_items,
)
from baysoz_grafanadrift.model import Document, Severity


def _inv(*objects: object):
    docs = [Document(f"doc{index}.json", obj) for index, obj in enumerate(objects)]
    return build_inventory(docs)


def test_classifies_core_asset_types() -> None:
    inv = _inv(
        [
            {"uid": "prom", "name": "Prometheus", "type": "prometheus", "isDefault": True},
            {"uid": "loki", "name": "Loki", "type": "loki"},
        ],
        {"uid": "f1", "title": "Platform"},
        {
            "uid": "d1",
            "title": "Overview",
            "schemaVersion": 39,
            "folderUid": "f1",
            "panels": [{"id": 1, "title": "CPU", "targets": []}],
        },
        {
            "uid": "r1",
            "title": "High error rate",
            "folderUID": "f1",
            "condition": "A",
            "data": [{"refId": "A", "datasourceUid": "prom"}],
        },
        {"uid": "cp1", "name": "oncall", "type": "email", "settings": {"address": "a@b.c"}},
        {"uid": "lib1", "name": "Latency", "version": 3, "model": {"type": "timeseries"}},
    )
    assert {ds.uid for ds in inv.datasources} == {"prom", "loki"}
    assert {f.uid for f in inv.folders} == {"f1"}
    assert {d.uid for d in inv.dashboards} == {"d1"}
    assert inv.dashboards[0].folder_uid == "f1"
    assert {r.uid for r in inv.alert_rules} == {"r1"}
    assert {c.uid for c in inv.contact_points} == {"cp1"}
    assert {lp.uid for lp in inv.library_panels} == {"lib1"}
    assert inv.unclassified == 0


def test_wrapped_dashboard_export_and_meta_folder() -> None:
    inv = _inv(
        {
            "dashboard": {"uid": "d", "title": "Wrapped", "panels": []},
            "meta": {"folderUid": "folder-x"},
        }
    )
    assert len(inv.dashboards) == 1
    assert inv.dashboards[0].folder_uid == "folder-x"


def test_library_elements_wrapper() -> None:
    inv = _inv(
        {
            "result": {
                "elements": [
                    {"uid": "a", "name": "A", "version": 1, "model": {}},
                    {"uid": "b", "name": "B", "version": 2, "model": {}},
                ]
            }
        }
    )
    assert {lp.uid for lp in inv.library_panels} == {"a", "b"}


def test_notification_policy_receivers_nested() -> None:
    inv = _inv(
        {
            "receiver": "root",
            "routes": [
                {"receiver": "team-a", "routes": [{"receiver": "team-b"}]},
                {"receiver": "team-a"},
            ],
        }
    )
    assert inv.notification_receivers == ["root", "team-a", "team-b"]
    assert inv.notification_source == "doc0.json"


def test_parse_error_becomes_gdr000() -> None:
    inv = build_inventory([Document("bad.json", error="invalid JSON: boom")])
    assert len(inv.parse_findings) == 1
    finding = inv.parse_findings[0]
    assert finding.rule_id == "GDR000"
    assert finding.severity is Severity.ERROR


def test_unclassified_documents_are_counted() -> None:
    inv = _inv({"hello": "world"}, 42, None)
    assert inv.unclassified == 3


def test_extract_variable_refs_variants_and_builtins() -> None:
    text = "rate(${metric:csv}[$__rate_interval]) / $other + [[legacy]] + $$escaped"
    refs = extract_variable_refs(text)
    assert refs == {"metric", "other", "legacy"}


def test_extract_variable_refs_non_string() -> None:
    assert extract_variable_refs(123) == set()  # type: ignore[arg-type]


def test_normalize_datasource_ref_sentinels() -> None:
    assert normalize_datasource_ref(None) is None
    assert normalize_datasource_ref("") is None
    assert normalize_datasource_ref("-- Mixed --") is None
    assert normalize_datasource_ref({"type": "__expr__", "uid": "__expr__"}) is None
    assert normalize_datasource_ref("${DS_PROM}") is None
    ref = normalize_datasource_ref({"type": "prometheus", "uid": "prom"})
    assert ref is not None and ref.uid == "prom" and ref.kind == "uid"
    type_ref = normalize_datasource_ref({"type": "prometheus", "uid": None})
    assert type_ref is not None and type_ref.kind == "type"


def test_is_mixed_datasource() -> None:
    assert is_mixed_datasource("-- Mixed --")
    assert is_mixed_datasource({"type": "mixed"})
    assert not is_mixed_datasource({"type": "prometheus", "uid": "x"})


def test_scan_secret_keys_ignores_empty_values() -> None:
    keys = scan_secret_keys({"password": "hunter2", "token": "", "region": "eu"})
    assert keys == ("password",)
    assert scan_secret_keys(None) == ()


def test_panel_traversal_includes_nested_rows() -> None:
    dashboard = {
        "panels": [
            {
                "id": 1,
                "type": "row",
                "panels": [{"id": 2, "title": "Inner", "panels": [{"id": 3}]}],
            }
        ]
    }
    ids = [panel.get("id") for panel in iter_panels(dashboard)]
    assert ids == [1, 2, 3]


def test_variable_helpers_handle_malformed_shapes() -> None:
    assert variable_items({"templating": "nope"}) == []
    assert variable_items({"templating": {"list": [1, {"name": "a"}]}}) == [{"name": "a"}]
    names = dashboard_variable_names(
        {
            "templating": {"list": [{"name": "a"}, {"name": 5}]},
            "__inputs": [{"name": "DS_X"}, "junk"],
        }
    )
    assert names == {"a", "DS_X"}
