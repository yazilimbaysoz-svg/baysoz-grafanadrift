"""Asset classification and graph extraction.

Baysöz Labs <baysozlabs@proton.me>

Grafana exports arrive in several shapes depending on whether they came from
the HTTP API, provisioning, Git Sync, or a Grafana "export for sharing"
dialog. This module classifies documents by structure (never by filename) and
produces a normalized :class:`~baysoz_grafanadrift.model.Inventory`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .model import (
    AlertRule,
    ContactPoint,
    Dashboard,
    Datasource,
    DatasourceRef,
    Document,
    Finding,
    Folder,
    Inventory,
    LibraryPanel,
    Severity,
)

_SENTINEL_UIDS = {
    "",
    "default",
    "grafana",
    "__expr__",
    "-- mixed --",
    "-- dashboard --",
    "-- grafana --",
    "mixed",
    "expression",
    "datasource",
}

_TYPE_SENTINELS = {"__expr__", "mixed", "datasource", "expression", "-- mixed --"}

_SECRET_MARKERS = (
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "clientsecret",
    "bearer",
    "privatekey",
)

_VAR_RE = re.compile(
    r"\$\{([A-Za-z_]\w*)(?::[^}]*)?\}"
    r"|\$([A-Za-z_]\w*)"
    r"|\[\[([A-Za-z_]\w*)\]\]"
)

_PARSE_RULE = "GDR000"


def extract_variable_refs(text: str) -> set[str]:
    """Return variable names referenced by ``text``.

    Built-in ``$__`` variables and ``$$`` escapes are ignored so dashboards do
    not produce false positives.
    """
    if not isinstance(text, str) or "$" not in text and "[[" not in text:
        return set()
    cleaned = text.replace("$$", "")
    refs: set[str] = set()
    for match in _VAR_RE.finditer(cleaned):
        name = match.group(1) or match.group(2) or match.group(3)
        if name and not name.startswith("__"):
            refs.add(name)
    return refs


def iter_strings(obj: Any) -> Iterator[str]:
    """Yield every string leaf in a nested JSON structure."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for value in obj.values():
            yield from iter_strings(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from iter_strings(item)


def iter_panels(node: Any) -> Iterator[dict[str, Any]]:
    """Yield panels in a dashboard, including nested rows and collapsed rows."""
    if isinstance(node, dict):
        panels = node.get("panels")
        if isinstance(panels, list):
            for panel in panels:
                if isinstance(panel, dict):
                    yield panel
                    yield from iter_panels(panel)
        rows = node.get("rows")
        if isinstance(rows, list):
            for row in rows:
                yield from iter_panels(row)
    elif isinstance(node, list):
        for item in node:
            yield from iter_panels(item)


def variable_items(dashboard: dict[str, Any]) -> list[dict[str, Any]]:
    templating = dashboard.get("templating")
    if isinstance(templating, dict):
        raw_items = templating.get("list")
    elif isinstance(templating, list):
        raw_items = templating
    else:
        raw_items = []
    if not isinstance(raw_items, list):
        return []
    return [item for item in raw_items if isinstance(item, dict)]


def dashboard_variable_names(dashboard: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    for item in variable_items(dashboard):
        name = item.get("name")
        if isinstance(name, str) and name:
            names.add(name)
    inputs = dashboard.get("__inputs")
    if isinstance(inputs, list):
        for item in inputs:
            if isinstance(item, dict):
                name = item.get("name")
                if isinstance(name, str) and name:
                    names.add(name)
    return names


def normalize_datasource_ref(value: Any) -> DatasourceRef | None:
    """Normalize a datasource reference from a panel, target or rule."""
    if isinstance(value, str):
        raw = value.strip()
        if not raw or raw.startswith("$") or raw.lower() in _SENTINEL_UIDS:
            return None
        return DatasourceRef(raw=raw, uid=raw, kind="string")
    if isinstance(value, dict):
        uid_value = value.get("uid")
        type_value = value.get("type")
        uid = uid_value.strip() if isinstance(uid_value, str) else None
        ds_type = type_value.strip() if isinstance(type_value, str) else None
        if uid and (uid.startswith("$") or uid.lower() in _SENTINEL_UIDS):
            uid = None
        if ds_type and ds_type.lower() in _TYPE_SENTINELS:
            ds_type = None
        if uid:
            return DatasourceRef(raw=uid, uid=uid, type=ds_type, kind="uid")
        if ds_type:
            return DatasourceRef(raw=ds_type, type=ds_type, kind="type")
    return None


def is_mixed_datasource(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"-- mixed --", "mixed"}
    if isinstance(value, dict):
        uid = value.get("uid")
        ds_type = value.get("type")
        if isinstance(uid, str) and uid.strip().lower() == "-- mixed --":
            return True
        if isinstance(ds_type, str) and ds_type.strip().lower() == "mixed":
            return True
    return False


def _has_value(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, dict | list | tuple | set):
        return bool(value)
    return True


def scan_secret_keys(container: Any) -> tuple[str, ...]:
    """Return keys that look like committed credentials with non-empty values.

    Only key names are ever returned; values are never read into evidence.
    """
    if not isinstance(container, dict):
        return ()
    hits: list[str] = []
    for key, value in container.items():
        if not isinstance(key, str):
            continue
        normalized = key.lower().replace("-", "").replace("_", "")
        if any(marker in normalized for marker in _SECRET_MARKERS) and _has_value(value):
            hits.append(key)
    return tuple(sorted(set(hits)))


def _as_str(value: Any, default: str = "") -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, int):
        return str(value)
    return default


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return default


def _folder_of(dashboard: dict[str, Any], meta: Any) -> str | None:
    for candidate in (
        dashboard.get("folderUid"),
        dashboard.get("folderUID"),
        meta.get("folderUid") if isinstance(meta, dict) else None,
        meta.get("folderUID") if isinstance(meta, dict) else None,
    ):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return None


def _alert_rule(obj: dict[str, Any], path: str) -> AlertRule:
    data_items = obj.get("data")
    data_items = data_items if isinstance(data_items, list) else []
    ref_ids: list[str] = []
    refs: list[DatasourceRef] = []
    for item in data_items:
        if not isinstance(item, dict):
            continue
        ref_id = item.get("refId")
        if isinstance(ref_id, str) and ref_id:
            ref_ids.append(ref_id)
        candidates = [item.get("datasourceUid")]
        model = item.get("model")
        if isinstance(model, dict):
            candidates.append(model.get("datasource"))
        for candidate in candidates:
            ref = normalize_datasource_ref(candidate)
            if ref is not None and ref not in refs:
                refs.append(ref)
    receivers: list[str] = []
    settings = obj.get("notification_settings")
    if isinstance(settings, dict):
        receiver = settings.get("receiver")
        if isinstance(receiver, str) and receiver.strip():
            receivers.append(receiver.strip())
    condition = obj.get("condition")
    return AlertRule(
        uid=_as_str(obj.get("uid")),
        title=_as_str(obj.get("title"), _as_str(obj.get("uid"), "<untitled rule>")),
        folder_uid=_as_str(obj.get("folderUID")) or _as_str(obj.get("folderUid")) or None,
        condition=condition.strip() if isinstance(condition, str) else None,
        data_ref_ids=tuple(ref_ids),
        datasource_refs=tuple(refs),
        no_data_state=_as_str(obj.get("noDataState")) or None,
        exec_err_state=_as_str(obj.get("execErrState")) or None,
        receivers=tuple(receivers),
        source=path,
    )


def _datasource(obj: dict[str, Any], path: str) -> Datasource:
    return Datasource(
        uid=_as_str(obj.get("uid")),
        name=_as_str(obj.get("name")),
        type=_as_str(obj.get("type")),
        is_default=bool(obj.get("isDefault")),
        source=path,
        secret_keys=scan_secret_keys(obj.get("secureJsonData")),
    )


def _contact_point(obj: dict[str, Any], path: str) -> ContactPoint:
    return ContactPoint(
        uid=_as_str(obj.get("uid")),
        name=_as_str(obj.get("name")),
        type=_as_str(obj.get("type")),
        source=path,
        secret_keys=scan_secret_keys(obj.get("settings")),
    )


def _dashboard(obj: dict[str, Any], path: str, meta: Any = None) -> Dashboard:
    return Dashboard(
        uid=_as_str(obj.get("uid")),
        title=_as_str(obj.get("title"), _as_str(obj.get("uid"), "<untitled dashboard>")),
        folder_uid=_folder_of(obj, meta),
        source=path,
        raw=obj,
    )


def _library_panel(obj: dict[str, Any], path: str) -> LibraryPanel:
    return LibraryPanel(
        uid=_as_str(obj.get("uid")),
        name=_as_str(obj.get("name"), _as_str(obj.get("uid"), "<untitled>")),
        version=_as_int(obj.get("version")),
        source=path,
    )


def _collect_receivers(node: Any, out: list[str]) -> None:
    if not isinstance(node, dict):
        return
    receiver = node.get("receiver")
    if isinstance(receiver, str) and receiver.strip():
        out.append(receiver.strip())
    routes = node.get("routes")
    if isinstance(routes, list):
        for route in routes:
            _collect_receivers(route, out)


def _kind_of(obj: dict[str, Any]) -> str | None:
    if "condition" in obj and "data" in obj:
        return "alert_rule"
    if "model" in obj and "version" in obj and ("name" in obj or "uid" in obj):
        return "library_panel"
    if "type" in obj and "name" in obj and "settings" in obj:
        return "contact_point"
    if "disableResolveMessage" in obj and "name" in obj:
        return "contact_point"
    if "type" in obj and "name" in obj and ("uid" in obj or "access" in obj or "url" in obj):
        return "datasource"
    if "panels" in obj or "templating" in obj:
        return "dashboard"
    if "title" in obj and "uid" in obj and (
        "schemaVersion" in obj or "timezone" in obj or "refresh" in obj
    ):
        return "dashboard"
    if "title" in obj and "uid" in obj:
        return "folder"
    return None


def _ingest_mapping(obj: dict[str, Any], path: str, inv: Inventory) -> None:
    if isinstance(obj.get("dashboard"), dict):
        dashboard = obj["dashboard"]
        inv.dashboards.append(_dashboard(dashboard, path, obj.get("meta")))
        return

    result = obj.get("result")
    if isinstance(result, dict) and isinstance(result.get("elements"), list):
        for element in result["elements"]:
            if isinstance(element, dict):
                _ingest_mapping(element, path, inv)
            else:
                _bump(inv)
        return

    if isinstance(obj.get("elements"), list):
        for element in obj["elements"]:
            if isinstance(element, dict):
                _ingest_mapping(element, path, inv)
            else:
                _bump(inv)
        return

    if "receiver" in obj and ("routes" in obj or "group_by" in obj or "groupBy" in obj):
        receivers: list[str] = []
        _collect_receivers(obj, receivers)
        inv.notification_receivers.extend(receivers)
        if inv.notification_source is None:
            inv.notification_source = path
        return

    kind = _kind_of(obj)
    if kind == "alert_rule":
        inv.alert_rules.append(_alert_rule(obj, path))
    elif kind == "library_panel":
        inv.library_panels.append(_library_panel(obj, path))
    elif kind == "contact_point":
        inv.contact_points.append(_contact_point(obj, path))
    elif kind == "datasource":
        inv.datasources.append(_datasource(obj, path))
    elif kind == "dashboard":
        inv.dashboards.append(_dashboard(obj, path))
    elif kind == "folder":
        inv.folders.append(
            Folder(
                uid=_as_str(obj.get("uid")),
                title=_as_str(obj.get("title")),
                source=path,
            )
        )
    else:
        _bump(inv)


def _bump(inv: Inventory) -> None:
    inv.unclassified += 1


def _ingest(obj: Any, path: str, inv: Inventory) -> None:
    if isinstance(obj, list):
        for item in obj:
            _ingest(item, path, inv)
    elif isinstance(obj, dict):
        _ingest_mapping(obj, path, inv)
    else:
        _bump(inv)


def _dedupe_stable(items: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def build_inventory(documents: list[Document]) -> Inventory:
    """Classify every document and return a normalized inventory."""
    inv = Inventory()
    for doc in documents:
        if doc.error is not None:
            inv.parse_findings.append(
                Finding(
                    rule_id=_PARSE_RULE,
                    severity=Severity.ERROR,
                    message=f"Unparseable asset document: {doc.error}",
                    path=doc.path,
                    asset=Path(doc.path).name,
                )
            )
            continue
        _ingest(doc.data, doc.path, inv)
    inv.notification_receivers = _dedupe_stable(inv.notification_receivers)
    return inv
