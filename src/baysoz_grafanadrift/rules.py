"""The deterministic rule catalog and evaluation engine.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from .inventory import (
    dashboard_variable_names,
    extract_variable_refs,
    is_mixed_datasource,
    iter_panels,
    iter_strings,
    normalize_datasource_ref,
    variable_items,
)
from .model import (
    Dashboard,
    DatasourceRef,
    Finding,
    Inventory,
    Severity,
)


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: Severity
    description: str


RULE_CATALOG: dict[str, RuleMeta] = {
    rule.rule_id: rule
    for rule in (
        RuleMeta(
            "GDR000",
            "Unparseable asset document",
            Severity.ERROR,
            "A JSON asset could not be parsed and therefore cannot be audited.",
        ),
        RuleMeta(
            "GDR001",
            "Panel datasource reference unresolved",
            Severity.ERROR,
            "A dashboard panel or target references a datasource UID/name that is "
            "absent from the loaded datasource inventory.",
        ),
        RuleMeta(
            "GDR002",
            "Duplicate datasource UID",
            Severity.ERROR,
            "Two or more datasource definitions share a UID, so provisioning is ambiguous.",
        ),
        RuleMeta(
            "GDR003",
            "Multiple default datasources",
            Severity.WARNING,
            "More than one datasource is marked as the default.",
        ),
        RuleMeta(
            "GDR004",
            "Dashboard variable datasource unresolved",
            Severity.WARNING,
            "A template variable points at a datasource that is not in the inventory.",
        ),
        RuleMeta(
            "GDR005",
            "Duplicate dashboard variable name",
            Severity.WARNING,
            "A dashboard declares two template variables with the same name.",
        ),
        RuleMeta(
            "GDR006",
            "Undefined variable referenced by panel",
            Severity.WARNING,
            "A panel query interpolates a variable that the dashboard never declares.",
        ),
        RuleMeta(
            "GDR007",
            "Undefined variable referenced by dashboard variable",
            Severity.WARNING,
            "A template variable references a variable that is not declared.",
        ),
        RuleMeta(
            "GDR008",
            "Alert rule condition references missing query",
            Severity.ERROR,
            "An alert rule condition names a refId that no query in the rule provides.",
        ),
        RuleMeta(
            "GDR009",
            "Alert rule query datasource unresolved",
            Severity.ERROR,
            "An alert rule query references a datasource absent from the inventory.",
        ),
        RuleMeta(
            "GDR010",
            "Alert rule folder unresolved",
            Severity.WARNING,
            "An alert rule lives in a folder that is not present in the inventory.",
        ),
        RuleMeta(
            "GDR011",
            "Invalid alert rule state value",
            Severity.WARNING,
            "noDataState or execErrState is not a value Grafana recognises.",
        ),
        RuleMeta(
            "GDR012",
            "Duplicate contact point name",
            Severity.WARNING,
            "Two contact points share a name, which breaks notification routing.",
        ),
        RuleMeta(
            "GDR013",
            "Notification receiver unresolved",
            Severity.ERROR,
            "A notification route or rule references a receiver with no contact point.",
        ),
        RuleMeta(
            "GDR014",
            "Orphaned contact point",
            Severity.NOTE,
            "A contact point exists but no notification policy or rule routes to it.",
        ),
        RuleMeta(
            "GDR015",
            "Library panel reference unresolved",
            Severity.WARNING,
            "A dashboard embeds a library panel UID absent from the inventory.",
        ),
        RuleMeta(
            "GDR016",
            "Library panel version drift",
            Severity.WARNING,
            "A dashboard pins an older library panel version than the inventory provides.",
        ),
        RuleMeta(
            "GDR017",
            "Duplicate dashboard UID",
            Severity.ERROR,
            "Two or more dashboards share a UID, which collides under Git Sync/provisioning.",
        ),
        RuleMeta(
            "GDR018",
            "Plaintext secret in committed asset",
            Severity.ERROR,
            "A datasource or contact point commits credential-bearing fields.",
        ),
        RuleMeta(
            "GDR019",
            "Mixed-datasource target missing explicit datasource",
            Severity.WARNING,
            "A mixed-datasource panel has a target with no explicit datasource.",
        ),
        RuleMeta(
            "GDR020",
            "Dashboard folder unresolved",
            Severity.WARNING,
            "A dashboard points at a folder that is not present in the inventory.",
        ),
    )
}

_ALLOWED_NO_DATA = {"NoData", "Alerting", "OK", "KeepLast"}
_ALLOWED_EXEC_ERR = {"Alerting", "Error", "OK", "KeepLast"}
_SIMPLE_REF = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")


def rule_metadata() -> list[RuleMeta]:
    return [RULE_CATALOG[key] for key in sorted(RULE_CATALOG)]


def _emit(
    rule_id: str,
    message: str,
    path: str,
    asset: str,
    evidence: str = "",
) -> Finding:
    meta = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=meta.severity,
        message=message,
        path=path,
        asset=asset,
        evidence=evidence,
    )


def _datasource_resolves(ref: DatasourceRef, inv: Inventory) -> bool:
    if ref.kind == "type":
        return bool(ref.type and ref.type in inv.datasource_types)
    if ref.uid and (ref.uid in inv.datasource_uids or ref.uid in inv.datasource_names):
        return True
    return False


def _panel_datasource_refs(panel: dict[str, Any]) -> list[DatasourceRef]:
    refs: list[DatasourceRef] = []
    direct = normalize_datasource_ref(panel.get("datasource"))
    if direct is not None:
        refs.append(direct)
    targets = panel.get("targets")
    if isinstance(targets, list):
        for target in targets:
            if isinstance(target, dict):
                ref = normalize_datasource_ref(target.get("datasource"))
                if ref is not None:
                    refs.append(ref)
    return refs


def _panel_target_strings(panel: dict[str, Any]) -> list[str]:
    strings: list[str] = []
    targets = panel.get("targets")
    if isinstance(targets, list):
        for target in targets:
            strings.extend(iter_strings(target))
    return strings


def _panel_label(panel: dict[str, Any], index: int) -> str:
    title = panel.get("title")
    if isinstance(title, str) and title.strip():
        return title.strip()
    panel_id = panel.get("id")
    if isinstance(panel_id, int):
        return f"panel#{panel_id}"
    return f"panel#{index}"


def _rule_datasource_findings(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    if not inv.datasources:
        return findings

    seen: set[tuple[str, str]] = set()
    for dashboard in inv.dashboards:
        for panel in iter_panels(dashboard.raw):
            for ref in _panel_datasource_refs(panel):
                key = (dashboard.uid, ref.raw)
                if key in seen or _datasource_resolves(ref, inv):
                    continue
                seen.add(key)
                findings.append(
                    _emit(
                        "GDR001",
                        f"Dashboard '{dashboard.title}' references unresolved datasource "
                        f"'{ref.raw}'.",
                        dashboard.source,
                        dashboard.title,
                        ref.raw,
                    )
                )

    for dashboard in inv.dashboards:
        for item in variable_items(dashboard.raw):
            name = item.get("name")
            name = name if isinstance(name, str) else "<unnamed>"
            ref = normalize_datasource_ref(item.get("datasource"))
            if ref is None or _datasource_resolves(ref, inv):
                continue
            findings.append(
                _emit(
                    "GDR004",
                    f"Dashboard '{dashboard.title}' variable '{name}' references "
                    f"unresolved datasource '{ref.raw}'.",
                    dashboard.source,
                    dashboard.title,
                    f"{name}:{ref.raw}",
                )
            )
    return findings


def _rule_variable_findings(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for dashboard in inv.dashboards:
        declared = dashboard_variable_names(dashboard.raw)

        counts: dict[str, int] = defaultdict(int)
        for item in variable_items(dashboard.raw):
            name = item.get("name")
            if isinstance(name, str) and name:
                counts[name] += 1
        for name in sorted(counts):
            if counts[name] > 1:
                findings.append(
                    _emit(
                        "GDR005",
                        f"Dashboard '{dashboard.title}' declares variable '{name}' "
                        f"{counts[name]} times.",
                        dashboard.source,
                        dashboard.title,
                        name,
                    )
                )

        undefined_panels: dict[str, str] = {}
        for index, panel in enumerate(iter_panels(dashboard.raw)):
            for text in _panel_target_strings(panel):
                for ref in extract_variable_refs(text):
                    if ref not in declared:
                        undefined_panels.setdefault(ref, _panel_label(panel, index))
        for name in sorted(undefined_panels):
            findings.append(
                _emit(
                    "GDR006",
                    f"Dashboard '{dashboard.title}' panel '{undefined_panels[name]}' "
                    f"references undefined variable '${name}'.",
                    dashboard.source,
                    dashboard.title,
                    f"${name}",
                )
            )

        for item in variable_items(dashboard.raw):
            owner = item.get("name")
            owner = owner if isinstance(owner, str) else "<unnamed>"
            seen_refs: set[str] = set()
            for field in ("query", "definition"):
                value = item.get(field)
                for text in iter_strings(value):
                    for ref in extract_variable_refs(text):
                        if ref in declared or ref in seen_refs:
                            continue
                        seen_refs.add(ref)
                        findings.append(
                            _emit(
                                "GDR007",
                                f"Dashboard '{dashboard.title}' variable '{owner}' "
                                f"references undefined variable '${ref}'.",
                                dashboard.source,
                                dashboard.title,
                                f"{owner}:${ref}",
                            )
                        )
    return findings


def _rule_mixed_findings(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    if not inv.datasources:
        return findings
    for dashboard in inv.dashboards:
        for index, panel in enumerate(iter_panels(dashboard.raw)):
            if not is_mixed_datasource(panel.get("datasource")):
                continue
            targets = panel.get("targets")
            if not isinstance(targets, list):
                continue
            missing = False
            for target in targets:
                if not isinstance(target, dict):
                    continue
                if normalize_datasource_ref(target.get("datasource")) is None:
                    missing = True
                    break
            if missing:
                findings.append(
                    _emit(
                        "GDR019",
                        f"Dashboard '{dashboard.title}' mixed panel "
                        f"'{_panel_label(panel, index)}' has a target without an "
                        "explicit datasource.",
                        dashboard.source,
                        dashboard.title,
                        _panel_label(panel, index),
                    )
                )
    return findings


def _rule_library_findings(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    if not inv.library_panels:
        return findings
    library = inv.library_uids
    seen: set[tuple[str, str, str]] = set()
    for dashboard in inv.dashboards:
        for panel in iter_panels(dashboard.raw):
            ref = panel.get("libraryPanel")
            if not isinstance(ref, dict):
                continue
            uid = ref.get("uid")
            uid = uid.strip() if isinstance(uid, str) else ""
            if not uid:
                continue
            name = ref.get("name")
            name = name if isinstance(name, str) and name else uid
            if uid not in library:
                key = (dashboard.uid, uid, "missing")
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    _emit(
                        "GDR015",
                        f"Dashboard '{dashboard.title}' embeds unresolved library "
                        f"panel '{name}' ({uid}).",
                        dashboard.source,
                        dashboard.title,
                        uid,
                    )
                )
                continue
            pinned = ref.get("version")
            latest = library[uid].version
            if isinstance(pinned, int) and not isinstance(pinned, bool) and pinned < latest:
                key = (dashboard.uid, uid, "drift")
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    _emit(
                        "GDR016",
                        f"Dashboard '{dashboard.title}' pins library panel '{name}' "
                        f"v{pinned} but inventory provides v{latest}.",
                        dashboard.source,
                        dashboard.title,
                        f"{uid}:{pinned}->{latest}",
                    )
                )
    return findings


def _rule_datasource_integrity(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    by_uid: dict[str, list[Any]] = defaultdict(list)
    for ds in inv.datasources:
        if ds.uid:
            by_uid[ds.uid].append(ds)
    for uid in sorted(by_uid):
        group = by_uid[uid]
        if len(group) > 1:
            findings.append(
                _emit(
                    "GDR002",
                    f"Datasource UID '{uid}' is declared {len(group)} times.",
                    group[0].source,
                    uid,
                    uid,
                )
            )

    defaults = [ds for ds in inv.datasources if ds.is_default]
    if len(defaults) > 1:
        names = ", ".join(sorted(ds.name or ds.uid or "?" for ds in defaults))
        findings.append(
            _emit(
                "GDR003",
                f"{len(defaults)} datasources are marked default (expected at most one): "
                f"{names}.",
                defaults[0].source,
                "datasources",
                names,
            )
        )

    for ds in inv.datasources:
        if ds.secret_keys:
            findings.append(
                _emit(
                    "GDR018",
                    f"Datasource '{ds.name or ds.uid}' commits plaintext secret "
                    f"fields: {', '.join(ds.secret_keys)}.",
                    ds.source,
                    ds.name or ds.uid,
                    ",".join(ds.secret_keys),
                )
            )
    return findings


def _rule_contact_findings(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []

    by_name: dict[str, list[Any]] = defaultdict(list)
    for cp in inv.contact_points:
        if cp.name:
            by_name[cp.name].append(cp)
    for name in sorted(by_name):
        group = by_name[name]
        if len(group) > 1:
            findings.append(
                _emit(
                    "GDR012",
                    f"Contact point name '{name}' is declared {len(group)} times.",
                    group[0].source,
                    name,
                    name,
                )
            )

    for cp in inv.contact_points:
        if cp.secret_keys:
            findings.append(
                _emit(
                    "GDR018",
                    f"Contact point '{cp.name}' commits plaintext secret fields: "
                    f"{', '.join(cp.secret_keys)}.",
                    cp.source,
                    cp.name,
                    ",".join(cp.secret_keys),
                )
            )

    if inv.contact_points:
        known = inv.contact_point_names
        referenced: set[str] = set()
        for receiver in inv.notification_receivers:
            referenced.add(receiver)
            if receiver not in known:
                findings.append(
                    _emit(
                        "GDR013",
                        f"Notification policy routes to '{receiver}', which has no "
                        "contact point.",
                        inv.notification_source or "<notification-policy>",
                        "notification-policy",
                        receiver,
                    )
                )
        for rule in inv.alert_rules:
            for receiver in rule.receivers:
                referenced.add(receiver)
                if receiver not in known:
                    findings.append(
                        _emit(
                            "GDR013",
                            f"Alert rule '{rule.title}' routes to '{receiver}', which "
                            "has no contact point.",
                            rule.source,
                            rule.title,
                            receiver,
                        )
                    )
        if inv.notification_receivers:
            for cp in inv.contact_points:
                if cp.name and cp.name not in referenced:
                    findings.append(
                        _emit(
                            "GDR014",
                            f"Contact point '{cp.name}' is not referenced by any "
                            "notification policy or rule.",
                            cp.source,
                            cp.name,
                            cp.name,
                        )
                    )
    return findings


def _rule_alert_findings(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for rule in inv.alert_rules:
        if rule.condition:
            condition = rule.condition.strip()
            if condition.startswith("${") and condition.endswith("}"):
                condition = condition[2:-1].strip()
            if _SIMPLE_REF.match(condition) and condition not in rule.data_ref_ids:
                available = ", ".join(rule.data_ref_ids) or "none"
                findings.append(
                    _emit(
                        "GDR008",
                        f"Alert rule '{rule.title}' condition '{condition}' has no "
                        f"matching query refId (available: {available}).",
                        rule.source,
                        rule.title,
                        condition,
                    )
                )

        if inv.datasources:
            seen: set[str] = set()
            for ref in rule.datasource_refs:
                if ref.raw in seen or _datasource_resolves(ref, inv):
                    continue
                seen.add(ref.raw)
                findings.append(
                    _emit(
                        "GDR009",
                        f"Alert rule '{rule.title}' query references unresolved "
                        f"datasource '{ref.raw}'.",
                        rule.source,
                        rule.title,
                        ref.raw,
                    )
                )

        if inv.folders and rule.folder_uid and rule.folder_uid not in inv.folder_uids:
            findings.append(
                _emit(
                    "GDR010",
                    f"Alert rule '{rule.title}' lives in unresolved folder "
                    f"'{rule.folder_uid}'.",
                    rule.source,
                    rule.title,
                    rule.folder_uid,
                )
            )

        if rule.no_data_state and rule.no_data_state not in _ALLOWED_NO_DATA:
            findings.append(
                _emit(
                    "GDR011",
                    f"Alert rule '{rule.title}' has invalid noDataState "
                    f"'{rule.no_data_state}'.",
                    rule.source,
                    rule.title,
                    f"noDataState={rule.no_data_state}",
                )
            )
        if rule.exec_err_state and rule.exec_err_state not in _ALLOWED_EXEC_ERR:
            findings.append(
                _emit(
                    "GDR011",
                    f"Alert rule '{rule.title}' has invalid execErrState "
                    f"'{rule.exec_err_state}'.",
                    rule.source,
                    rule.title,
                    f"execErrState={rule.exec_err_state}",
                )
            )
    return findings


def _rule_dashboard_integrity(inv: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    by_uid: dict[str, list[Dashboard]] = defaultdict(list)
    for dashboard in inv.dashboards:
        if dashboard.uid:
            by_uid[dashboard.uid].append(dashboard)
    for uid in sorted(by_uid):
        group = by_uid[uid]
        if len(group) > 1:
            findings.append(
                _emit(
                    "GDR017",
                    f"Dashboard UID '{uid}' is declared {len(group)} times "
                    "(Git Sync/provisioning collision).",
                    group[0].source,
                    uid,
                    uid,
                )
            )

    if inv.folders:
        seen: set[str] = set()
        for dashboard in inv.dashboards:
            folder = dashboard.folder_uid
            if not folder or folder in inv.folder_uids or folder in seen:
                continue
            seen.add(folder)
            findings.append(
                _emit(
                    "GDR020",
                    f"Dashboard '{dashboard.title}' references unresolved folder "
                    f"'{folder}'.",
                    dashboard.source,
                    dashboard.title,
                    folder,
                )
            )
    return findings


def run_rules(inv: Inventory) -> list[Finding]:
    """Evaluate every rule against ``inv`` and return deterministic findings."""
    findings: list[Finding] = list(inv.parse_findings)
    findings.extend(_rule_datasource_findings(inv))
    findings.extend(_rule_variable_findings(inv))
    findings.extend(_rule_mixed_findings(inv))
    findings.extend(_rule_library_findings(inv))
    findings.extend(_rule_datasource_integrity(inv))
    findings.extend(_rule_contact_findings(inv))
    findings.extend(_rule_alert_findings(inv))
    findings.extend(_rule_dashboard_integrity(inv))
    return sorted(findings, key=Finding.sort_key)
