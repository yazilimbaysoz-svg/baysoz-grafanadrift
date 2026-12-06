"""Typed data model shared by the loader, inventory, rules and reporters.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity, ordered from least to most blocking."""

    NOTE = "note"
    WARNING = "warning"
    ERROR = "error"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self.value]


_SEVERITY_RANK = {"note": 1, "warning": 2, "error": 3}


@dataclass(frozen=True)
class Document:
    """A single JSON document discovered on disk.

    ``data`` is ``None`` when the document could not be parsed; in that case
    ``error`` carries the deterministic parser message.
    """

    path: str
    data: Any = None
    error: str | None = None


@dataclass(frozen=True)
class Finding:
    """One deterministic rule violation."""

    rule_id: str
    severity: Severity
    message: str
    path: str
    asset: str
    evidence: str = ""

    def sort_key(self) -> tuple[str, str, str, str, str]:
        return (
            self.rule_id,
            self.path,
            self.asset.lower(),
            self.message,
            self.evidence,
        )


@dataclass(frozen=True)
class DatasourceRef:
    """A normalized reference to a Grafana datasource."""

    raw: str
    uid: str | None = None
    type: str | None = None
    kind: str = "string"


@dataclass
class Datasource:
    uid: str
    name: str
    type: str
    is_default: bool
    source: str
    secret_keys: tuple[str, ...] = ()


@dataclass
class Folder:
    uid: str
    title: str
    source: str


@dataclass
class Dashboard:
    uid: str
    title: str
    folder_uid: str | None
    source: str
    raw: dict[str, Any]


@dataclass
class AlertRule:
    uid: str
    title: str
    folder_uid: str | None
    condition: str | None
    data_ref_ids: tuple[str, ...]
    datasource_refs: tuple[DatasourceRef, ...]
    no_data_state: str | None
    exec_err_state: str | None
    receivers: tuple[str, ...]
    source: str


@dataclass
class ContactPoint:
    uid: str
    name: str
    type: str
    source: str
    secret_keys: tuple[str, ...] = ()


@dataclass
class LibraryPanel:
    uid: str
    name: str
    version: int
    source: str


@dataclass
class Inventory:
    """Classified, indexed view over every supported Grafana asset."""

    datasources: list[Datasource] = field(default_factory=list)
    folders: list[Folder] = field(default_factory=list)
    dashboards: list[Dashboard] = field(default_factory=list)
    alert_rules: list[AlertRule] = field(default_factory=list)
    contact_points: list[ContactPoint] = field(default_factory=list)
    library_panels: list[LibraryPanel] = field(default_factory=list)
    notification_receivers: list[str] = field(default_factory=list)
    notification_source: str | None = None
    parse_findings: list[Finding] = field(default_factory=list)
    unclassified: int = 0

    @property
    def datasource_uids(self) -> set[str]:
        return {ds.uid for ds in self.datasources if ds.uid}

    @property
    def datasource_names(self) -> set[str]:
        return {ds.name for ds in self.datasources if ds.name}

    @property
    def datasource_types(self) -> set[str]:
        return {ds.type for ds in self.datasources if ds.type}

    @property
    def folder_uids(self) -> set[str]:
        return {f.uid for f in self.folders if f.uid}

    @property
    def contact_point_names(self) -> set[str]:
        return {cp.name for cp in self.contact_points if cp.name}

    @property
    def library_uids(self) -> dict[str, LibraryPanel]:
        return {lp.uid: lp for lp in self.library_panels if lp.uid}

    def counts(self) -> dict[str, int]:
        return {
            "datasources": len(self.datasources),
            "folders": len(self.folders),
            "dashboards": len(self.dashboards),
            "alert_rules": len(self.alert_rules),
            "contact_points": len(self.contact_points),
            "library_panels": len(self.library_panels),
            "notification_receivers": len(set(self.notification_receivers)),
            "unclassified_documents": self.unclassified,
        }


@dataclass
class Report:
    """Aggregated result of one analysis run."""

    findings: list[Finding]
    inventory_counts: dict[str, int]
    tool: str
    version: str
    attribution: str

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=Finding.sort_key)

    def by_severity(self) -> dict[str, int]:
        counts = {level.value: 0 for level in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def has_at_or_above(self, threshold: Severity) -> bool:
        return any(f.severity.rank >= threshold.rank for f in self.findings)
