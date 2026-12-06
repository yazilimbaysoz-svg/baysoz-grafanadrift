# Market Research — Grafana asset drift in the observability supply chain

**Baysöz Labs <baysozlabs@proton.me>**
Domain: `systems-observability`
Report date: 2026-12-06

## 1. Executive summary

Grafana is one of the most widely deployed open-source observability frontends
and has become the presentation layer for Prometheus, Loki, Mimir, Tempo,
VictoriaMetrics, Elasticsearch and dozens of SQL/cloud datasources. Its asset
model — dashboards, alert rules, contact points, notification policies,
datasources and library panels — is now routinely stored in Git and reconciled
into Grafana through **provisioning** and **Git Sync**.

That shift created a new class of failure that is *invisible to Grafana until a
human looks*: **reference drift between JSON assets**. Datasource UID renames,
folder moves, contact-point edits and library-panel upgrades break references
that were valid when the files were committed. Grafana only surfaces the damage
when a panel renders "Datasource not found" or an alert silently stops
delivering.

`baysoz-grafanadrift` is an offline, deterministic oracle that evaluates the
entire asset graph before merge and emits text, JSON and SARIF 2.1.0. It is the
only tool in the Baysöz Labs observability corpus that targets **Grafana assets
as code**; the existing corpus targets OTel, Prometheus, Kubernetes, GitOps,
security protocols and CI systems, but not the Grafana asset graph itself.

## 2. Why Grafana, and why now

### 2.1 The center of the observability UI layer

Grafana Labs' open-source stack and the wider ecosystem (Grafonnet, Foundation
SDK, Grizzly, Terraform/Crossplane providers, Argo CD/Flux provisioning) all
converge on the **dashboard JSON model** as the unit of configuration. Whether a
team uses Jsonnet, the Foundation SDK, Handlebars, or plain exports, the final
artifact reconciled into Grafana is JSON. That makes a *JSON-in, findings-out*
oracle universally useful across IaC toolchains without integrating with any of
them.

### 2.2 Git Sync and dashboards-as-code changed the failure mode

Historically, dashboards were edited in the UI and drift was rare because the
UI was the source of truth. With Git Sync / provisioned dashboards, Git becomes
the source of truth and Grafana reconciles files. The reconciliation is
**reference-insensitive**: Grafana will happily load a dashboard whose
`datasource.uid` no longer exists or an alert rule whose `contactPoint` was
removed. The error appears later, in production, as missing data or a silent
alert.

This is precisely the failure mode static analysis is good at, and precisely
the moment (2025–2027) when teams are migrating to dashboards-as-code at scale.

### 2.3 Recurring ecosystem pain points

Across Grafana, Grafonnet, Foundation SDK, Grizzly, Terraform provider and Git
Sync discussions, the recurring themes are:

1. **Datasource UID churn.** Migrating Prometheus → Mimir/Cortex or renaming a
   datasource changes its UID; every panel and alert query referencing the old
   UID breaks. Name-based references and `-- Mixed --` panels make this worse.
2. **Provisioning collisions.** Two exported dashboards share a UID (often after
   copying across environments/folders), so one silently overwrites the other.
3. **Alerting wiring drift.** Unified alert rules reference a `condition`
   `refId`, a folder, a datasource and a notification receiver; any of these can
   become dangling after a refactor. No-data/exec-error states are frequently
   typo'd.
4. **Contact-point drift.** Notification policy trees route to receivers that
   were renamed or deleted; orphaned contact points accumulate.
5. **Library panel version skew.** Dashboards pin an embedded library-panel
   version that lags the library, producing inconsistent visuals across teams.
6. **Secret leakage in exports.** Datasource `secureJsonData` or contact-point
   `settings` occasionally land in Git, leaking credentials into CI logs and
   forks.
7. **Template-variable drift.** Renamed variables leave panel queries
   interpolating `$var` names that no longer exist; chained variables reference
   removed parents.

None of these require a running Grafana to detect. All of them are graph
integrity problems over JSON.

## 3. Competitive landscape

| Tool / approach | What it does | Gap for drift detection |
| --------------- | ------------ | ----------------------- |
| Grafana provisioning / Git Sync | Reconciles files into Grafana | Does not reject dangling references; fails late |
| Grafonnet / Foundation SDK | Generate dashboard JSON | Compile-time only; cannot audit *exported* assets or cross-asset refs |
| Grizzly | CRUD dashboards/alerts via API | Requires a live Grafana; no offline CI gate |
| Terraform / Crossplane providers | Manage resources as IaC | Validate schema, not cross-asset reference integrity |
| Grafana lint tools | Schema/style checks | Rarely model the full cross-asset graph or emit SARIF |
| Generic JSON Schema validators | Structural validation | No Grafana semantics (UIDs, receivers, refIds, library versions) |

The market has **generation** and **reconciliation** tooling but lacks a
**verification** tool purpose-built for the cross-asset reference graph with a
CI-native, deterministic, offline contract. That is the gap `baysoz-grafanadrift`
fills.

## 4. Why a Python 3.13 CLI with zero dependencies

- The artifact is JSON; Python's standard library is sufficient and avoids a
  supply-chain surface in security-sensitive CI.
- `uv` provides fast, reproducible environments; editable installs are trivial.
- A single console script drops into any CI (GitHub Actions, GitLab, Jenkins,
  Buildkite) without a runtime service, database or credentials.
- SARIF output integrates directly with GitHub code scanning and most CI
  security dashboards.

## 5. Differentiation from the existing Baysöz Labs corpus

The prior corpus is intentionally OTel/Prometheus/Kubernetes/CI-centric. A
review of `existing-repos.json` shows tools for OTel env vars, OTTL, OTLP
profiles/logs, PromQL, recording rules, relabeling, native histograms, alert
routing (`Alertmanager`), Kubernetes RBAC/CRD/NetworkPolicy/Gateway/cgroup, IAM,
Terraform plan blast radius, SLSA, JOSE, SSRF, OAuth, DNS, SPF/DMARC and many
more.

**Notably absent: any tool that models Grafana's asset graph.** This project is
therefore additive, not redundant:

- it does not parse OTLP, PromQL or Kubernetes objects;
- it does not duplicate alerting rules (Alertmanager routing ≠ Grafana unified
  alerting contact points/folders/refIds);
- it does not duplicate CI cost/cache/action-lock analysis;
- it introduces a new input domain (Grafana JSON assets) and a new cross-asset
  reference model.

## 6. Target users

- **SRE / platform teams** running Grafana as code (Git Sync, provisioning).
- **Observability engineers** performing Prometheus→Mimir or datasource
  migrations.
- **Security / AppSec** teams that must prevent credential commits in telemetry
  configuration.
- **CI owners** who want a deterministic gate with SARIF and no service
  dependencies.

## 7. Success criteria

- Detects every dangling reference class above with **zero false positives on
  partial inventories** (gated by asset-class presence).
- Produces byte-stable output for identical inputs.
- Runs in well under a second for thousands of assets (pure Python, no I/O
  beyond reading files).
- Passes `pytest`, Ruff (`E,F,W,S,B`) and Semgrep (`p/default`) with zero
  findings.
- Provides a credible, honest rule catalog — no stubs, no fabricated checks.

## 8. Conclusion

Grafana asset drift is a real, growing, under-served observability problem
created by the industry's move to dashboards-as-code. An offline, deterministic,
dependency-free reference-integrity oracle with SARIF output is genuinely
useful, clearly differentiated and squarely inside `systems-observability`.
`baysoz-grafanadrift` is that tool.
