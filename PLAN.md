# PLAN — baysoz-grafanadrift

Owner: **Baysöz Labs <baysozlabs@proton.me>**
Status: **1.0.0 released**

## 1. Problem statement

Grafana dashboards, alert rules, datasources, contact points and library panels
are increasingly stored as code (Git Sync / provisioning / dashboards-as-code).
Once asset references live in separate JSON files, they drift:

- a datasource UID is renamed and dozens of panels silently break;
- two environments export dashboards with the same UID and provisioning
  collides;
- alert rules point at folders, datasources or contact points that no longer
  exist;
- library panels are embedded at stale versions;
- exported files accidentally contain plaintext credentials.

Grafana only reveals most of these problems when a human opens the dashboard or
when an alert fails to fire. CI needs a fast, deterministic, offline oracle that
fails the build *before* merge.

## 2. Goals

1. **Offline and deterministic.** No network, no Grafana server, no LLM. Same
   input must always produce byte-identical text/JSON and semantically identical
   SARIF.
2. **Zero false positives on partial inventories.** Cross-asset rules only run
   when the referenced asset class was actually loaded.
3. **Deep Grafana modelling.** Cover dashboards (nested rows, mixed datasource,
   templating, `__inputs`), unified alerting, contact points, notification
   policy trees and library panels.
4. **CI-native.** Text/JSON/SARIF, stable rule IDs, severity thresholds, rule
   filters, predictable exit codes.
5. **Security-aware.** Detect committed credentials without ever echoing values.
6. **Zero runtime dependencies.** Python 3.13 standard library only.

## 3. Non-goals

- Talking to the Grafana HTTP API or Grafana Cloud.
- Rendering dashboards or evaluating PromQL/LogQL.
- Replacing Grafana's own migration tooling.
- Network-based dependency resolution, secret scanning of the whole repository,
  or SBOM generation (other Baysöz Labs tools cover those domains).

## 4. Rule backlog (delivered in 1.0.0)

| Phase | Rule | Capability |
| ----- | ---- | ---------- |
| P1 | GDR000–GDR003 | Parsing, datasource resolution and datasource integrity |
| P1 | GDR004–GDR007 | Template-variable and panel-query integrity |
| P2 | GDR008–GDR011 | Unified alerting rules |
| P2 | GDR012–GDR014 | Contact points and notification policy reachability |
| P2 | GDR015–GDR016 | Library panel resolution and version skew |
| P3 | GDR017–GDR020 | Dashboard UID/folder collisions, secrets, mixed datasource |

## 5. Quality gates

Every change must pass all of the following before release:

```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

Release is blocked unless **all** tests pass and static/security scans report
zero findings.

## 6. Acceptance criteria for 1.0.0

- [x] 21 rules implemented and individually tested.
- [x] Deterministic output verified across repeated runs.
- [x] Secret values never appear in text/JSON/SARIF.
- [x] Adversarial malformed inputs do not crash the analyzer.
- [x] CLI exposes `--version`/`--help` with Baysöz Labs attribution.
- [x] `pytest`, Ruff and Semgrep gates are clean.
- [x] Supreme Grand Jury Tribunal live run passes unanimously.

## 7. Future work (post-1.0)

- Optional policy file to cap finding budgets per folder.
- Grafana Mimir/Thanos datasource plugin-specific reference quirks.
- Rules for snapshot/`__requires` plugin-version drift.
- Baselining against a committed fingerprint file.

These are explicitly **not** part of 1.0.0 and must not be presented as shipped.
