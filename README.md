# baysoz-grafanadrift

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-grafanadrift/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-grafanadrift/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Runtime dependencies: 0](https://img.shields.io/badge/runtime%20deps-0-success.svg)](#design-principles)
[![Tests: 63 passing](https://img.shields.io/badge/tests-63%20passing-brightgreen.svg)](#quality-gates)

**Offline Grafana observability-asset drift and reference-integrity oracle.**
Maintained by **Baysöz Labs** — [baysozlabs@proton.me](mailto:baysozlabs@proton.me)

`baysoz-grafanadrift` audits a directory of Grafana JSON assets (dashboards,
datasources, folders, unified-alerting rules, contact points, notification
policies and library panels) and fails CI when references drift. It is fully
offline, deterministic, dependency-free, and emits **text**, **JSON** and
**SARIF 2.1.0**.

> Git Sync and provisioned dashboards made JSON the source of truth for Grafana.
> Grafana will still happily load a dashboard whose datasource UID was renamed or
> an alert rule whose contact point was deleted. This tool catches that before
> merge.

## Why this exists

Migrating to dashboards-as-code moves the source of truth to Git but leaves
Grafana's reference graph unverified. The failure modes are silent and
expensive:

- datasource UID renames break every panel that pinned the old UID;
- copied dashboards collide on UID and overwrite each other during provisioning;
- alert rules point at deleted folders, datasources, `refId`s or receivers;
- library panels are embedded at stale versions;
- credential-bearing `secureJsonData` / contact-point settings land in Git.

See [`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md) for the full ecosystem
analysis and why this is additive to the existing Baysöz Labs observability
corpus.

## Install

```bash
# with uv (recommended)
uv tool install baysoz-grafanadrift

# or in a project environment
uv venv
uv pip install baysoz-grafanadrift

# from source
git clone https://github.com/yazilimbaysoz-svg/baysoz-grafanadrift
cd baysoz-grafanadrift
uv venv && uv pip install -e .
```

Python **3.13+**. No runtime dependencies.

## Quickstart

```bash
# audit an exported asset tree
baysoz-grafanadrift ./grafana-assets

# machine-readable / code scanning
baysoz-grafanadrift ./grafana-assets --format sarif --output grafana.sarif

# gate only on errors, ignoring a noisy rule
baysoz-grafanadrift ./grafana-assets --fail-on error --ignore GDR014

# inspect the catalog
baysoz-grafanadrift --list-rules
```

### `--version`

```text
$ baysoz-grafanadrift --version
baysoz-grafanadrift 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
```

### `--help`

```text
usage: baysoz-grafanadrift [-h] [--format {text,json,sarif}] [--output FILE]
                           [--fail-on {error,warning,note,never}] [--rule ID]
                           [--ignore ID] [--list-rules] [--version]
                           [path]

Offline Grafana observability-asset drift and reference-integrity oracle. Baysöz Labs <baysozlabs@proton.me>

positional arguments:
  path                  JSON file or directory of Grafana assets to audit
                        (default: .)

options:
  -h, --help            show this help message and exit
  --format {text,json,sarif}
                        report format (default: text)
  --output FILE         write the report to FILE instead of stdout
  --fail-on {error,warning,note,never}
                        minimum severity that yields exit code 1 (default:
                        error)
  --rule ID             only evaluate this rule ID (repeatable)
  --ignore ID           suppress this rule ID (repeatable)
  --list-rules          print the rule catalog and exit
  --version             print version and attribution, then exit

Example: baysoz-grafanadrift ./grafana-assets --format sarif --fail-on warning
Maintained by Baysöz Labs <baysozlabs@proton.me>.
```

### Real output

The repository ships a deliberately broken fixture tree under
[`examples/fixtures/`](examples/fixtures). Running the built CLI against it:

```text
$ baysoz-grafanadrift examples/fixtures --fail-on error
baysoz-grafanadrift 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
assets: 3 datasources, 2 folders, 2 dashboards, 2 alert rules, 3 contact points, 1 library panels, 2 notification receivers
result: FAIL — 23 finding(s): 9 error(s), 13 warning(s), 1 note(s)

ERROR GDR001 [API Overview] examples/fixtures/dashboards/api-overview.json
  Dashboard 'API Overview' references unresolved datasource 'prom-retired'.
  rule: Panel datasource reference unresolved
  evidence: prom-retired

ERROR GDR002 [prom-main] examples/fixtures/datasources.json
  Datasource UID 'prom-main' is declared 2 times.
  rule: Duplicate datasource UID
  evidence: prom-main

WARNING GDR003 [datasources] examples/fixtures/datasources.json
  2 datasources are marked default (expected at most one): Loki, Prometheus.
  rule: Multiple default datasources
  evidence: Loki, Prometheus

WARNING GDR004 [API Overview] examples/fixtures/dashboards/api-overview.json
  Dashboard 'API Overview' variable 'datasource' references unresolved datasource 'prom-retired'.
  rule: Dashboard variable datasource unresolved
  evidence: datasource:prom-retired

WARNING GDR005 [API Overview] examples/fixtures/dashboards/api-overview.json
  Dashboard 'API Overview' declares variable 'env' 2 times.
  rule: Duplicate dashboard variable name
  evidence: env

WARNING GDR006 [API Overview] examples/fixtures/dashboards/api-overview.json
  Dashboard 'API Overview' panel 'Errors' references undefined variable '$job'.
  rule: Undefined variable referenced by panel
  evidence: $job

WARNING GDR007 [API Overview] examples/fixtures/dashboards/api-overview.json
  Dashboard 'API Overview' variable 'zone' references undefined variable '$region'.
  rule: Undefined variable referenced by dashboard variable
  evidence: zone:$region

ERROR GDR008 [API 5xx burn] examples/fixtures/alert-rules.json
  Alert rule 'API 5xx burn' condition 'D' has no matching query refId (available: A, B).
  rule: Alert rule condition references missing query
  evidence: D

ERROR GDR009 [API latency burn] examples/fixtures/alert-rules.json
  Alert rule 'API latency burn' query references unresolved datasource 'prom-retired'.
  rule: Alert rule query datasource unresolved
  evidence: prom-retired

WARNING GDR010 [API latency burn] examples/fixtures/alert-rules.json
  Alert rule 'API latency burn' lives in unresolved folder 'missing-folder'.
  rule: Alert rule folder unresolved
  evidence: missing-folder

WARNING GDR011 [API latency burn] examples/fixtures/alert-rules.json
  Alert rule 'API latency burn' has invalid execErrState 'Nope'.
  rule: Invalid alert rule state value
  evidence: execErrState=Nope

WARNING GDR011 [API latency burn] examples/fixtures/alert-rules.json
  Alert rule 'API latency burn' has invalid noDataState 'Broken'.
  rule: Invalid alert rule state value
  evidence: noDataState=Broken

WARNING GDR012 [pager] examples/fixtures/contact-points.json
  Contact point name 'pager' is declared 2 times.
  rule: Duplicate contact point name
  evidence: pager

ERROR GDR013 [API latency burn] examples/fixtures/alert-rules.json
  Alert rule 'API latency burn' routes to 'ghost', which has no contact point.
  rule: Notification receiver unresolved
  evidence: ghost

ERROR GDR013 [notification-policy] examples/fixtures/notification-policy.json
  Notification policy routes to 'ghost', which has no contact point.
  rule: Notification receiver unresolved
  evidence: ghost

NOTE GDR014 [orphan-slack] examples/fixtures/contact-points.json
  Contact point 'orphan-slack' is not referenced by any notification policy or rule.
  rule: Orphaned contact point
  evidence: orphan-slack

WARNING GDR015 [API Overview (copied)] examples/fixtures/dashboards/api-overview-copy.json
  Dashboard 'API Overview (copied)' embeds unresolved library panel 'Missing library panel' (lib-ghost).
  rule: Library panel reference unresolved
  evidence: lib-ghost

WARNING GDR016 [API Overview] examples/fixtures/dashboards/api-overview.json
  Dashboard 'API Overview' pins library panel 'Latency' v2 but inventory provides v5.
  rule: Library panel version drift
  evidence: lib-latency:2->5

ERROR GDR017 [api-overview] examples/fixtures/dashboards/api-overview-copy.json
  Dashboard UID 'api-overview' is declared 2 times (Git Sync/provisioning collision).
  rule: Duplicate dashboard UID
  evidence: api-overview

ERROR GDR018 [orphan-slack] examples/fixtures/contact-points.json
  Contact point 'orphan-slack' commits plaintext secret fields: token.
  rule: Plaintext secret in committed asset
  evidence: token

ERROR GDR018 [Loki] examples/fixtures/datasources.json
  Datasource 'Loki' commits plaintext secret fields: basicAuthPassword.
  rule: Plaintext secret in committed asset
  evidence: basicAuthPassword

WARNING GDR019 [API Overview] examples/fixtures/dashboards/api-overview.json
  Dashboard 'API Overview' mixed panel 'Errors' has a target without an explicit datasource.
  rule: Mixed-datasource target missing explicit datasource
  evidence: Errors

WARNING GDR020 [API Overview (copied)] examples/fixtures/dashboards/api-overview-copy.json
  Dashboard 'API Overview (copied)' references unresolved folder 'missing-folder'.
  rule: Dashboard folder unresolved
  evidence: missing-folder
```

Exit code is `1` because at least one error met `--fail-on error`. Secret
**values** never appear in output — only the offending key names.

## Rule catalog

| ID | Severity | Detects |
| -- | -------- | ------- |
| `GDR000` | error | Unparseable asset JSON |
| `GDR001` | error | Panel/target references an unresolved datasource |
| `GDR002` | error | Duplicate datasource UID |
| `GDR003` | warning | Multiple default datasources |
| `GDR004` | warning | Template variable references an unresolved datasource |
| `GDR005` | warning | Duplicate dashboard variable name |
| `GDR006` | warning | Panel query interpolates an undefined variable |
| `GDR007` | warning | Chained variable references an undefined variable |
| `GDR008` | error | Alert condition names a missing query `refId` |
| `GDR009` | error | Alert query references an unresolved datasource |
| `GDR010` | warning | Alert rule references an unresolved folder |
| `GDR011` | warning | Invalid `noDataState` / `execErrState` |
| `GDR012` | warning | Duplicate contact point name |
| `GDR013` | error | Notification policy/rule routes to a missing receiver |
| `GDR014` | note | Orphaned contact point |
| `GDR015` | warning | Dashboard embeds an unresolved library panel |
| `GDR016` | warning | Library panel pinned at a stale version |
| `GDR017` | error | Duplicate dashboard UID (provisioning collision) |
| `GDR018` | error | Committed plaintext secret fields |
| `GDR019` | warning | Mixed-datasource target without an explicit datasource |
| `GDR020` | warning | Dashboard references an unresolved folder |

Run `baysoz-grafanadrift --list-rules` for the authoritative catalog.

## Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | No findings at or above `--fail-on` |
| `1` | At least one finding at or above `--fail-on` |
| `2` | Usage error, missing path, or report write failure |

## Output formats

- **text** — stable, human-readable, includes PASS/FAIL and attribution.
- **json** — `tool`, `version`, `attribution`, `summary` (status, totals, asset
  counts) and a deterministically ordered `findings` array.
- **sarif** — SARIF 2.1.0 with the full rule catalog, stable `ruleIndex`
  mapping and attribution in tool/run properties.

```bash
baysoz-grafanadrift ./assets --format json  > report.json
baysoz-grafanadrift ./assets --format sarif --output report.sarif
```

## CI integration

```yaml
name: grafana-drift
on: [pull_request]
jobs:
  drift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
      - run: uv tool install baysoz-grafanadrift
      - run: baysoz-grafanadrift ./grafana-assets --format sarif --output grafana.sarif --fail-on warning
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: grafana.sarif
```

## Architecture

```
files/dir (*.json)
      │
┌─────▼─────┐
│  loader   │  deterministic discovery + UTF-8/JSON parsing
└─────┬─────┘
      │ Document[]
┌─────▼─────┐
│ inventory │  structural classification + asset-graph extraction
└─────┬─────┘
      │ Inventory
┌─────▼─────┐
│  rules    │  21 deterministic rules (GDR000–GDR020)
└─────┬─────┘
      │ Finding[]
┌─────▼─────┐
│  report   │  text | json | sarif 2.1.0
└─────┬─────┘
      │
  stdout / --output
```

Classification is **structural**, not filename-based, so API exports,
provisioning files and Git Sync files all work. Cross-asset rules are gated on
inventory completeness, so a partial export cannot invent false positives.
Details: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Design principles

1. **Offline & deterministic** — no network, no Grafana server, no LLM. Repeated
   runs on identical input are byte-identical.
2. **Zero runtime dependencies** — Python 3.13 standard library only.
3. **False-positive control** — a reference is only reported unresolved when the
   relevant asset class was actually loaded.
4. **Secret-safe** — only key names are reported, never values.
5. **CI-native** — stable rule IDs, severity thresholds, filters, SARIF.
6. **No stubs** — every advertised rule and every reported finding is backed by
   a test in `tests/`.

## Quality gates

```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

All four gates are green for `1.0.0` (63 tests; Ruff and Semgrep zero findings).

## Non-goals

- Calling the Grafana HTTP API or Grafana Cloud.
- Rendering dashboards or evaluating PromQL/LogQL.
- Replacing Grafana's migration tooling.
- Repository-wide secret scanning or SBOM generation.

## Security

See [`SECURITY.md`](SECURITY.md). Report vulnerabilities privately to
**baysozlabs@proton.me**.

## License

MIT © 2026 **Baysöz Labs <baysozlabs@proton.me>**. See [`LICENSE`](LICENSE).

---

Built and maintained by **Baysöz Labs** — `baysozlabs@proton.me` —
<https://github.com/yazilimbaysoz-svg>.
