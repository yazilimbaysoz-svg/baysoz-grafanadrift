# Architecture — baysoz-grafanadrift

**Baysöz Labs <baysozlabs@proton.me>**

## 1. Overview

`baysoz-grafanadrift` is a pure-function pipeline:
**discover → parse → classify → index → evaluate → render**.

```
        files/dir (*.json)
              │
        ┌─────▼─────┐
        │  loader   │  loader.py      deterministic discovery + JSON parse
        └─────┬─────┘
              │ Document[]
        ┌─────▼─────┐
        │ inventory │  inventory.py   structural classification + extraction
        └─────┬─────┘
              │ Inventory
        ┌─────▼─────┐
        │  rules    │  rules.py       21 deterministic rules (GDR000–GDR020)
        └─────┬─────┘
              │ Finding[]
        ┌─────▼─────┐
        │  report   │  report.py / sarif.py   text | json | sarif 2.1.0
        └─────┬─────┘
              │
            stdout / --output
```

Everything is in-memory and side-effect free except reading input files and
(when requested) writing one report file. There is no network, no database and
no subprocess.

## 2. Modules

| Module | Responsibility |
| ------ | -------------- |
| `version.py` | Single source of truth for version, tool name, attribution |
| `model.py` | Typed dataclasses: `Document`, `Finding`, `Report`, `Inventory`, asset records |
| `loader.py` | Stable file discovery, UTF-8/JSON parsing, deterministic parse errors |
| `inventory.py` | Content-based classification, panel/variable traversal, datasource-ref normalization, secret-key scanning |
| `rules.py` | Rule catalog, severity/IDs, evaluation engine |
| `engine.py` | Orchestration + rule filtering (`--rule`/`--ignore`) |
| `report.py` | Text and JSON renderers, severity threshold mapping |
| `sarif.py` | SARIF 2.1.0 renderer |
| `cli.py` | Argument parsing, exit codes, output routing |

Dependency direction is strictly downward: `cli → engine → {inventory, rules} →
model`, with `report`/`sarif` consuming `Report` and the rule catalog. There are
no cycles.

## 3. Classification (no filename guessing)

Asset kind is inferred from structure so that API exports, provisioning files and
Git Sync files all work regardless of name:

- **dashboard wrapper**: `{"dashboard": {...}, "meta": {...}}`
- **dashboard**: contains `panels` or `templating`, or `title`+`uid` plus a
  dashboard-only marker (`schemaVersion`/`timezone`/`refresh`)
- **datasource**: `type`+`name` plus `uid`/`access`/`url`
- **contact point**: `type`+`name` plus `settings`/`disableResolveMessage`
- **alert rule**: `condition`+`data`
- **library panel**: `model`+`version` plus `name`/`uid`
- **notification policy**: `receiver` plus `routes`/`group_by`
- **folder**: `title`+`uid` fallback
- **library elements wrapper**: `{"result": {"elements": [...]}}`

Arrays are ingested element-by-element, so a single `export.json` may contain a
mixed list. Unrecognised objects are counted (`unclassified_documents`) but are
never turned into findings — that would be a hallucination.

## 4. Completeness gating (false-positive control)

Cross-asset rules only run when the referenced asset class is present in the
inventory. For example:

- `GDR001` (panel datasource unresolved) runs only if at least one datasource
  was loaded.
- `GDR010`/`GDR020` (folder unresolved) run only if at least one folder was
  loaded.
- `GDR013`/`GDR014` (receiver reachability) run only if contact points were
  loaded.
- `GDR015`/`GDR016` (library panels) run only if library panels were loaded.

An audit over a *partial* export therefore cannot invent "missing" targets. This
is a deliberate design choice: a false positive in a CI gate destroys trust.

Rules that are self-contained — duplicate UIDs, duplicate variable names,
invalid states, condition/refId mismatch, committed secrets — always run.

## 5. Datasource resolution semantics

A reference is normalized to a `DatasourceRef` with a `kind`:

- `kind="uid"`: a dict with an explicit UID. Resolution is **strict** — the UID
  must match an inventory UID or name. The `type` field is not used as a
  fallback, because an explicit UID that vanishes is exactly the drift we want
  to catch.
- `kind="type"`: a dict with only a `type` (e.g. `{"type": "prometheus"}`).
  Resolves if any datasource of that type exists.
- `kind="string"`: a bare string. Resolves by UID or by name.
- Sentinel/placeholder values (`default`, `grafana`, `__expr__`, `-- Mixed --`,
  `-- Dashboard --`, `-- Grafana --`, `${DS_*}`) are ignored.

## 6. Determinism

- File discovery is sorted by POSIX path.
- Findings are sorted by `(rule_id, path, asset, message, evidence)`.
- JSON keys are emitted in a fixed insertion order; SARIF rule indices come from
  the sorted rule catalog.
- No timestamps, random IDs, wall-clock data or environment-dependent values
  appear in reports. Repeated runs on identical inputs are byte-identical.

## 7. Output contracts

### Text

Human-readable, stable, includes attribution, asset summary, PASS/FAIL and one
block per finding with rule title and evidence.

### JSON

```json
{
  "tool": "baysoz-grafanadrift",
  "version": "1.0.0",
  "attribution": "Baysöz Labs <baysozlabs@proton.me>",
  "summary": {"status": "fail", "total": 2, "by_severity": {...}, "assets": {...}},
  "findings": [{"rule": "GDR001", "severity": "error", "title": "...", "message": "...", "path": "...", "asset": "...", "evidence": "..."}]
}
```

### SARIF 2.1.0

Standard `runs[0].tool.driver.rules` plus `results`; every result's
`ruleIndex` points at the matching rule descriptor. Attribution is embedded in
both tool and run `properties`. Locations use the asset file URI.

## 8. Security design

- Reports never contain secret values: `scan_secret_keys` returns only key
  names, and `Finding.evidence` receives only the joined key names.
- No network or subprocess calls anywhere in the package.
- Input reading is constrained to `*.json` under the user-supplied path.
- Parse failures are findings (`GDR000`), not crashes.

## 9. Extension points

To add a rule:

1. Add a `RuleMeta` entry to `RULE_CATALOG` (choose the next `GDRnnn`).
2. Implement a `_rule_*` function returning `Finding` objects via `_emit`.
3. Call it from `run_rules` and add a test asserting presence/absence and
   completeness gating.
4. Update `README.md`, `docs/ARCHITECTURE.md` and `CHANGELOG.md`.

## 10. Quality gates

```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

All four gates must be green before release.
