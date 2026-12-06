# Changelog

All notable changes to `baysoz-grafanadrift` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project adheres to [Semantic Versioning](https://semver.org/).

Maintained by **Baysöz Labs <baysozlabs@proton.me>**.

## [1.0.0] - 2026-12-06

### Added

- Offline Grafana observability-asset drift oracle with 21 deterministic rules
  (`GDR000`–`GDR020`).
- Structural classification of dashboards, datasources, folders, alert rules,
  contact points, notification policies and library panels, independent of
  file naming.
- Reference-integrity analysis for datasource UIDs/names, template variables,
  alert-rule `refId` conditions, folders, library panels and notification
  receivers.
- Inventory-completeness gating so partial exports never produce false
  positives on absent asset classes.
- Committed-secret detection (`GDR018`) that reports key names only and never
  leaks values.
- Deterministic `text`, `json` and `SARIF 2.1.0` reporters.
- CLI with `--format`, `--fail-on`, `--rule`, `--ignore`, `--output`,
  `--list-rules` and `--version`.
- Zero runtime dependencies; Python 3.13+.
- Test suite covering every rule, the loader, both machine formats, the CLI and
  adversarial malformed inputs.
- GitHub Actions CI running tests, Ruff (`E,F,W,S,B`) and Semgrep (`p/default`).

### Security

- Reports never include secret values; only key names are surfaced.

[1.0.0]: https://github.com/yazilimbaysoz-svg/baysoz-grafanadrift/releases/tag/v1.0.0
