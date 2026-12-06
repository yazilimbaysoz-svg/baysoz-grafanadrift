# Security Policy

**Baysöz Labs** — `baysozlabs@proton.me`

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |

## Reporting a vulnerability

Please report security issues privately to **baysozlabs@proton.me**. Do not open
a public issue for a suspected vulnerability. Include:

- the affected version (`baysoz-grafanadrift --version`),
- a minimal asset or command that reproduces the issue,
- the impact you believe is possible.

You will receive an acknowledgement and a coordinated disclosure timeline.
Please allow reasonable time for a fix before public disclosure.

## Threat model

`baysoz-grafanadrift` is an **offline, read-only** static analyzer. It:

- never opens a network socket, never calls the Grafana API, and never invokes
  a shell;
- reads only JSON files under the path you pass on the command line;
- has **zero runtime dependencies**;
- never emits secret *values* into any report. When a committed credential is
  detected (rule `GDR018`), only the offending **key names** are reported.

The primary security concern for users is therefore the confidentiality of the
input assets. Treat any directory of Grafana exports as potentially sensitive:
if a report is uploaded to CI, the **asset paths, titles, UIDs and evidence
strings** become visible to anyone who can read the CI logs or SARIF artifact.

## Hardening recommendations

- Run the tool on a checkout of your Git Sync / dashboards-as-code repository,
  not on a live production export containing `secureJsonData`.
- Upload SARIF with `--format sarif` and scope artifact retention to trusted
  reviewers.
- Rotate any credential that `GDR018` reports. Removing the key from Git does
  not invalidate a leaked secret.
- Pin the package version in CI and verify provenance of the released wheel.

## Scope

Out of scope: vulnerabilities in Grafana itself, in the assets being audited,
or in third-party CI runners. This tool reports on configuration; it does not
execute Grafana code.
