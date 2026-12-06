# Example fixtures — deliberately drifted Grafana assets

**Baysöz Labs <baysozlabs@proton.me>**

This directory contains a synthetic Grafana asset tree used by the README and by
manual smoke tests. It is **intentionally broken** to exercise every rule in the
catalog (`GDR000`–`GDR020`). All credential-looking values are fake placeholders;
no real secret is present.

Layout:

- `datasources.json` — datasources with a duplicate UID, two defaults and a
  committed `secureJsonData` key.
- `folders.json` — two valid folders.
- `dashboards/` — two dashboards sharing a UID, with unresolved datasource
  references, duplicate/undefined variables, a mixed-datasource target and a
  stale library-panel reference.
- `alert-rules.json` — unified alerting rules with a bad `refId` condition,
  unresolved folder/datasource/receiver and invalid states.
- `contact-points.json` — duplicate names, an orphan and a committed token.
- `notification-policy.json` — a route to an unknown receiver.
- `library-panels.json` — a library panel at a newer version than the dashboard
  pins.

Run it with:

```bash
baysoz-grafanadrift examples/fixtures --fail-on error
```

Maintained by **Baysöz Labs <baysozlabs@proton.me>**.
