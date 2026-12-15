# Agencies and many sites

The free plugin includes what an agency needs to monitor client sites from
outside. It does **not** include a central multi-site dashboard: that is a
separate product (planned as an Agency add-on or service) and does not exist
yet.

## The status endpoint

`GET /wp-json/nsolsm/v1/status` returns a compact, versioned snapshot meant
for machines. Authenticate with an application password of a user who has
`nsolsm_view` (by default, an administrator):

```bash
curl -u 'monitor-user:xxxx xxxx xxxx xxxx xxxx xxxx' https://client.example/wp-json/nsolsm/v1/status
```

Tips:

- Create a dedicated user for monitoring and give that user its own
  application password, so you can revoke it without affecting anyone else.
  Use `nsolsm_capability_map` if you want that user to have read-only
  access without being an administrator.
- Application passwords need HTTPS (WordPress turns them off on plain HTTP
  unless the site is in a local environment).
- The endpoint is limited to 60 requests per minute per user. Polling every
  15 minutes is plenty: the data changes only when scans and checks run.

### Response

```json
{
  "schema": 1,
  "generated_at": "2026-12-03T06:25:36+00:00",
  "site": { "url": "https://client.example/", "name": "Client", "wordpress": "6.9", "php": "8.3", "multisite": false },
  "plugin": { "version": "1.0.0", "edition": "free" },
  "health": { "level": "attention", "passed": 12, "evaluated": 14, "failed": [ { "id": "admin_two_factor", "severity": "high" } ] },
  "malware": { "last_scan": "…", "scan_active": false, "open": { "known_malware": 0, "suspicious_strong": 0, "suspicious_weak": 0, "integrity_mismatch": 0, "unknown_file": 0, "informational": 0 } },
  "integrity": { "baseline": true, "last_check": "…", "unresolved": { "total": 3, "by_risk": { "info": 0, "low": 3, "medium": 0, "high": 0, "critical": 0 } } },
  "vulnerabilities": { "open": { "critical": 0, "high": 0, "medium": 0, "low": 0, "unrated": 0 }, "updates": 0, "closed_plugins": 0, "plugin_database": false, "data_updated": "…" },
  "logins_24h": { "success": 12, "failed": 15, "lockouts": 2 },
  "quarantine": { "files": 0 },
  "hardening": { "checked_at": "…", "counts": { "fail": 0, "warning": 2, "info": 1, "unknown": 0, "pass": 14 } },
  "alerts": { "unread_critical": 0, "unread_high": 0 }
}
```

- Dates are ISO 8601 in UTC, or `null` when something has never run.
- `health.level` is `good`, `incomplete`, `attention` or `critical`. Failed rule
  ids are explained in [health-rules.md](health-rules.md).
- The snapshot contains counts only: no user names, IP addresses, file paths
  or settings. Open the site's admin for detail.
- `schema` increases if a field is removed or changes meaning. New fields may
  be added without a schema change, so ignore fields you do not know.

`wp nsolsm health --format=json` prints the same snapshot, which is handy
over SSH.

## Client reports

**Reports** (or `wp nsolsm report`) creates a self-contained HTML report for
a period of up to a year: health, malware, vulnerabilities, file changes,
logins, quarantine, hardening and notable events. Print it to PDF from the
browser. You can set "Prepared for" and "Prepared by" and add notes.

Reports are built only from what NSOL Security Monitor recorded. Each report ends with an
"About this report" section that says so. White-label branding (logo, colour,
footer) is available to add-ons through the `nsolsm_report_branding` filter.

## Multisite

NSOL Security Monitor is network-activated. Settings, scans and logs are network-wide, and
only network administrators (`manage_network_options`) can use it. The status
endpoint reports the whole network; call it on the main site.

## Architecture for a central dashboard

A central dashboard (not part of this plugin) would:

1. store, for each client site, its URL and an application password,
   encrypted;
2. poll `/status` on a schedule and keep the history;
3. alert when `health.level` worsens or a failed rule appears;
4. link to the client's NSOL Security Monitor screens for detail.

The plugin never phones home, so nothing is sent unless you build or connect
such a dashboard.
