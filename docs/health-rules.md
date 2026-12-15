# Security health rules

The dashboard shows a security health status instead of a score. A number
would suggest a precision that does not exist: the checks are not equally
important, and a site that passes all of them can still be attacked.

The status comes from the fixed rules below (`src/Dashboard/Health.php`). Each
rule is in one of three states:

- **pass**: the check ran and found nothing to act on;
- **fail**: the check ran and found something to act on;
- **unknown**: the check has not run yet, so nothing is claimed.

## How the status is chosen

| Status | When |
| --- | --- |
| Action required (`critical`) | at least one **critical** rule fails |
| Needs attention (`attention`) | no critical failure, but at least one **high** or **medium** rule fails |
| Not fully checked yet (`incomplete`) | no failures, but at least one rule is unknown |
| No problems found by these checks (`good`) | every evaluated rule passes and none is unknown |

**Low** rules are recommendations. They are listed, but they never change the
status. `good` means "these rules passed", not "this site is safe".

The dashboard lists up to six recommended steps: the rules that failed or are
unknown and have an action, ordered by severity.

## The rules

| Id | Severity | Fails when | Unknown when |
| --- | --- | --- | --- |
| `known_malware` | critical | an open finding matches a known malware signature | no quick or full scan has completed |
| `critical_vulnerabilities` | critical | an open vulnerability is rated critical | no vulnerability check has completed |
| `core_files` | high | a WordPress core file differs from the WordPress.org checksum | no scan has verified core files |
| `suspicious_code` | high | an open finding is "strongly suspicious" | no quick or full scan has completed |
| `high_vulnerabilities` | high | an open vulnerability is rated high | no vulnerability check has completed |
| `risky_file_changes` | high | an unreviewed file change is rated high or critical risk | no file baseline exists |
| `admin_two_factor` | high | an administrator has not turned on two-factor authentication | never |
| `login_limits` | high | failed login limits are off, or login safe mode is active | never |
| `recent_scan` | medium | the last quick or full scan is older than 8 days, or none has run | never |
| `integrity_monitoring` | medium | no baseline, or the last integrity check is older than 3 days | never |
| `vulnerability_data` | medium | daily checks are off, none has completed, or the data is older than 3 days | never |
| `updates` | medium | a core, plugin or theme update is available | no vulnerability check has completed |
| `closed_plugins` | medium | an installed plugin is closed on WordPress.org | no vulnerability check has completed |
| `hardening` | medium | a hardening check reports "needs attention" | the hardening checks have not run |
| `plugin_vulnerability_data` | low | no plugin/theme vulnerability database is connected (Wordfence Intelligence key) | never |
| `hardening_recommendations` | low | a hardening check reports "recommended" | the hardening checks have not run |

The ages (8 days, 3 days) are constants in `Health` (`SCAN_MAX_AGE`,
`INTEGRITY_MAX_AGE`). The pure function `Health::evaluate( $facts )` is unit
tested in `tests/unit/CommercialTest.php`.

## Where the same data appears

- `wp nsolsm health` prints the rules as a table.
- `GET /nsolsm/v1/dashboard` returns the rules in `health`.
- `GET /nsolsm/v1/status` returns the status and the ids of failed rules
  (see [agency.md](agency.md)).
