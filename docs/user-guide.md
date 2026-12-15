# User guide

## First steps

1. Activate NSOL Security Monitor (on multisite: **Network Activate**).
2. Open **NSOL Security Monitor → Dashboard**. A banner offers the setup wizard. You can
   start it or choose "Not now"; **Quick actions → Setup wizard** reopens it
   at any time.
3. The wizard has six steps:
   - **Welcome**: what NSOL Security Monitor does and does not do.
   - **Security check**: your WordPress and PHP versions, the plugins and
     themes installed, and a few configuration checks. Nothing is changed.
   - **Protection**: failed login limits, file integrity and malware scan
     schedules, daily vulnerability checks and email alerts. The current values
     are shown; keep or change them.
   - **File baseline**: records a fingerprint of every file so later changes
     can be detected. If a baseline already exists it is kept.
   - **First scan**: runs a quick malware scan with live progress. Scans started
     here never quarantine files automatically, even when automatic quarantine
     is on.
   - **Done**: a summary and the next recommended steps.

Nothing in the wizard deletes or moves files, and every setting can be
changed later under **Settings**.

## The dashboard

- **Security health** shows one of four statuses ("No problems found by these
  checks", "Not fully checked yet", "Needs attention", "Action required") worked out from published rules. Open "How this
  is determined" to see every rule and its result. See
  [health-rules.md](health-rules.md).
- **Recommended next steps** lists up to six things to do, most important first,
  each with a button that opens the right screen.
- **Quick actions** start a quick or full scan or a vulnerability check, or
  open the activity log, quarantine, login security, reports and the setup
  wizard.
- The panel beside the status shows the last malware scan, the version and
  date of the bundled malware signatures, and when vulnerability data was last
  updated.

## Screens

| Screen | What it is for |
| --- | --- |
| Malware Scanner | run scans, review findings, mark false positives, quarantine |
| File Integrity | changes since the baseline, with a side-by-side comparison for text files |
| Login Security | failed login limits, lockouts, two-factor status per user |
| Vulnerabilities | known vulnerabilities in core, plugins and themes, available updates, closed plugins |
| Quarantine | quarantined files, restore, compare with the official copy, verify |
| Activity Log | security events with filters and CSV/JSON export |
| Reports | HTML security reports for a period (print to PDF) |
| Notifications | alert history and delivery state; email, Slack and webhook channels |
| Hardening | a checklist of optional, reversible measures |
| Settings | everything configurable |
| Diagnostics | environment checks, background job status, add-ons |

## Your own two-factor authentication

Open your profile (**Users → Profile**) and find the Two-factor
authentication section. Scan the QR code with an authenticator app, confirm a
code and store the backup codes somewhere safe.

## If something goes wrong

- **Locked out after failed logins**: wait for the lockout to expire, or run
  `wp nsolsm login unlock`.
- **Lost your phone**: use a backup code, or ask another administrator, or run
  `wp nsolsm 2fa reset <user>`.
- **A quarantine broke the site**: restore it from the Quarantine screen, or
  use the `NSOLSM_RESTORE` constant described in the FAQ.
- **Scans do not progress**: check **Diagnostics**. Some hosts block loopback
  requests; `wp nsolsm scan` runs in the foreground instead.

## What NSOL Security Monitor cannot do

It finds known malware, suspicious code and unexpected changes; it does not
guarantee that a site is clean. It is not a firewall and does not block
attacks at the server. Keep backups and update regularly. The full list is in
the FAQ of `readme.txt`.
