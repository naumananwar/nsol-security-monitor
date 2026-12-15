# WP-CLI reference

All commands live under `wp nsolsm`. Run `wp help nsolsm <command>` for the
options of each one. The CLI works without a browser, so it is the way back in
when you are locked out.

## General

| Command | Does |
| --- | --- |
| `wp nsolsm status` | plugin status and environment diagnostics |
| `wp nsolsm health [--format=json]` | security health rules as a table, or the full status snapshot as JSON |
| `wp nsolsm migrate` | run pending database migrations |
| `wp nsolsm maintenance` | run daily maintenance (log retention) now |
| `wp nsolsm report [--days=<n>] [--from=<date>] [--to=<date>] [--sections=<list>] [--prepared-for=<text>] [--prepared-by=<text>] [--format=html\|json]` | create a security report (standard output; redirect to save it) |

## Malware scanner

| Command | Does |
| --- | --- |
| `wp nsolsm scan [--type=<type>] [--paths=<paths>]` | run a scan in this process (quick, full, core, plugins, themes, uploads, custom or targeted) and print the result |
| `wp nsolsm scan-cancel` | cancel the running scan |
| `wp nsolsm findings` | list findings |

## File integrity

| Command | Does |
| --- | --- |
| `wp nsolsm integrity check` | run an integrity check in the foreground |
| `wp nsolsm integrity changes` | list file changes |
| `wp nsolsm integrity trust` | mark changes as trusted (accept them into the baseline) |
| `wp nsolsm integrity baseline` | rebuild the baseline from the current files |

## Login security

| Command | Does |
| --- | --- |
| `wp nsolsm login status` | login protection status |
| `wp nsolsm login lockouts` | list lockouts |
| `wp nsolsm login unlock` | release lockouts (including your own) |
| `wp nsolsm login attempts` | failed logins grouped by address |
| `wp nsolsm login block` | block an address from logging in |
| `wp nsolsm 2fa status <user>` | a user's two-factor status |
| `wp nsolsm 2fa reset <user>` | turn off two-factor for a user (lost phone) |

## Vulnerabilities

| Command | Does |
| --- | --- |
| `wp nsolsm vuln status` | data sources, freshness and open findings |
| `wp nsolsm vuln check` | run a vulnerability check now |
| `wp nsolsm vuln list` | list findings |
| `wp nsolsm vuln ignore` | ignore a finding (or reopen it with `--reopen`) |
| `wp nsolsm vuln wordfence-key` | set or remove your Wordfence Intelligence API key (prompted, never echoed) |

## Quarantine

| Command | Does |
| --- | --- |
| `wp nsolsm quarantine add <path>` | quarantine a file |
| `wp nsolsm quarantine list` / `show <code>` | list quarantined files / show one with its history |
| `wp nsolsm quarantine restore <code>` | restore a file to its original location |
| `wp nsolsm quarantine verify [<code>]` | verify quarantined copies |
| `wp nsolsm quarantine delete <code>` | permanently delete a quarantined copy (cannot be undone) |
| `wp nsolsm quarantine vault` | where the quarantine folder is and how it is protected |

## Activity log and notifications

| Command | Does |
| --- | --- |
| `wp nsolsm events [--actor=<user>] [--ip=<ip>] [--from=<date>] …` | list recent security events |
| `wp nsolsm events-export` | export events as CSV or JSON |
| `wp nsolsm notify list` | recent notifications and their delivery state |
| `wp nsolsm notify test` | send a test notification over one channel |
| `wp nsolsm notify deliver` | deliver waiting notifications now |
| `wp nsolsm notify mark-read` | mark all notifications as read |

## Hardening

| Command | Does |
| --- | --- |
| `wp nsolsm hardening check` | run the hardening checks |
| `wp nsolsm hardening policy` | turn an opt-in measure on or off |
| `wp nsolsm hardening rule` | add or remove a server (.htaccess) rule |

## Emergency restore

If a quarantine breaks the site and you cannot reach the admin, add
`define( 'NSOLSM_RESTORE', 'last' );` (or a quarantine code such as `'Q-1A2B3C4D'`) to `wp-config.php`, load any page, then
remove the line. See the FAQ in `readme.txt`.
