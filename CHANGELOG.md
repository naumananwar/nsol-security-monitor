# Changelog

## 1.0.0 — Phase 11: Security audit and release

### WordPress.org review fixes

- No background work after activation: scheduled integrity checks, scans, vulnerability checks and the daily hardening check (and with them every request to WordPress.org or to the site itself) start only after the setup wizard is completed or settings are saved (`SetupState::automatic_allowed()`, filter `nsolsm_automatic_allowed`).
- Boot moved from `plugins_loaded` to `init` (priority 0) so translations are not loaded too early.
- All file locations come from `Core\Paths` (core folder, home root, content, plugins, must-use plugins, every theme root, uploads, wp-config.php location, URL mapping). Full scans and custom/targeted scan paths cover folders configured outside the WordPress folder; sensitive-file checks include the home root of subdirectory installs; debug log URLs are mapped with `content_url()`/`plugins_url()`/upload URLs and reported as unknown when no URL can be determined.
- Hardening probes stop after the first request to the site that gets no answer; job loopbacks pause for a day when a non-blocking request blocks.

### WordPress.org review changes
- Credentials: stored and displayed file copies (wp-config.php and others) are now redacted with PHP's tokenizer and fail closed. Every literal assigned to a secret-looking name is removed whatever the expression (`getenv()` with a fallback, `$_ENV[...] ?? '...'`, concatenation, numbers, heredoc, `const`, array elements, `putenv('NAME=value')`); JSON, YAML, XML, .env and .ini lines are covered too.
- Request input: `PHP_AUTH_USER` goes through `sanitize_user()`, user agents, the challenge cookie, `REQUEST_METHOD` and proxy headers through `sanitize_text_field()`; export and report handlers sanitize every value with `map_deep()`.
- Data location: the quarantine folder is now `wp-content/uploads/nsol-security-monitor/quarantine-{random}/` (protected; `NSOLSM_VAULT_DIR` still overrides). Uploads paths come only from `wp_upload_dir()`; when it reports an error, uploads checks are skipped instead of guessing `wp-content/uploads`.
- Removed "Replace with official copy" (REST, WP-CLI and UI): the plugin no longer writes downloaded code into WordPress or plugin folders. The comparison with the official file remains, with directions to re-install WordPress or the plugin.
- Removed file output from WP-CLI (`report --file`, `events-export --file`, `quarantine export`): output goes to standard output only.
- Hardening: the "PHP in uploads" check no longer writes a test PHP file; it passes when the plugin's rule is in place and is otherwise reported as not tested. Removing a server rule block no longer joins the lines around it.
- The "serious alerts" admin notice is shown only on the Dashboard and can be dismissed.

### Security audit and penetration testing (tru-swirl.local, WP 7.1.5, PHP 8.5)
- Code review of every REST controller, AJAX/admin-post handler, file operation (quarantine, vault, restore, official replacement, server rules), the login guard and two-factor flow, SQL (all `$wpdb->prepare` with `%i`), output escaping and the uninstaller. No critical or high vulnerabilities found.
- 67 REST routes swept: anonymous → 401 everywhere, subscriber (with an application password) → 403 everywhere, administrator → expected results. Arguments that fail the route schema are rejected with 400. Informational: WordPress validates arguments before `permission_callback`, so an unauthenticated request with an invalid argument gets 400 instead of 401; no data is exposed.
- Loopback endpoints (scan ticks, vulnerability checks, notification delivery) refuse requests without a valid job token with 403. Login: lockout after 5 failures, generic errors, XML-RPC refused, application passwords also blocked while an address is locked out, script tags in user agents stored and shown escaped.

### Fixed
- `ServerRules::applied()` called `extract_from_markers()` without loading `wp-admin/includes/misc.php`, so the daily hardening check (cron) and `POST /hardening/check` failed with a fatal error outside wp-admin. WP-CLI loads that file itself, which hid the bug in earlier testing.
- WP-CLI option collisions: `wp nsolsm scan --path` was swallowed by WP-CLI's global `--path`, and `wp nsolsm events --user` by `--user`. Renamed to `--paths` and `--actor`; a unit test now rejects any option that WP-CLI reserves.
- Scanner memory: on sites already above 75% of `memory_limit`, `Budget` set its memory cap below current use, so every background tick stopped before doing any work and scans never progressed. The cap now leaves up to 90% of the limit (at least 32 MB above current use), every tick does at least one unit of work, and real (`memory_get_usage(true)`) usage is measured.
- Scanner memory: the PHP tokenizer can use ~50× a file's size, and a 1 MB signature window several times its size. Both are now skipped when they would not fit under 92% of the limit; the file is recorded as skipped with reason `low_memory` ("Not fully inspected: not enough free PHP memory"), never as clean. Verified with a 225 MB baseline under a 256M limit: no fatal error, 8 files reported as not fully inspected.
- Quarantine download: temporary decrypted files are deleted through a shutdown function as well, so an aborted download leaves nothing behind.
- Request input: `is_string()` guards before `sanitize_*()` on 10 `$_GET`/`$_POST` reads (an array in `token` produced a PHP warning in the notification loopback).

### Detection
- Validation corpus of 29 malicious samples (common web shells, droppers, obfuscation, SEO spam, image-embedded PHP, JS injection) and 10 benign look-alikes. Before this phase 23 of 28 were detected by content; four new signatures bring it to 29 of 29 (two only as weak suspicion: SEO cloaking, and eval of a base64-decoded variable):
  - NSM-PHP-0018 dangerous callback (`array_map`, `call_user_func`, …) fed with request input — known malware, 94.
  - NSM-PHP-0019 include of an escaped path or an image/icon file — strongly suspicious, 90.
  - NSM-PHP-0020 function name taken from request input and called — strongly suspicious, 90.
  - NSM-PHP-0021 search-engine cloaking (bot check followed by a remote fetch) — weak, 55.
- False positives: the 10 benign samples produce no content findings; a full scan of this site (26,959 files: WordPress core, WooCommerce and 30+ plugins) produces 0 findings; the new signatures match none of 25,790 real PHP files. Signature pack 2026.12.09.0618 (30 signatures, Ed25519-signed).

### Performance
- Front end (single site): NSOL Security Monitor database queries per page view 5 → 0. Settings are autoloaded (migration 9 sets autoload on existing `nsolsm_settings_*` rows and creates missing sections), and the DB version check uses the autoloaded option.
- Boot: 72 → 46 PHP files loaded, ~10 → ~7 ms. Scanner runner, quarantine vault, vulnerability providers and hardening checks are built only when used (lazy factories); log export and report handlers register only in wp-admin.
- Measured TTFB overhead with the plugin active: ~6–9 ms on this machine (for example 73.9 → 80.6 ms on a post).
- Full scan of ~27,000 files in background ticks: ~24 s.

### Recovery testing
- Quarantine → verify → restore through REST: identical SHA-256 and permissions after restore; a second restore is refused (409); subscribers get 403.
- `NSOLSM_RESTORE` in wp-config.php restored a quarantined file on the next page load (logged as "emergency").
- Official copy replacement of a modified core file: the WordPress.org file is put back (`wp core verify-checksums` passes) and the modified copy stays in quarantine and verifies; plain quarantine of a core file is blocked.
- Permanent delete requires `confirm`; `NSOLSM_SAFE_MODE` let the correct password log in while the address was locked out; `wp nsolsm login unlock --all` releases lockouts.

### Compatibility
- PHP 8.1: PHPStan level 6 with `phpVersion: 80100` passes; no PHP 8.2+ syntax or functions (checked by search; PHPCompatibility is not installed).
- WordPress 6.6: newest dependencies are the `react-jsx-runtime` script (6.6) and `wp_set_option_autoload_values()` (6.4).
- Only PHP 8.5 with WordPress 7.1.5 on nginx was run. Not run: PHP 8.1–8.4, WordPress 6.6–7.0, Apache (`.htaccess` rules), multisite, object caches, other hosts.

### Release
- Renamed from "Wardline Security" to "NSOL Security Monitor" (slug `nsol-security-monitor`) after the WordPress.org review flagged "Wardline" as a possible trademark. Code prefix `nsolsm_` / `NSOLSM_`, namespace `NsolSecurityMonitor`, REST `nsolsm/v1`, WP-CLI `wp nsolsm`, tables `{prefix}nsolsm_*`, signature ids `NSM-*`.
- Signature recommended actions said "once quarantine is available" (written before quarantine existed); corrected in 17 signatures.
- WordPress.org assets in `.wordpress-org/` (icon, banners, 10 screenshots, excluded from the ZIP); readme Screenshots section. The ZIP now also contains `package.json` and `tsconfig.json`, so the shipped TypeScript source in `assets/src` can be rebuilt (`npm install && npm run build`).
- Version 1.0.0. PHPCS (WordPress standard), PHPStan level 6, 217 PHPUnit tests, TypeScript and Plugin Check (0 issues apart from the text domain of the renamed test copy) pass; readme parser reports only the placeholder contributor.
- Before submitting to WordPress.org: replace the placeholder contributor `nsolsm` with the real WordPress.org username, and add screenshots and the plugin directory assets (banner, icon), which do not exist yet.

## 0.9.0 — Phase 10: Commercial polish

### Added
- Security health (`Dashboard\Health`): 16 documented rules (critical / high / medium / low) evaluated from module data into four statuses: `good`, `incomplete`, `attention`, `critical`. Unrun checks are "unknown", never "pass"; low rules are recommendations and never change the status. No numeric score. Rules are listed in the dashboard ("How this is determined") and in `docs/health-rules.md`.
- Dashboard: health panel with up to six recommended next steps, a facts panel (last scan, signature version and date, vulnerability data age, monitored files) and quick actions (quick / full scan, vulnerability check, links, setup wizard). The old "What this build covers" notice is replaced.
- Setup wizard (Module 20): welcome, environment check (WordPress, PHP support dates, plugins, themes, multisite, configuration checks), protection settings (login limits, integrity and scan schedules, vulnerability checks, email alerts), file baseline (an existing baseline is kept), first quick scan with live progress, summary. Offered once by a dismissible banner; reopened from Quick actions. Scans started from the wizard never auto-quarantine. REST `/setup`, `/setup/protection`, `/setup/{complete|dismiss|restart}`.
- Security reports: Reports screen and `wp nsolsm report` (HTML or JSON, file output). Period of up to 366 days, sections (health, malware, vulnerabilities, integrity, logins, quarantine, hardening, notable events), prepared for / by, notes. Self-contained escaped HTML with print styles and an "About this report" limitations section, served through `admin-post.php` with `nsolsm_export`, nonce, rate limit and a restrictive CSP. Filters `nsolsm_report_data`, `nsolsm_report_sections_html`, `nsolsm_report_branding` (white label for add-ons).
- Agency: `GET /nsolsm/v1/status` (versioned snapshot with counts only, no user names, IP addresses or paths; 60 requests per minute) and `wp nsolsm health [--format=json]`.
- Free / Pro separation: `Extensions\AddonRegistry` (extension API version 1; add-ons register on `nsolsm_register_addons`; incompatible, invalid and throwing add-ons are isolated and listed with the reason), `Core\Edition` derived from active add-ons, `window.nsolsm.registerPage()` and the `nsolsm_admin_enqueue` action for add-on screens.
- Licensing architecture only: `Licensing\LicenseProvider` interface, `LicenseStatus` value object (keeps at most a four-character key hint), `LicenseManager`, REST `/addons` and `/addons/{id}/license`, Add-ons card on Diagnostics. A unit test enforces that security code never references licensing.
- Events `nsolsm.license_changed`, `nsolsm.report_created`, `nsolsm.setup_completed`.
- Documentation in `docs/`: user guide, health rules, REST and CLI reference, agency guide, extending (hooks, filters, add-ons, admin pages), licensing contract.
- Unit tests for health levels and boundaries, add-on registry compatibility and isolation, licence key safety, report option validation and the licensing boundary. 211 tests total.

### Changed
- Readme: new "Dashboard, setup and reports" section, setup wizard in Installation, FAQ on the health status; some existing text shortened to stay within the WordPress.org length limit.
- Uninstall also removes the `nsolsm_setup` option.

### Not implemented / limitations
- There is no Pro or Agency product and no licensing server. Only the interfaces exist; the free plugin makes no licence requests and locks nothing.
- No central multi-site dashboard: agencies get the status endpoint, reports and documentation for building one.
- Reports are HTML (print to PDF in the browser); there are no scheduled or emailed reports.
- The health status reflects only what NSOL Security Monitor checked. "No problems found by these checks" is not a guarantee of security.

### Verified (tru-swirl.local)
- Health evaluated on real data ("Needs attention", 12 of 14: administrator two-factor and the low-weight plugin vulnerability data rule).
- Setup wizard walked end to end: settings saved, existing baseline kept, a quick scan of 7,002 files from the wizard with live progress, completion recorded and banner hidden.
- Reports generated from the screen and the CLI (HTML and JSON).
- A temporary test add-on (since removed): Pro edition shown, an incompatible add-on listed with its reason, a wrong key rejected, a valid key shown only as "…ABCD", the key absent from all events, deactivation, and an add-on admin page registered through `window.nsolsm.registerPage`.
- Anonymous requests: 401 for `/status`, `/addons`, `/setup/complete`; 400 for the report endpoint.

## 0.8.0 — Phase 9: Notifications & hardening

### Added
- Table `wdl_notifications` (type, severity, title, body, link, dedupe key, repeat count, status unread / read / dismissed, dashboard flag, per-channel delivery state as JSON, next retry) (migration 0008). Existing vulnerability alert recipients are copied to the new notification settings once.
- `NotificationCenter`: turns activity log events and module digests into alerts. Covered: malware found, suspicious file changes, vulnerabilities (one digest per check), failed logins / lockouts (aggregated), suspicious administrator creation or escalation, unusual logins, quarantine completed / failed, recovery completed / failed, scan completed / failed, baseline changes, site setting changes, probing, hardening regressions, NSOL Security Monitor deactivation, monitoring failures, test alerts.
- Channels: dashboard (unread list, menu badge, admin notice for unread high and critical alerts outside NSOL Security Monitor screens), email (`wp_mail`, configurable recipients, hourly cap), optional Slack incoming webhook and optional generic webhook (HTTPS only, HMAC-SHA256 signature over `timestamp.body` in `X-NSOLSM-Signature`, secret shown once). Webhook URLs and secrets are encrypted at rest and never returned by the API.
- Per-channel minimum severity, per-type opt-out, duplicate suppression window (60 minutes by default; only a more severe repeat is sent again), retries after 5 min, 30 min and 2 h then "failed" with an activity log entry, manual retry, test alerts per channel, notification history with filters (180 days).
- Privacy: external channels receive a summary only by default (type, severity, title, link; no user names, paths or IP addresses); email details optional; errors are stored with URLs removed.
- Hardening checklist (`Checks`, 22 checks in four groups: accounts, configuration, server, exposure). Each check explains the issue, risk, fix, whether it is reversible and compatibility concerns. Active checks use anonymous loopback requests (security headers, HSTS, PHP execution in uploads with a temporary file that is always deleted, directory listing, sensitive files, debug.log, REST user listing, author scans, version exposure).
- Opt-in policies (all off by default): disable the file editor, security headers, HSTS, hide the WordPress version, restrict REST user listing, block author scans.
- Optional `.htaccess` rules (Apache / LiteSpeed only, explicit confirmation): block PHP in uploads, turn off directory listing. Backup → write → loopback health check → automatic exact restore if the site breaks. Nginx equivalents are shown instead of being written. Rules are removed on uninstall.
- Daily hardening re-check with a high-severity event and alert when a passing check regresses.
- REST: `/notifications` (list, status, retry, test, channels), `/hardening` (overview, check, policies, rules). Notifications and Hardening screens; dashboard cards; Settings deep links.
- WP-CLI: `wp nsolsm notify list|test|deliver|mark-read`, `wp nsolsm hardening check|policy|rule`.
- Unit tests for event mapping, thresholds, webhook signing and summary payloads, URL redaction, Slack URL validation, salts, PHP support dates, permission modes and exact rule removal. 202 tests total.

### Changed
- Vulnerability and automatic quarantine emails now go through the notification center (same recipients, severity and suppression rules).
- Deactivating NSOL Security Monitor is logged as a high-severity event and alerted immediately.

### Not implemented / limitations
- Read / dismissed status is shared by all administrators. No SMS, push or chat integrations other than Slack. Email delivery depends on the site's mail setup (an SMTP plugin is recommended).
- Hardening never edits wp-config.php or server configuration other than the two optional `.htaccess` rules; nginx and IIS rules must be added by the host. Loopback checks report "not tested" when the site cannot request itself. There is deliberately no overall score.

### Verified (tru-swirl.local)
- Real events produced alerts (lockouts aggregated into one alert with a repeat count), background delivery, email content, Slack and webhook summary payloads with a verifiable signature, retry schedule and failure, hourly email cap, test alerts, encrypted channel settings, synchronous deactivation alert.
- All 22 checks ran in about 2 s; temporary test file removed; policies confirmed over real HTTP (headers, generator removed, REST 401, `?author` 404, editor denied); regression event and alert; `.htaccess` rule applied and reverted, and a simulated HTTP 500 rolled back to a byte-identical file; Notifications and Hardening screens without console errors.

## 0.7.0 — Phase 8: Security activity logs

### Added
- Event types `site.option_changed`, `user.email_changed`, `user.password_reset_requested`, `user.app_password_created`, `user.app_password_deleted`, `user.super_admin_changed`, `probe.rest_denied`, `probe.user_enumeration`, `nsolsm.log_exported`, `nsolsm.privacy_erased`; event categories (`EventTypes::categories()`, `category_of()`).
- `ConfigSubscriber`: watches only `users_can_register`, `default_role`, `admin_email`, `new_admin_email`, `siteurl`, `home`, the roles option (capabilities granted/revoked per role, roles created/removed; powerful capabilities on non-administrator roles are high) and, on multisite, `registration`, `admin_email`, `site_admins`. Severity depends on the change (open registration with a powerful default role is critical). Email addresses are logged as domains only.
- `EventSubscriber`: email changes (domains only), password reset requests, roles added/removed individually (deduplicated against `set_role`), application passwords (name only, never the password), super admin grants/revocations.
- `ProbeMonitor`: anonymous REST requests refused with 401/403 (20 in 10 minutes) and username discovery via `/wp/v2/users` or `?author=N` (8 in 10 minutes) produce one event per address per hour; counters stop being written once reported. Setting `logging.detect_probes` (on).
- `EventFilters`: one validator for REST, export and CLI filters: category, type, severity, result, user (ID, login or email; unknown users match nothing), IP (invalid matches nothing), affected object, text, dates.
- `EventRepository::summary()` (totals, by severity/result, top types/IPs/users, daily series), `oldest()`, `for_subject()`, `anonymize()`, category prefixes and object filters, severity-aware `delete_older_than()`.
- Migration 0007: index `object_ref (object_type, object_id(64))` on events.
- `LogExporter`: streamed CSV (UTF-8 BOM) or JSON export via `admin-post.php?action=nsolsm_events_export` (export capability, nonce, 5 per minute, max 100,000 rows), formula injection neutralized, export logged with its filters.
- `Privacy`: personal data exporter and eraser (IP, user agent, name, login and email removed from the person's events; events kept anonymized and reported as retained), suggested privacy policy text.
- Retention: `logging.retention_days_important` (default 365) keeps high and critical events longer than `retention_days`.
- REST: `GET /events/summary`; `/events` accepts `category`, `user`, `object_type`, `object_id`; `/events/facets` returns categories, export details, retention and privacy settings.
- Activity Log screen: overview panel (KPIs, daily chart, top events/addresses/users as filters), quick ranges, category and user filters, object chip, day-grouped timeline with severity markers, pivots in event details, CSV/JSON export, retention and privacy card with limitations; filters kept in the URL; stale responses ignored.
- WP-CLI: `wp nsolsm events` filters (`--category --severity --result --user --ip --from --to --search`), `wp nsolsm events-export [--format=csv|json] [--file]`.
- Unit tests for categories, filter validation, CSV injection, privacy scrubbing, option and role change descriptions and probe thresholds. 193 tests total.

### Not implemented / limitations
- No tamper-proof log storage: database administrators can alter entries (export for an independent copy). Probing detection is per address. Theme/plugin editor saves are covered by file integrity monitoring, not as separate events.

### Verified (tru-swirl.local)
- All new events triggered for real (options, roles, users, application passwords, reset request); probing detected from real anonymous HTTP requests; CSV/JSON export from the screen handler and WP-CLI; 403/401 for non-administrators and anonymous users; privacy export and erasure (idempotent); severity-aware retention with backdated events; Activity Log UI pivots and filters.

## 0.6.0 — Phase 7: Quarantine & recovery

### Added
- Tables `wdl_quarantine` (uuid, original path and path hash, original SHA-256, size, permissions and mtime, vault file and its SHA-256, finding, classification, rule, severity, reason manual / auto / replaced, evidence, note, status pending / quarantined / restoring / restored / deleted / cancelled, actors and timestamps) and `wdl_recovery_log` (every action with result, path, message, details, user and channel: admin / cli / cron / system / emergency) (migration 0006).
- `Vault`: storage folder chosen in order `NSOLSM_VAULT_DIR`, the parent of the WordPress folder (web requests only, and only when outside the document root), else `wp-content/nsolsm-vault-{random}`; folder 0700, `.htaccess` / `web.config` / `index.php` protections, key in `key.php` behind `<?php exit; ?>` (0600). Files are encrypted with libsodium secretstream (XChaCha20-Poly1305) in 64 KB authenticated records with a FINAL tag (truncation, reordering and tampering are detected), named by 32 random hex characters without extension, written to `.part` then renamed. Metadata is stored inside each file so the database can be rebuilt (`reindex`). HTTP access self-test (blocked / exposed / outside / unknown).
- `QuarantineManager`:
  - Preflight with blockers (missing, symlink, outside the WordPress folders, wp-config.php, NSOL Security Monitor's own files, the vault, core files, files over 64 MB, read-only, unreadable, busy, missing sodium) and warnings that need confirmation (loaded in the current request, plugin or theme main file, changed since scan) or are informative (not confirmed malware, official copy available).
  - Quarantine: lock → repair interrupted operations → loopback health check → store → decrypt-and-verify → record → re-hash → delete original → mark quarantined → findings marked "quarantined" → health check again; automatic rollback when the site worked before and returns ≥ 500 afterwards.
  - Restore: integrity, destination, symlink/directory, writability and conflict checks (size, time, hash, newer); conflicting files quarantined first (reason "replaced"); temp file + hash check + permissions + mtime + atomic rename; known malware needs an explicit override; optional false positive marking (finding tied to the hash).
  - Official copy: core files (CoreIntegrity md5) and WordPress.org plugin files (plugin checksums sha256) downloaded from SVN tags (trunk fallback), used only when the checksum matches; the existing file is quarantined first, rolled back on failure. Recreates missing official files.
  - Compare (current file / official copy, secrets redacted), verify, protected download (capability + nonce, integrity check, zip when available, attachment with `nosniff` and `sandbox` CSP), permanent delete, daily maintenance (interrupted operations, partial files, history pruning), re-index.
  - Automatic policy (setting `quarantine.auto`, off by default): known malware only, confidence ≥ 95, no blockers and no warnings needing confirmation, max 10 files per scan, email summary (setting `quarantine.notify`).
  - Emergency restore via `NSOLSM_RESTORE` (codes or `last` within 24 h, processed once per value, never overwrites, malware only with `NSOLSM_RESTORE_MALWARE`), admin notice with the outcome.
- Events `quarantine.completed`, `quarantine.failed`, `quarantine.rolled_back`, `quarantine.restored`, `quarantine.restore_failed`, `quarantine.official_copy`, `quarantine.deleted`, `quarantine.downloaded`, `quarantine.excluded`; hook `nsolsm_scan_completed`.
- REST: `GET|POST /quarantine`, `GET /quarantine/{id}`, `GET /quarantine/history`, `POST /quarantine/preflight`, `POST /quarantine/official`, `POST /quarantine/self-test`, `POST /quarantine/reindex`, `POST /quarantine/{id}/restore|delete|verify`, `GET /quarantine/{id}/compare`, `POST /findings/{id}/exclude`. Actions require `nsolsm_manage_quarantine` and are rate limited.
- Admin screen "Quarantine" (KPIs, tabs, details with evidence, comparison, verification, download, restore and delete dialogs, history; quarantine a file by path; storage status and access test; emergency recovery instructions; limitations), quarantine / official copy / exclude actions on findings, dashboard card, Settings section "Quarantine", diagnostics item.
- WP-CLI: `wp nsolsm quarantine list|show|add|restore|delete|verify|export|official|vault`.
- Unit tests for the vault (round trip across chunks, encryption at rest, tampering, truncation incl. at a record boundary, wrong key, name validation, no overwrite on extract). 186 tests total.

### Changed
- Findings support the status `quarantined` (reopened by a later scan if the file comes back).
- Scanner statement "nothing is changed" now reads that files are moved only by quarantine.
- Uninstall clears the maintenance cron and, with data deletion, quarantine options; the vault folder and key are kept on purpose.

### Not implemented / limitations
- Quarantine does not clean files or the database. Theme files and premium plugins have no official copy. The health check only detects server errors (≥ 500). Anyone with file system access can read the vault and its key.

### Verified (tru-swirl.local)
- Quarantine, restore (permissions and hash kept), conflict handling, refusal of traversal, outside paths, symlinks, wp-config.php, clean core files and NSOL Security Monitor files, tamper detection, repair of interrupted quarantine and restore, automatic rollback with a plugin that broke the site, official copy for core and plugin files, emergency constant, automatic policy and email summary, REST permissions (403 for subscribers, 401 anonymous), protected download, vault not reachable over HTTP, admin UI flows.


## 0.5.0 — Phase 6: Vulnerability monitoring

### Added
- Tables `wdl_vuln_records` (normalized vulnerability records per source, with content hash, affected ranges, fixed version, CVE, CVSS, severity, dates, references and copyright notices) and `wdl_vuln_findings` (record × installed software, status open / ignored / resolved, match type, resolution reason, notification state) (migration 0005).
- Provider abstraction (`NsolSecurityMonitor\Vulnerabilities\Providers\Provider`, filter `nsolsm_vulnerability_providers`) with resumable, time-budgeted fetches.
  - `wordpress.org`: core release security status from `api.wordpress.org/core/stable-check/1.0/`; a branch record per installed core branch with the affected range and the first secure release. No setup needed.
  - `wordfence`: Wordfence Intelligence v3 production feed with the site owner's own API key (encrypted with SecretBox). Streamed to a temporary file and parsed with a streaming JSON reader in resumable parts (62 MB feed verified without extra memory), ETag / 304 support, 401/403/429/network/truncated-download handling with the previous data kept. Duplicate product listings are merged; CVE identifiers validated; Defiant and MITRE copyright notices and the record link kept for attribution.
- Matcher with version-range comparison (inclusive/exclusive bounds, `*` ranges); unparseable or missing versions produce an "unknown" match instead of a guess. Re-runs never create duplicates. Findings resolve with a reason (updated to version X, software removed, record withdrawn by the source, record changed) and reopen if they match again.
- WordPress.org directory status for plugins and themes that may come from WordPress.org (no foreign Update URI): closed plugins with reason (security closures highlighted), last updated date, abandoned threshold (setting, default 2 years). Cached 24 h (7 days when not found, 6 h after errors). Directory data is used for an unidentified item only if the names match.
- Background job (providers → directory → match) with lock, cron watchdog and loopback ticks; daily check at a random time; local re-match 30 s after updates, installs, activations, deletions, theme switches and core updates.
- Alerts: email for new findings at or above the chosen severity (default high; vulnerable core always included), newly closed plugins; events `vuln.found`, `vuln.resolved`, `vuln.status_changed`, `vuln.software_closed`, `vuln.source_error` (once per error streak), `vuln.source_configured`, `vuln.check_completed`.
- Freshness: last check and last successful update per source; data older than 3 days is flagged as stale.
- REST: `GET /vulnerabilities`, `GET /vulnerabilities/findings`, `POST /vulnerabilities/check`, `POST /vulnerabilities/tick`, `POST /vulnerabilities/findings/{id}/status`, `POST|DELETE /vulnerabilities/providers/wordfence`.
- Admin screen "Vulnerabilities": KPIs, check progress, stale / error / no-database notices, attention list (closed and abandoned software), findings with Open / Ignored / History views and severity filter, expandable details with attribution, ignore with note, installed software with update recommendations, data sources with key management, limitations. Dashboard card. Settings section "Vulnerability monitoring".
- WP-CLI: `wp nsolsm vuln status|check [--local] [--force]|list|ignore <id> [--reopen]|wordfence-key [--remove]` (the key is read from STDIN, never from arguments).
- Unit tests for version comparison, the streaming JSON reader, Wordfence normalization, severity, matching, resolution reasons, core release records and directory interpretation. 178 tests total.

### Changed
- `EventLogger` strips tags without truncating text such as `<= 1.2.3`.
- `Dispatcher::nudge()` generalizes background loopback ticks for other jobs.
- Uninstall always removes the Wordfence key and vulnerability job; with data deletion also the vulnerability status and directory caches.

### Not implemented / limitations
- No bundled or self-maintained vulnerability database: plugin and theme vulnerabilities need the site owner's own free Wordfence Intelligence key (keys cannot be shared between sites under its terms).
- Must-use plugins and drop-ins are not checked. Identification is by folder slug, so slug collisions with WordPress.org plugins are possible.

### Verified (tru-swirl.local)
- Real WordPress.org stable-check and directory lookups for 16 installed items; a real Wordfence request with an invalid key is reported as an error without losing data.
- With a mock feed: vulnerable, fixed, unknown-version and duplicate records; not-installed and informational records skipped; withdrawn records resolve and reopen; email alert content; 429, network error, truncated download, bad key and 304 responses; stale data warning; key never present in REST responses and stored encrypted; REST 401 without login and loopback 403 with a bad token.

## 0.4.0 — Phase 5: Login protection

### Added
- Tables `wdl_login_attempts` (failed attempts: IP key, keyed username fingerprint, user ID, kind, time; kept 48 hours) and `wdl_lockouts` (automatic and manual lockouts with level, attempts, refused-attempt counter, note, release; kept 30 days after ending) (migration 0004). IPv6 addresses are grouped by /64, IPv4-mapped IPv6 is treated as IPv4.
- Brute-force protection (`authenticate` priority 99): lockout after `max_attempts` failures within `window_minutes`; escalation to 4× the lockout (capped at the long lockout) for the second lockout and `long_lockout_hours` from the third within 24 hours. Failures before the previous lockout ended (or was released) are not counted. Usernames are never locked: after `username_threshold` failures, attempts on that username must wait 2^n seconds (max 60) since the last failure. Refused attempts are not recorded. Allow-list always wins. Applies to the login form, XML-RPC, REST/application passwords and two-factor codes.
- Generic login error for unknown usernames and wrong passwords (`authenticate` priority 98), on by default.
- XML-RPC policy: WordPress default, refuse logins (`authenticate` priority 97), or turn off entirely. Application passwords can be turned off.
- Two-factor authentication: TOTP (RFC 6238, SHA-1, 6 digits, 30 s, ±1 step) with replay protection; secrets encrypted with libsodium secretbox (key from `NSOLSM_ENCRYPTION_KEY` or the WordPress salts, with key fingerprint to detect key changes); 10 backup codes stored as PBKDF2-SHA256 hashes with a per-user salt. Setup, new backup codes and turning off require the current password; moving to a new phone keeps the old app active until the new one is confirmed. Client-side QR encoder (byte mode, level M, versions 1–40) — the secret is not sent to any service.
- Login challenge (`authenticate` priority 100): after a correct password the auth cookie is not set; a hashed one-time challenge (10 minutes, 5 tries) is stored and the browser continues at `wp-login.php?action=nsolsm_2fa`. Supports "remember me", redirects and the interim ("session expired") login. Password-only XML-RPC, REST, AJAX and cron logins of two-factor accounts are refused and logged.
- Required two-factor roles with a grace period; after it, affected users can only open their profile and the setup screen. Users list column and profile section with admin reset.
- Login monitoring: last login time and fingerprints of recent networks (IPv4 /16, IPv6 /32) and browsers per user; "login from a new network or browser" event and optional email (off / privileged users / everyone); "login after many failures" event.
- Administrator watch: snapshot of administrators (super admins on multisite) refreshed after WordPress user actions; administrators that appear or disappear without one are reported (critical / warning). Checked on admin page loads (every 10 minutes at most) and daily.
- Recommendations: safe mode on, limits off, administrators without two-factor, guessable administrator usernames, administrators inactive for 90 days, more than 5 sessions, allow-list ranges larger than /16 (IPv4) or /48 (IPv6), XML-RPC open.
- REST: `GET /login`, `GET/POST /login/lockouts`, `POST /login/lockouts/{id}/release`, `GET /login/attempts`, `GET /login/users`, `POST /login/users/{id}/reset-2fa|logout-everywhere`, `GET /account/2fa`, `POST /account/2fa/setup|confirm|backup-codes|disable`. `GET /events?group=login`.
- Admin screens: "Login Security" (KPIs, recommendations, lockouts with release and manual block, failed attempts by address, targeted accounts, accounts, login history, emergency access) and "Users > Two-Factor Authentication" for every user. Dashboard protection-coverage entry. Settings field type `multi_enum`.
- WP-CLI: `wp nsolsm login status|lockouts|unlock [--ip=|--all]|block|attempts`, `wp nsolsm 2fa status|reset`.
- Emergency access: `NSOLSM_SAFE_MODE` turns off lockouts, throttling and two-factor checks while defined. No unauthenticated recovery mechanism exists.
- Unit tests for TOTP (RFC 6238 vectors, drift, replay, base32), secret encryption, backup codes, lockout policy and login monitor helpers. 156 tests total.

### Changed
- Dashboard "What this build covers" notice and failed-login card reflect login protection.
- Uninstall (with data deletion) also removes two-factor secrets, backup codes and login fingerprints from user meta, and the login options.

### Not implemented
- Hiding or renaming the login URL. It is security through obscurity, breaks caching, bookmarks and other plugins, and does not protect XML-RPC or REST; the failed login limits and two-factor authentication protect the login itself.

### Verified (tru-swirl.local)
- 5 failed logins locked the address; the 6th attempt and the correct password were refused with the lockout message; releasing in the UI restored access. A second lockout within 24 hours was level 2 (1 hour).
- Username delay: the 6th failure on one username was refused with a 2-second wait; the correct password worked after the wait.
- Two-factor: wrong password and wrong confirmation code refused; login after the password step sets no auth cookie; correct code logs in; the same code again is refused; a backup code works once; interim login closes the pop-up; wrong codes count toward the address lockout; XML-RPC with the correct password of a two-factor account is refused and logged once.
- Enforcement: an overdue user is redirected to the setup screen from every admin page except the profile. Safe mode lifted enforcement and a manual block; removing it restored both.
- Administrator promoted directly in the database: critical event; promotions and demotions through WordPress: no event.
- QR codes for 45 payloads (versions 1–18, UTF-8) decoded correctly with Apple Vision.

## 0.3.0 — Phase 4: File integrity monitoring

### Added
- Tables `wdl_file_index` (baseline and last-seen state per file), `wdl_file_changes` (change records with before/after hash, size, permissions and time, risk, reasons, update event and review status) and `wdl_file_snapshots` (compressed, redacted copies of small text files) (migration 0003).
- Integrity checks as resumable jobs sharing the scan lock, background dispatcher, cancellation and progress (`prepare`, `walk`, `deletions`, `finalize`). Incremental checks re-hash only files whose size, mtime, ctime, inode or permissions changed; a full re-hash runs every `full_rehash_days` (default 7). Files over 64 MB are tracked by size and time.
- Scope: core, root, wp-config.php (also one level above ABSPATH), .htaccess/.user.ini/php.ini/web.config/.env, plugins, mu-plugins, themes, drop-ins, other wp-content files, uploads (risky files only by default, or all) and custom folders. Exclusions by path, file name or glob; caches, logs and backup folders excluded by default. Symbolic links are not followed.
- Official references: WordPress core checksums, and WordPress.org plugin checksums (`downloads.wordpress.org/plugin-checksums`, sha256) for plugins identified as hosted on WordPress.org by the update transient. Cached for a week (404 for a day, errors for an hour).
- Update correlation: `upgrader_pre_install`, `upgrader_process_complete`, `_core_updated_successfully`, activation, deactivation, deletion and theme switch are recorded (site option `nsolsm_update_events`, 200 entries / 60 days). File changes whose ctime falls inside an event window (±5 minutes) and scope are linked to it. A check runs two minutes after each update.
- Automatic acceptance only on evidence: files identical to the official release, files removed from the official release, and files deleted through WordPress. Optional setting to accept all update-linked changes (never for executable or server configuration files in uploads, never for official mismatches).
- Risk assessment (info to critical) with reason codes: executable code or server configuration in uploads, modified or unexpected core files, new .user.ini/php.ini, configuration and drop-in changes, unknown PHP in wp-content, official mismatches, disguised file names, world-writable permissions, repeated changes (3+ in 30 days). Update correlation lowers risk except for mismatches and upload executables.
- Change lifecycle: open, investigating, trusted (re-baselines the file), reverted (the file returned to its baseline), superseded (changed again). Trust and status changes are logged with the user.
- Comparison view (manage capability only): baseline copy or official original from `core.svn.wordpress.org` / `plugins.svn.wordpress.org` against the current file, Myers line diff with context, viewing logged. Secrets (credential constants, variables, array keys, .env/.ini values) are replaced by keyed fingerprints before storage or display.
- Settings section "File integrity": schedule, full re-hash interval, post-update checks, automatic acceptance, WordPress.org checksums, monitored areas, uploads mode, custom folders, exclusions, comparison copies and their storage limit. New `pattern_list` field type.
- REST: `GET /integrity`, `GET/POST /integrity/checks`, `GET /integrity/changes`, `GET /integrity/changes/{id}`, `POST /integrity/changes/{id}/status`, `POST /integrity/changes/bulk`, `GET /integrity/changes/{id}/compare`.
- Admin screen "File Integrity": baseline status, KPIs, live check progress, check / full check / rebuild baseline, changes grouped by update with "Trust all", filterable change list with bulk actions, detail with reasons, before/after values, history and comparison, last check report, repeatedly changed files, recent updates. Dashboard card and protection-coverage entry.
- WP-CLI: `wp nsolsm integrity check [--full]`, `baseline [--yes]`, `changes`, `trust <id>... [--event=]`.
- Events: baseline recorded, check completed, changes detected, change status changed, file contents viewed.
- Unit tests for risk assessment, line diff, secret redaction, checksum parsing, update matching and scope rules. 134 tests total.

### Changed
- Plugin description lists only features that exist.
- Scan history and "last scan" exclude integrity checks; concurrent-job error message mentions both job types.
- Uninstall removes the integrity options; deactivation and uninstall clear the integrity cron events.

### Verified
- Baseline of a site with WooCommerce, Jetpack, Elementor and MailPoet: about 31,700 files in 26 seconds; incremental check about 2 seconds; full re-hash about 25 seconds.
- Real plugin updates (Snapchat for WooCommerce 1.0.9 → 1.0.10, MailPoet 5.46 → 5.47, Reddit for WooCommerce 1.1.0 → 1.1.1) produced zero changes to review: every changed file was verified against the official checksums, including a file removed in the new release.
- Planted changes were reported with the expected risk: modified core PHP (high), PHP and disguised `photo.jpg.php` in uploads (critical), new `.user.ini` (high), plugin file differing from WordPress.org (medium), theme change with chmod 666, deleted plugin file. Restoring a file closed its change as reverted.

## 0.2.0 — Phase 3: Malware scanner

### Added
- Tables `wdl_scans`, `wdl_scan_items` and `wdl_findings` (migration 0002).
- Signature database: JSON rule sources (`signatures/source`, not shipped), compiled by `bin/build-signatures.php` into `data/signatures.json` with a detached Ed25519 signature (`data/signatures.json.sig`; plain JSON because WordPress.org does not accept compressed files). The pack is verified on every load; an invalid pack is never used. Patterns are re-validated on load (only `/` delimiters and `imsxuU` flags, so the code-executing `e` modifier can never pass). 26 rules in pack `2026.12.02.1409`, including a harmless test signature (`NSOLSM-TEST-SIGNATURE-xxxxxxxx`).
- Signature matcher with literal prefilters, 1 MB windows with 4 KB overlap for large files, regex-error isolation (a rule that hits PCRE limits is switched off for that scan and reported), and comment awareness for PHP (matches inside comments are skipped, later matches in code are still found).
- Tokenizer-based heuristic analyzer with weighted, explained indicators. Heuristics never produce a "known malware" classification.
- WordPress core verification against official checksums (`get_core_checksums()`, cached one week): modified, missing and unexpected core files.
- Location rules: PHP in uploads (ignores "Silence is golden" placeholders), PHP code in images, disguised PHP file names.
- Resumable scan pipeline (prepare, discover, analyze, finalize) under a global lock, with time and memory budgets, crash isolation per file, cancellation, 24-hour safety stop, and progress reporting.
- Background processing through a token-authenticated non-blocking loopback request, with a WP-Cron watchdog, plus foreground ticks while the Scans screen is open.
- Finding lifecycle: open, ignored, false positive (tied to SHA-256; reopen automatically when the file changes), resolved automatically when a completed scan no longer sees the problem or the file is gone. Cancelled scans never resolve anything.
- Scanner settings (schedule, scheduled type, size limit, extensions, image checks, heuristics, exclusions) and daily/weekly scheduled scans.
- REST: `GET/POST /scans`, `GET /scans/{id}`, `POST /scans/{id}/cancel`, `POST /scans/{id}/tick`, `GET /findings`, `GET /findings/{id}`, `POST /findings/{id}/status`. Dashboard includes scanner data.
- Admin screens: Scans (start, live progress, cancel, report with "not inspected" breakdown, history) and Findings (filters, KPIs, evidence, actions).
- WP-CLI: `wp nsolsm scan`, `wp nsolsm findings`, `wp nsolsm scan-cancel`.
- Events: scan started/completed/cancelled/failed, new findings, finding status changes.
- Unit tests for the signature pack (valid, tampered, wrong key, bad format, `e` modifier, downgrade), signature matching and heuristics (malicious and legitimate samples). 85 tests total.

### Changed
- Tagline now describes what the plugin actually does.
- Uninstall also removes the scan tick token and cached core checksums; deactivation clears scan cron events.

### Verified
- Full scan of a site running WooCommerce, Jetpack, Elementor, MailPoet and others: about 26,860 files in 20 to 30 seconds, zero findings after tuning (the first run produced 93 false positives from comments and dynamic callbacks; each cause was fixed at the rule level, not by allow-listing files).
- Planted, defanged samples were detected with the expected classifications, and resolved after removal.

## 0.1.0 — Phase 2: Core foundation

### Added
- Plugin bootstrap that shows a clear notice instead of a fatal error on unsupported PHP or WordPress versions.
- Bundled PSR-4 autoloader (no vendor directory needed in production) and a small service container.
- Configurable branding (`nsolsm_branding` filter).
- Custom capabilities (`nsolsm_view`, `nsolsm_manage`, `nsolsm_manage_quarantine`, `nsolsm_export`) mapped onto `manage_options`, or onto `manage_network_options` when network-activated.
- Versioned migrations running under a lock; table `{base_prefix}wdl_events`.
- Option-backed cross-request lock (`Jobs\Lock`) with TTL takeover and heartbeat.
- Strict, schema-driven settings (network/IP detection, logging, advanced). Unknown keys are rejected and every change is logged.
- Security helpers: `SafePath` (realpath containment, stream-wrapper and NUL rejection), `IpResolver` (trusted-proxy model), `Cidr`, `RateLimiter`, `Redactor`.
- Buffered event logger (one multi-row INSERT per request), core event subscriber and daily retention maintenance.
- REST API `nsolsm/v1`: `dashboard`, `events`, `events/facets`, `settings`, `settings/{section}`, `system`.
- React/TypeScript admin app with a reusable design system: Dashboard, Activity Log, Settings and Diagnostics screens.
- WP-CLI: `wp nsolsm status|events|migrate|maintenance`.
- PHPUnit unit tests (51), PHPStan level 6, WPCS ruleset, release ZIP script.
