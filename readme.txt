=== NSOL Security Monitor ===
Contributors: naumananwar
Tags: security, malware scanner, two-factor authentication, vulnerability scanner, activity log
Requires at least: 6.6
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Malware scanner, file integrity monitoring, two-factor login protection, vulnerability alerts, activity log, hardening and reports. No fake scores.

== Description ==

NSOL Security Monitor is an application-level security plugin for WordPress. It scans files for malware, verifies core and WordPress.org plugins against official checksums, monitors file changes, limits password guessing, adds two-factor authentication, warns about vulnerable software, quarantines dangerous files with full recovery, and records security activity. Every finding explains why it was reported and what to do next.

**Malware scanner**

* Scan types: quick (core, recently changed plugin and theme files, PHP in uploads), full website, WordPress core, plugins, themes, uploads, custom folders and individual files.
* Signature matching against a cryptographically signed signature database (Ed25519). If the database fails verification it is not used and scans do not run, so tampering cannot silently blind the scanner.
* Heuristic analysis of PHP code (tokenizer based): request data reaching code execution, shell commands, obfuscation, encoded payloads, remote code loading. Heuristic findings are never labelled as malware.
* WordPress core verification: every core file is compared with the official checksums from WordPress.org; modified, missing and unexpected core files are reported.
* Location checks: PHP files in the uploads folder, PHP code hidden inside images, PHP files disguised with image or document names.
* Every finding shows the rule, the matched line, the confidence and a recommended action. False positive and ignore decisions are tied to the file's SHA-256, so a changed file reopens the finding.
* Scans run in the background in short steps that work on shared hosting, can be cancelled, and report which files were not inspected and why.
* Optional daily or weekly scheduled scans.
* Scans only read files; only quarantine moves them.

**File integrity monitoring**

* Records a baseline (SHA-256, size, permissions, modification time) of core, plugins, themes, configuration files, drop-ins, custom folders and risky files in uploads.
* Each check reports new, modified and deleted files and permission changes, with before / after details, the owning plugin or theme, and a risk level with plain-language reasons.
* Changes made by updates are recognised and linked to the update. Core and WordPress.org plugin files are verified against official checksums, so legitimate updates need no review; other updates (premium plugins, most themes) can be trusted in one step.
* Trust your own changes, mark changes as under investigation, or restore the file; restored files close the change automatically.
* Side-by-side comparison with a stored copy or the official original. Secrets are replaced with fingerprints before anything is stored or shown.
* Fast incremental checks, a full re-hash every few days to catch faked timestamps, scheduled checks, a check after each update, and exclusion rules.

**Login protection**

* Failed login limits: an address that fails too often (5 times in 15 minutes by default) is locked out, for longer on repeat offences. IPv6 addresses are grouped by /64 network.
* Usernames are never locked, so an attacker cannot lock you out of your own account. After repeated failures on one username, further attempts on it must wait a few seconds (doubling up to one minute).
* Covers the login form, XML-RPC, application passwords and two-factor codes. Lockouts end automatically; you can release them early or block an address manually. An allow-list for trusted addresses.
* One error message for wrong usernames and wrong passwords, so the login form does not reveal which usernames exist (optional).
* Two-factor authentication with any authenticator app (TOTP, RFC 6238): QR setup generated in your browser, 10 backup codes, replay protection and encrypted secrets. Users turn it on under Users > Two-Factor Authentication; you can require it for selected roles with a grace period.
* Accounts with two-factor authentication cannot log in with only a password through XML-RPC or the REST API.
* Login history, failed attempts, targeted accounts, lockouts and per-user status, with "reset two-factor" and "log out everywhere".
* Alerts: email to users about logins from a new network or browser (administrators and editors by default), and activity log entries for logins after many failures, new devices, lockouts and two-factor events.
* Administrator monitoring: an administrator account created or promoted without any WordPress user action (for example directly in the database) is reported as critical.
* Optional: refuse logins through XML-RPC or turn XML-RPC off, and turn off application passwords.
* Emergency access without a secret recovery link: lockouts end on their own, `wp nsolsm login unlock`, `wp nsolsm 2fa reset`, a `NSOLSM_SAFE_MODE` constant for wp-config.php, or renaming the plugin folder.

**Vulnerability monitoring**

* Checks WordPress core and every installed plugin and theme, active and inactive, once a day, after every update, install, activation or deletion, and whenever you click "Check now".
* WordPress core: compared with the official WordPress.org release list. A version that WordPress.org marks as insecure is reported, with the release that fixes it. This works without any setup.
* Plugins and themes: matched against the Wordfence Intelligence vulnerability database once you add your own free Wordfence Intelligence API key (Vulnerabilities > Data sources). The plugin does not ship or invent vulnerability data: without a key, plugin and theme vulnerabilities are not checked, and the screen says so.
* Each finding shows the affected version range, CVE where one exists, severity and CVSS score, fixed version and a link to the record. Versions that cannot be compared are shown as "unknown", not guessed.
* Outdated software (an update is available), plugins closed on WordPress.org (with the reason, highlighted when it is a security closure) and software not updated for a configurable number of years (2 by default) are listed with update recommendations.
* Findings close automatically when you update or remove the affected software, and reopen if they apply again.
* One alert per check for new vulnerabilities at or above a chosen severity, a vulnerable WordPress version, and plugins closed on WordPress.org.

**Quarantine and recovery**

* Move a flagged or unwanted file into encrypted storage (XChaCha20-Poly1305, random names without extension, in a protected folder under `wp-content/uploads/nsol-security-monitor/`, or a folder you choose with the `NSOLSM_VAULT_DIR` constant), so it can no longer run. The copy is verified before the original is removed; interrupted operations are repaired automatically.
* Risk checks before anything moves: wp-config.php, core files, its own files and files over 64 MB are refused; loaded files, plugin main files and files changed since the scan need your confirmation.
* Automatic rollback: if your site returns server errors right after a code file is removed, the file is put back.
* Restore with the original permissions and time, verified by hash, with conflict checks.
* For modified core and WordPress.org plugin files, a comparison with the official original and directions to restore it by re-installing WordPress or the plugin.
* Compare, verify, download as a zip, delete permanently, exclude from scans, and a full recovery history.
* Optional automatic quarantine of high-confidence known malware after scans (off by default) with a summary alert.
* Emergency recovery without the dashboard through WP-CLI or a `NSOLSM_RESTORE` constant in wp-config.php.

**Security activity log**

* Logins and two-factor events; user, role, capability, password and application password changes; plugin, theme and core changes; important site settings; scans, file changes, vulnerabilities, quarantine and plugin settings.
* Detection of probing: many refused REST API requests, or username discovery through the user list or author archives, logged once per address.
* Timeline with an overview, filters and one-click "show everything from this address / user / object".
* CSV and JSON export for authorized administrators, protected against spreadsheet formula injection and recorded in the log.
* Retention per severity (90 days, 365 days for high and critical events by default), IP anonymization or no IP storage, optional user agents, integration with WordPress's personal data export and erasure tools, and suggested privacy policy text.
* Spoofing-resistant IP detection: proxy headers are trusted only from proxies you list.

**Alerts and notifications**

* Alerts for malware, suspicious file changes, vulnerabilities, lockouts, new or promoted administrators, unusual logins, quarantine and recovery results, scans, baseline changes, important setting changes, probing, hardening regressions and the plugin being deactivated.
* Channels: the plugin dashboard (with a menu counter and a notice for serious alerts), email, Slack and a signed webhook. Each channel has a minimum severity; alert types can be switched off.
* Repeats are combined, email has an hourly limit, failed deliveries are retried, and every alert is kept in a notification history with its delivery status. Test buttons for each channel.
* Slack and webhooks get a summary without user names, IP addresses or file paths unless you choose otherwise. Their addresses are stored encrypted.

**Hardening checklist**

* Checks logins and accounts, configuration (file editor, debug output, keys and salts, database user, automatic updates, PHP version), HTTPS, file permissions, PHP execution in uploads, folder listings, exposed backups and logs, security headers and username or version exposure.
* Each item explains the issue, the risk, the fix, whether it can be undone and possible side effects. Daily re-check with an alert when something gets worse. No score.
* Optional, reversible measures: turn off the file editor, security headers, HSTS, hide the user list and version tag. On Apache, two .htaccess rules can be added; the site is tested afterwards and the change is undone automatically if it breaks.

**Dashboard, setup and reports**

* A security health status worked out from published rules instead of a score, with every rule visible, recommended next steps and quick actions. Real data only.
* A setup wizard checks your environment, confirms protection settings, records the file baseline and runs a first scan.
* Security reports for any period up to a year (health, malware, vulnerabilities, file changes, logins, quarantine, hardening, notable events) as HTML you can print to PDF.
* For agencies: a read-only status endpoint (`/wp-json/nsolsm/v1/status`, counts only) to monitor many sites.
* WP-CLI for every module (`wp help nsolsm`) and a Diagnostics screen.
* Nothing is locked: no licence checks or trial limits. Separately distributed add-ons can extend it through a documented add-on API.

**What this version does not do yet**

It does not clean infected files or the database: quarantine removes a file, and infected plugins and themes should be replaced with clean copies. It does not hide or rename the login page: that only hides the door, it breaks caching, bookmarks and other plugins, and failed login limits plus two-factor authentication protect the login itself.

**Limitations**

No security plugin can guarantee a site is safe; read the FAQ entry on limitations before relying on it.

== External services ==

**Nothing is contacted on activation.** The requests below start only after an administrator completes the setup wizard or saves the settings, or starts a scan or check.

**WordPress.org core checksums.** Quick, full and core scans download the official checksums for your WordPress version from `https://api.wordpress.org/core/checksums/1.0/`, using WordPress's own `get_core_checksums()` function. The request contains only your WordPress version and locale. Results are cached for one week. This is the same service WordPress uses for its own update checks; see the WordPress.org [Privacy Policy](https://wordpress.org/about/privacy/). If the request fails, core files are still scanned for malware and the scan report states that core verification was not possible.

**WordPress.org plugin checksums.** When file integrity monitoring finds a new or changed file in a plugin installed from WordPress.org, the plugin downloads that plugin version's official checksums from `https://downloads.wordpress.org/plugin-checksums/{plugin}/{version}.json`. The request contains only the plugin's slug and version; plugins not hosted on WordPress.org are never looked up. Results are cached for a week. This can be turned off under Settings > File integrity. See the WordPress.org [Privacy Policy](https://wordpress.org/about/privacy/).

**WordPress.org source files for comparison.** When a user who manages the plugin opens the comparison view for a WordPress core file or a WordPress.org plugin file and no stored copy exists, or compares a quarantined copy with its official original, the official original of that one file is downloaded from `https://core.svn.wordpress.org/tags/{version}/...` or `https://plugins.svn.wordpress.org/{plugin}/tags/{version}/...` (or that plugin's `trunk` when the version tag does not exist; the downloaded file is used only if it matches the official checksum). The request contains only the file path and version. This happens only on that user's request. The downloaded file is only shown as text (secrets redacted) and is never written to your site.

**WordPress.org release and directory information.** Vulnerability checks download the list of WordPress releases and their security status from `https://api.wordpress.org/core/stable-check/1.0/` (the request contains no information about your site). Unless turned off under Settings > Vulnerability monitoring, the plugin also asks `https://api.wordpress.org/plugins/info/1.2/` and `https://api.wordpress.org/themes/info/1.2/` about each installed plugin and theme that may come from WordPress.org, to learn whether it was closed and when it was last updated. Each request contains only the plugin's or theme's folder name. Results are cached for a day (a week for software not found). See the WordPress.org [Privacy Policy](https://wordpress.org/about/privacy/).

**Wordfence Intelligence (optional).** Only if you add your own Wordfence Intelligence API key, the plugin downloads the vulnerability database from `https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production` once a day, and when you click "Check now" (at most once an hour). The request contains your API key and nothing about your site: the whole database is downloaded and matched on your server, so your list of plugins is never sent. The key is stored encrypted and deleted when the plugin is deleted. Use of the data is subject to the [Wordfence Intelligence Terms and Conditions](https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/) and the Wordfence [Privacy Policy](https://www.wordfence.com/privacy-policy/). Vulnerability records include copyright notices from Defiant, Inc. and the MITRE Corporation, which the plugin shows with each record.

**Requests to your own site.** To continue scans and checks in the background, the plugin sends non-blocking requests to your own site's `admin-ajax.php`, authenticated with a random secret stored in your database. Before and after quarantining a code file, it requests your home page and `admin-ajax.php` to detect a broken site, and the quarantine access test requests one random test file in the quarantine folder. The hardening checklist requests your own home page, REST API user list, `?author=1`, the uploads folder and the names of known sensitive files, as a visitor would; adding a server rule is followed by the same broken-site test. These never leave your server. If the server cannot request its own pages, the remaining checks are skipped. They can be disabled with the `nsolsm_use_loopback` filter; scans then continue through WP-Cron.

**Slack and webhooks (optional).** Only if you configure them, alerts at or above the severity you choose are sent to your Slack incoming webhook (`https://hooks.slack.com/services/...`) or to the HTTPS address you enter. By default the message contains the alert type, severity, your site's name and address and a link to your dashboard; the description is included only if you choose so. Webhook requests are signed with a secret only you and the receiver know. Slack's use of the data is subject to the Slack [Privacy Policy](https://slack.com/trust/privacy/privacy-policy); for a webhook, the receiving service's own terms apply.

No other external requests are made.

== Installation ==

1. Upload the plugin through Plugins > Add New > Upload Plugin, or install it from the WordPress.org directory.
2. Activate it. On multisite, NSOL Security Monitor is network-activated because all sites share one filesystem.
3. Open NSOL Security Monitor > Dashboard and start the setup wizard. It checks your environment, confirms the protection settings, records the file baseline and runs a first quick scan. You can skip it and reopen it from Quick actions.
4. If your site is behind Cloudflare or a reverse proxy, set the IP address source and trusted proxies under NSOL Security Monitor > Settings > Network & IP detection.

== Frequently Asked Questions ==

= A plugin update shows changes to review. Is that normal? =

For WordPress.org plugins and WordPress core, changes matching the official release are accepted automatically and do not appear. For premium plugins and themes there is no public reference, so NSOL Security Monitor groups the changes under the update that made them ("Changes made during updates"). If you started the update, choose "Trust all". To accept such changes automatically, set "Changes made during updates" under Settings > File integrity.

= Which files should I exclude from integrity monitoring? =

Folders whose contents change constantly and are not code: caches, logs, backups. Common ones are excluded by default. Files listed under "Repeatedly changed files" are good candidates if they are not code.

= Does it slow down my site? =

Visitors are not affected. Scans run in short background steps (at most 20 seconds each, less if your host's time limit is lower), and only one scan runs at a time. Activity logging adds one database query at the end of requests that produced an event.

= A finding is wrong. What should I do? =

Open it under NSOL Security Monitor > Findings, check the evidence, and choose "Mark as false positive". If the file changes later, it is checked again. Please report false positives.

= Why does it say "Known malware" for some findings and "suspicious" for others? =

"Known malware" is used only when a high-confidence signature of known malicious code matched. Everything found by heuristics is labelled suspicious, with the evidence shown, because heuristics can be wrong.

= Some files were "not inspected". Why? =

The scan report lists them with the reason: larger than the size limit (configurable), not readable by PHP, symbolic links pointing outside the site, or files that stopped the analyzer twice. Nothing is skipped silently.

= Why do I need a Wordfence Intelligence key? =

Reliable plugin and theme vulnerability data is maintained by security companies, and the free databases require each site to use its own key. Create a free account and API key at wordfence.com, then paste it under NSOL Security Monitor > Vulnerabilities > Data sources. NSOL Security Monitor is not affiliated with Wordfence. Without a key, WordPress core, outdated, closed and abandoned software are still checked.

= A vulnerability is reported but I already updated. =

Click "Check now" on the Vulnerabilities screen. Findings are also re-checked automatically about half a minute after each update. If the installed version is in the affected range shown, the update did not include the fix yet.

= What are NSOL Security Monitor's limitations? =

* No scanner detects everything. New or heavily disguised malware may not match any signature or heuristic, and heuristics can flag unusual but legitimate code. A clean scan result is not a guarantee.
* Malware stored only in the database (for example injected into posts or options) is not scanned in this version.
* Quick scans select plugin and theme files by their change time. Malware can fake modification times; the scanner also uses the inode change time, which ordinary PHP code cannot backdate, but full scans remain the thorough option.
* File integrity monitoring compares files with the baseline. If the site was already compromised when the baseline was recorded, the malicious files are part of the baseline; only WordPress core and WordPress.org plugins are still compared with official checksums. Clean the site and run a malware scan before recording a baseline.
* Integrity checks run on a schedule, not in real time: a change is reported at the next check (daily by default, and about two minutes after each update).
* Symbolic links are not followed. Files larger than 64 MB are tracked by size and time only, not hashed. Deleted files are detected only by checks that finish; a cancelled check reports additions and modifications found so far.
* Comparison copies are kept only for text files up to 256 KB, within a configurable storage limit. Without a copy or a public original, a change can be described but not compared line by line.
* Lockouts are per IP address. A botnet that tries passwords from thousands of addresses is slowed by the username delay but not stopped by lockouts; strong passwords and two-factor authentication are the real protection. Visitors behind one shared address (an office, a mobile carrier) share its lockouts. If your site is behind a proxy or CDN, set the IP address source and trusted proxies under Settings > Network & IP detection, or every visitor appears to come from the proxy's address.
* Two-factor authentication covers logins that go through WordPress's normal authentication: wp-login.php, the "session expired" pop-up and login forms that use the standard WordPress login function (for example the WooCommerce account login). Single sign-on, social login or "magic link" plugins that log users in without a password check bypass it; use the second factor of that provider instead. Do not run two two-factor plugins at the same time. Application passwords are separate credentials meant for apps and are not asked for a code; turn them off in the settings if you do not use them.
* The two-factor secrets are encrypted with a key derived from your WordPress salts (or `NSOLSM_ENCRYPTION_KEY` if you define it in wp-config.php). If the salts change, users must log in with a backup code and set up two-factor authentication again; backup codes keep working.
* Vulnerability data for plugins and themes requires your own Wordfence Intelligence API key. Results are only as current as the last successful download (daily by default). Plugins and themes are identified by folder name, so a custom plugin that uses the same folder name as a WordPress.org plugin can be reported incorrectly; plugins with an Update URI pointing elsewhere are not looked up on WordPress.org. Must-use plugins and drop-ins are not checked. A version without a published vulnerability is not proof that it is safe.
* The activity log records what WordPress reports. Changes made directly in the database or the file system, or by other software on the server, appear only indirectly (as file changes or unexplained administrators). Anyone with database access can change or delete log entries; export important events to keep an independent copy. Probing detection sees only requests that reach WordPress, and a bot that spreads its requests over many addresses stays below the thresholds.
* Quarantine removes a file, it does not clean it. Malware usually changes several files and sometimes the database, so scan again after quarantining and replace infected plugins and themes with clean copies. Anyone with access to your server's files can read the quarantine folder and its key. Official copies exist only for WordPress core and plugins from WordPress.org, for the exact installed version. The automatic site check after quarantining detects server errors, not every kind of broken page.
* NSOL Security Monitor runs inside WordPress. It cannot replace a server-level firewall, host-level malware scanning or off-site backups. If a site is already compromised, an attacker with code execution can interfere with any plugin, including this one.

= What happens to my data if I delete the plugin? =

By default everything is kept, so reinstalling restores your history. Enable "Delete all NSOL Security Monitor data when the plugin is deleted" under Settings > Advanced to remove tables and settings on deletion. The quarantine folder and its key are never deleted automatically, even then, because it may hold the only copy of a file: restore or download what you need, then delete the folder yourself (its location is shown on the Quarantine screen).

= My site broke after a quarantine. How do I restore the file? =

Usually you do not need to: if your site returns server errors right after a code file is removed, NSOL Security Monitor puts it back automatically. Otherwise open NSOL Security Monitor > Quarantine and click Restore. Without the dashboard, run `wp nsolsm quarantine list` and `wp nsolsm quarantine restore <code>` (add `--skip-plugins=<broken-plugin>` if needed). Without WP-CLI, add `define( 'NSOLSM_RESTORE', 'Q-1A2B3C4D' );` with the code from the list (or `'last'` for the most recent quarantine of the past 24 hours) to wp-config.php, load any page once, then remove the line. Each code is restored once, a different existing file is never overwritten, and known malware is restored only if you also define `NSOLSM_RESTORE_MALWARE` as true.

= How does quarantine work? =

The file is copied into the quarantine folder, encrypted and authenticated in chunks, decrypted again and checked against the original SHA-256 hash, and only then removed from its location. The record keeps the original path, hash, size, permissions, modification time, detection evidence, who did it and when. Restoring checks the copy, the destination folder and whether a different or newer file is there now; such a file is quarantined first, so nothing is lost. Known malware is only restored after an explicit override. Automatic quarantine, when you turn it on, only handles signature matches with confidence 95 or more that need no confirmation, at most 10 files per scan. Quarantined copies are never deleted automatically.

= Can a quarantined file be run or downloaded by visitors? =

No. Files are encrypted and stored without an extension, so even a web server that ignores .htaccess rules cannot execute them or serve their content. Downloads are only possible for users who may manage the quarantine, with a one-time security token, and are delivered as an attachment, never rendered in the browser.

= I am locked out. What can I do? =

Lockouts end on their own (15 minutes by default) and only apply to your network: logging in from another connection, such as mobile data, works immediately, because usernames are never locked. Another administrator can release the lockout under NSOL Security Monitor > Login Security. With WP-CLI, run `wp nsolsm login unlock --all`.

If you have no other way in, add `define( 'NSOLSM_SAFE_MODE', true );` to wp-config.php. It turns off lockouts and two-factor checks for everyone until you remove it. As a last resort, rename the `wp-content/plugins/nsol-security-monitor` folder via SFTP or your host's file manager to deactivate the plugin.

= I lost my phone. How do I log in? =

Enter one of your backup codes instead of the app code. If you have none left, another administrator can reset your two-factor authentication (Users > edit user, or NSOL Security Monitor > Login Security), or run `wp nsolsm 2fa reset <username>` with WP-CLI. Then set it up again with your new phone.

= Which authenticator apps work? =

Any app that supports time-based one-time passwords (TOTP), for example 1Password, Bitwarden, Google Authenticator, Microsoft Authenticator or Aegis. The phone's clock must be set automatically.

= Does it work with other login and security plugins? =

Failed login limits and two-factor authentication work with plugins that change the login URL and with login forms that use the standard WordPress login, but not with single sign-on or social login plugins that skip the WordPress password check. Do not run the same feature in two plugins, or users may be locked out twice or asked for two codes.

= What exactly does the activity log record? =

Each event has an ID, type, category, severity (info, warning, high, critical), result (success, failure, blocked, info), time, the acting user, the IP address and browser user agent (unless turned off), the affected object (user, plugin, theme, file, setting) and a description, plus structured details. Passwords, two-factor codes, secrets and form contents are never recorded. Usernames that do not exist are stored only as a short fingerprint, and email addresses in account and settings changes only as their domain. Probing is logged once per address per hour, so an attack cannot flood the log.

= How do I export the activity log? =

Filter the Activity Log screen to what you need and click Export CSV or Export JSON (users with the export capability only; administrators by default). The export contains every matching event, up to 100,000 per file, and is itself recorded in the log. With WP-CLI: `wp nsolsm events-export --from="-30 days" --file=activity.csv`. Spreadsheet formulas in exported text are neutralized, because log fields can contain text chosen by attackers.

= Does the activity log work with "Export/Erase Personal Data"? =

Yes. Tools > Export Personal Data includes the events a person caused or that concern their account. Erase Personal Data removes their IP addresses, browser details, name, username and email address from those events; the anonymized events are kept as a security record until the retention period ends, and the erasure result says so. Suggested text for your privacy policy is added to Settings > Privacy.

= What does NSOL Security Monitor store about logins? =

Failed attempts are kept for two days (the address, a keyed fingerprint of the username, the account ID if it exists and the time) and lockouts for 30 days. For new-login alerts, each user's last login time and fingerprints of recent networks and browsers are stored in user meta, not the addresses themselves. Login events in the activity log follow your activity log retention and IP settings.

= How do alerts work, and why did I not get an email? =

Alerts are raised from the activity log. The dashboard shows warning and above by default; email is sent for high and critical alerts to the recipients under Settings > Notifications (or the site administration email). Repeats of the same alert within 60 minutes are combined, and at most 20 alert emails are sent per hour. Use "Send test email" on the Notifications screen: if the test does not arrive, your site cannot send email reliably, which is common on hosting without an SMTP plugin. Failed Slack and webhook deliveries are retried three times, shown in the history.

= How do I verify webhook requests? =

Each request has the headers `X-NSOLSM-Timestamp` and `X-NSOLSM-Signature: sha256=...`, the HMAC-SHA256 of the timestamp, a dot and the raw body, keyed with the secret shown once when you saved the webhook. Compare it in constant time and reject requests older than five minutes. Only public HTTPS addresses are accepted.

= How is the security health status decided? =

By fixed rules listed under "How this is determined" on the dashboard. A failed critical rule means "Action required", a failed high or medium rule "Needs attention", and rules that could not run yet "Not fully checked yet". Passing every rule is not a guarantee.

= Will the hardening measures break my site? =

They are off until you turn them on, and the screen lists possible side effects before you confirm. All of them are undone by turning them off, except that browsers remember HSTS for up to 180 days. NSOL Security Monitor never edits wp-config.php and never changes file permissions. The two optional .htaccess rules (no PHP in uploads, no folder listings) are written inside a marked block; the site is requested right after the change, and the block is removed automatically if the site returns server errors. They are removed when you delete the plugin. On Nginx, the screen shows the configuration to give to your host instead.

== Screenshots ==

1. Dashboard: security health from published rules, recommended next steps and the age of signatures and vulnerability data.
2. Findings: what scans reported, with severity and type. Nothing is called malware without a matching signature.
3. A finding with its evidence: the matching line, rule, confidence, file hash and the actions available.
4. Malware scans: quick, full, core, plugin, theme, uploads, custom and targeted scans.
5. File integrity: changes since the recorded baseline, with their risk.
6. Login security: failed logins, lockouts, two-factor status and recommendations.
7. Vulnerabilities: known vulnerabilities, available updates and closed or abandoned plugins.
8. Hardening checklist: optional, reversible measures, each with its risk and side effects.
9. Activity log: an overview of security events with filters and CSV/JSON export.
10. Security reports for a period, ready to print to PDF.

== Changelog ==

= 1.0.0 =
* No background work and no requests to any server after activation: scheduled checks start only once an administrator completes the setup wizard or saves the settings.
* Boots on `init`, so translations are never loaded too early (no notices with WP_DEBUG).
* File locations come from WordPress's configuration (content, plugins, themes and uploads folders, and the site root in subdirectory installs) instead of fixed paths. Full and custom scans include folders configured outside the WordPress folder.
* Hardening checks skip the remaining requests when the site cannot request its own pages, instead of waiting for each to time out.
* Security audit and release testing. No critical vulnerabilities were found; every REST route refuses anonymous users and subscribers.
* Stored file copies redact every secret in wp-config.php, however its value is written. Quarantine data is kept under wp-content/uploads/nsol-security-monitor/. The plugin no longer writes downloaded files or test scripts to your site, and WP-CLI output goes to standard output only.
* Fixed: the daily hardening check and the hardening REST endpoint failed in background requests.
* Fixed: `wp nsolsm scan --path` and `wp nsolsm events --user` collided with WP-CLI's own options. They are now `--paths` and `--actor`.
* Fixed: on sites already using most of their PHP memory, background scans could stop making progress or run out of memory. Files that cannot be inspected safely are reported as "Not fully inspected", never as clean.
* Fixed: temporary files from quarantine downloads are removed even when the download is interrupted.
* Four new malware signatures (callbacks fed with request input, include of an image or icon file, request-controlled function names, SEO cloaking). Recommended actions no longer say quarantine is unavailable.
* Faster front end: NSOL Security Monitor adds no database queries to normal page views on single sites, and loads fewer files.
* Stricter checks on unexpected request input.

= 0.9.0 =
* Dashboard: security health status from published rules (no score), recommended next steps, quick actions, and the age of signatures and vulnerability data.
* Setup wizard: environment check, protection settings, file baseline and a first scan. Scans started there never quarantine automatically.
* Security reports (HTML, print to PDF) for any period up to a year, from the Reports screen or `wp nsolsm report`.
* Read-only status endpoint for agencies (`/nsolsm/v1/status`) and `wp nsolsm health`.
* Add-on API and licence-provider interface for separately distributed extensions. The free plugin has no licence checks.

= 0.8.0 =
* Alerts and notifications: dashboard, email, Slack and signed webhooks with per-channel severity, duplicate suppression, hourly email limit, retries, test buttons and a notification history. Vulnerability and automatic quarantine summaries use the same recipients and channels.
* Hardening checklist with 22 checks, each explaining the issue, risk, fix, reversibility and side effects; daily re-check with alerts when something gets worse.
* Optional reversible measures: file editor off, security headers, HSTS, hidden REST user list and version tag, blocked `?author=N` scans; Apache rules for PHP in uploads and folder listings with automatic rollback.
* WP-CLI: `wp nsolsm notify` and `wp nsolsm hardening`.


= 0.7.0 =
* Activity log: new events for important site settings (registration, default role, admin email, site address), role capability changes, email changes, password reset requests, application passwords, network administrators, and probing (refused REST API requests, username discovery).
* Timeline grouped by day with an overview panel, daily chart and top events, addresses and users; filters by category, user, affected object and quick date ranges; one-click pivots; filters kept in the page address.
* CSV and JSON export (screen and `wp nsolsm events-export`) with formula-injection protection, recorded in the log.
* Longer retention for high and critical events, personal data export and erasure, suggested privacy policy text, and more filters for `wp nsolsm events`.

= 0.6.0 =
* Quarantine and recovery: encrypted, integrity-checked quarantine storage, a verify-before-delete workflow, risk checks with explicit confirmations, and automatic rollback when the site breaks.
* Restore with integrity, destination and conflict checks (conflicting files are quarantined first), malware override, false-positive marking, comparison, verification, protected downloads, permanent deletion and recovery history.
* Optional automatic quarantine of high-confidence known malware after scans (off by default), email summary, exclusion of paths from scans.
* Emergency recovery via WP-CLI or the `NSOLSM_RESTORE` constant, Quarantine screen, dashboard card, REST endpoints and `wp nsolsm quarantine` commands.

= 0.5.0 =
* Vulnerability monitoring for WordPress core, plugins and themes (active and inactive) with a provider system: WordPress.org release security status built in, Wordfence Intelligence with your own free API key.
* Findings with product, installed version, affected range, identifier, severity, publication date, source, fixed version and reference link; automatic resolution and reopening; ignore with note; one year of history.
* Outdated, closed (WordPress.org) and abandoned software with update recommendations.
* Daily and post-update checks in the background, cached data with freshness and stale-data warnings, email alerts, dashboard card, REST endpoints and `wp nsolsm vuln` commands.

= 0.4.0 =
* Login protection: failed login limits per address with escalating lockouts, username delays instead of account lockouts, allow-list, manual blocks, generic login errors. Covers the login form, XML-RPC, application passwords and two-factor codes.
* Two-factor authentication (TOTP) with QR setup, backup codes, encrypted secrets, replay protection, required roles with a grace period, admin reset, and refusal of password-only XML-RPC and REST logins for two-factor accounts.
* Login Security screen: lockouts, failed attempts, targeted accounts, accounts with two-factor and session status, login history, recommendations and emergency access instructions.
* New-login email alerts, logins after many failures, detection of administrators created or promoted outside WordPress, XML-RPC and application password controls.
* `NSOLSM_SAFE_MODE` constant and `wp nsolsm login` / `wp nsolsm 2fa` commands for emergency access.

= 0.3.0 =
* File integrity monitoring: SHA-256 baseline of core, plugins, themes, configuration, drop-ins, uploads (risky files or all) and custom folders; detection of new, modified and deleted files and permission changes; risk levels with reasons.
* Update correlation: plugin, theme and core updates, installs and deletions are recorded and linked to the file changes they caused. WordPress.org plugins are verified with official checksums and accepted automatically.
* Change review: trust, investigate, bulk trust by update, automatic closing when files are restored, repeatedly changed file detection, change history per file.
* Comparison view with secret redaction, scheduled and post-update checks, exclusion rules, baseline rebuild, dashboard card, REST endpoints and `wp nsolsm integrity` commands.

= 0.2.0 =
* Malware scanner: signed signature database, tokenizer-based heuristics, WordPress core verification, location checks, eight scan types, background processing, cancellation, scan history and reports.
* Findings with evidence, confidence, recommendations, false-positive and ignore decisions tied to file hashes, and automatic resolution.
* Scheduled scans, scanner settings, dashboard scanner overview, WP-CLI scan commands.

= 0.1.0 =
* Foundation release: security activity log, dashboard, settings, diagnostics, REST API and WP-CLI commands.

== Upgrade Notice ==

= 1.0.0 =
First stable release: security fixes found during the release audit, new malware signatures and a faster front end. The WP-CLI options `scan --path` and `events --user` are renamed to `--paths` and `--actor`.

= 0.9.0 =
Adds a security health status, a setup wizard, security reports and a status endpoint for agencies. No settings change on update.

= 0.8.0 =
Adds alerts (dashboard, email, Slack, webhook) and a hardening checklist. Vulnerability alert recipients move to Settings > Notifications and now receive all high and critical alerts.

= 0.7.0 =
Expands the activity log with more security events, an overview, export and privacy tools. High and critical events are now kept for 365 days by default (Settings > Activity log).

= 0.6.0 =
Adds quarantine and recovery. Nothing is quarantined automatically unless you turn on automatic quarantine of known malware under Settings > Quarantine.

= 0.5.0 =
Adds vulnerability monitoring. Checks contact WordPress.org for release and directory information. Add your own free Wordfence Intelligence API key under NSOL Security Monitor > Vulnerabilities to check plugins and themes for known vulnerabilities.

= 0.4.0 =
Adds failed login limits (on by default: 5 failures in 15 minutes lock an address for 15 minutes) and optional two-factor authentication. Add your office address to the allow-list under Settings > Login security if many people log in from it.

= 0.3.0 =
Adds file integrity monitoring. The first check records a baseline about ten minutes after updating. Checks contact WordPress.org for official plugin checksums.

= 0.2.0 =
Adds the malware scanner. Quick, full and core scans contact WordPress.org to download official core checksums.

= 0.1.0 =
First release.
