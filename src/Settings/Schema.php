<?php
/**
 * Declarative settings schema.
 *
 * Every setting is declared here with type, default and bounds. The settings
 * service and REST API validate strictly against this schema and reject
 * unknown keys, so the UI can never write arbitrary options.
 *
 * Later modules append their sections through the `nsolsm_settings_schema`
 * filter.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Settings;

use NsolSecurityMonitor\Core\Paths;
use NsolSecurityMonitor\Notifications\NotificationTypes;

defined( 'ABSPATH' ) || exit;

final class Schema {

	/** @var array<string, array<string, mixed>>|null */
	private ?array $cache = null;

	/**
	 * @return array<string, array{label: string, description: string, fields: array<string, array<string, mixed>>}>
	 */
	public function sections(): array {
		if ( null !== $this->cache ) {
			return $this->cache;
		}

		$sections = array(
			'network'         => array(
				'label'       => __( 'Network & IP detection', 'nsol-security-monitor' ),
				'description' => __( 'How NSOL Security Monitor determines the visitor IP address. Wrong settings let attackers spoof their IP, so only trust proxy headers when your site is really behind that proxy.', 'nsol-security-monitor' ),
				'fields'      => array(
					'ip_source'       => array(
						'type'    => 'enum',
						'default' => 'remote_addr',
						'options' => array(
							'remote_addr'     => __( 'Direct connection (REMOTE_ADDR) - safest default', 'nsol-security-monitor' ),
							'cloudflare'      => __( 'Cloudflare (CF-Connecting-IP, only from trusted proxies)', 'nsol-security-monitor' ),
							'x_forwarded_for' => __( 'Reverse proxy / load balancer (X-Forwarded-For)', 'nsol-security-monitor' ),
							'x_real_ip'       => __( 'Reverse proxy (X-Real-IP)', 'nsol-security-monitor' ),
						),
						'label'   => __( 'IP address source', 'nsol-security-monitor' ),
						'help'    => __( 'Proxy headers are honoured only when the request arrives from an address in the trusted proxies list.', 'nsol-security-monitor' ),
					),
					'trusted_proxies' => array(
						'type'    => 'ip_list',
						'default' => array(),
						'max'     => 200,
						'label'   => __( 'Trusted proxies', 'nsol-security-monitor' ),
						'help'    => __( 'One IP address or CIDR range per line, e.g. 10.0.0.0/8.', 'nsol-security-monitor' ),
					),
				),
			),
			'logging'         => array(
				'label'       => __( 'Activity log', 'nsol-security-monitor' ),
				'description' => __( 'What security events store and how long they are kept. IP addresses are personal data in many jurisdictions; keep only what you need.', 'nsol-security-monitor' ),
				'fields'      => array(
					'retention_days'           => array(
						'type'    => 'int',
						'default' => 90,
						'min'     => 7,
						'max'     => 730,
						'label'   => __( 'Keep events for (days)', 'nsol-security-monitor' ),
						'help'    => __( 'Older events are deleted by the daily maintenance task.', 'nsol-security-monitor' ),
					),
					'retention_days_important' => array(
						'type'    => 'int',
						'default' => 365,
						'min'     => 7,
						'max'     => 3650,
						'label'   => __( 'Keep high and critical events for (days)', 'nsol-security-monitor' ),
						'help'    => __( 'Serious events (new administrators, malware, lockouts, changed site addresses) are often investigated months later. If this is shorter than the general period, the general period applies.', 'nsol-security-monitor' ),
					),
					'ip_storage'               => array(
						'type'    => 'enum',
						'default' => 'full',
						'options' => array(
							'full'       => __( 'Full IP address', 'nsol-security-monitor' ),
							'anonymized' => __( 'Anonymized (last octet / last 80 bits removed)', 'nsol-security-monitor' ),
							'none'       => __( 'Do not store IP addresses', 'nsol-security-monitor' ),
						),
						'label'   => __( 'IP address storage', 'nsol-security-monitor' ),
						'help'    => __( 'Anonymized or disabled IP storage reduces investigative value but improves privacy.', 'nsol-security-monitor' ),
					),
					'store_user_agent'         => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Store browser user agent', 'nsol-security-monitor' ),
						'help'    => __( 'Truncated to 255 characters.', 'nsol-security-monitor' ),
					),
					'detect_probes'            => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Report probing by visitors who are not logged in', 'nsol-security-monitor' ),
						'help'    => __( 'Logs one event when an address gets many REST API requests refused, or looks up many user accounts (user list, author archives), within ten minutes. Single requests are never logged.', 'nsol-security-monitor' ),
					),
				),
			),
			'scanner'         => array(
				'label'       => __( 'Malware scanner', 'nsol-security-monitor' ),
				'description' => __( 'What the scanner inspects and when. Scans run in the background in small time-limited chunks, so they do not slow down visitors.', 'nsol-security-monitor' ),
				'fields'      => array(
					'schedule'         => array(
						'type'    => 'enum',
						'default' => 'off',
						'options' => array(
							'off'    => __( 'Off (manual scans only)', 'nsol-security-monitor' ),
							'daily'  => __( 'Daily', 'nsol-security-monitor' ),
							'weekly' => __( 'Weekly', 'nsol-security-monitor' ),
						),
						'label'   => __( 'Scheduled scans', 'nsol-security-monitor' ),
						'help'    => __( 'Requires a working WP-Cron or a server cron calling wp-cron.php.', 'nsol-security-monitor' ),
					),
					'scheduled_type'   => array(
						'type'    => 'enum',
						'default' => 'quick',
						'options' => array(
							'quick' => __( 'Quick scan (core, recently changed files, uploads)', 'nsol-security-monitor' ),
							'full'  => __( 'Full website scan', 'nsol-security-monitor' ),
						),
						'label'   => __( 'Scheduled scan type', 'nsol-security-monitor' ),
					),
					'max_file_size_mb' => array(
						'type'    => 'int',
						'default' => 10,
						'min'     => 1,
						'max'     => 50,
						'label'   => __( 'Maximum file size (MB)', 'nsol-security-monitor' ),
						'help'    => __( 'Larger files are listed as "not scanned" in the scan report rather than silently ignored.', 'nsol-security-monitor' ),
					),
					'extensions'       => array(
						'type'    => 'token_list',
						'default' => array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'inc', 'js', 'html', 'htm', 'svg' ),
						'max'     => 40,
						'label'   => __( 'File types to scan', 'nsol-security-monitor' ),
						'help'    => __( 'File extensions, one per line, without the dot.', 'nsol-security-monitor' ),
					),
					'check_images'     => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Check images for hidden PHP code', 'nsol-security-monitor' ),
						'help'    => __( 'Inspects the start and end of image files in full and uploads scans. .ico files are always checked.', 'nsol-security-monitor' ),
					),
					'heuristics'       => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Heuristic analysis', 'nsol-security-monitor' ),
						'help'    => __( 'Scores suspicious code patterns in PHP files. Heuristic findings are never labelled as confirmed malware.', 'nsol-security-monitor' ),
					),
					'excluded_paths'   => array(
						'type'    => 'path_list',
						'default' => Paths::relative_children( Paths::content_dir(), array( 'cache', 'upgrade', 'upgrade-temp-backup' ) ),
						'max'     => 100,
						'label'   => __( 'Excluded paths', 'nsol-security-monitor' ),
						'help'    => __( 'Paths relative to the WordPress root, one per line. Excluded paths are not scanned at all, so keep this list short.', 'nsol-security-monitor' ),
					),
				),
			),
			'integrity'       => array(
				'label'       => __( 'File integrity', 'nsol-security-monitor' ),
				'description' => __( 'Which files are watched for changes, and when. The first check records a baseline; later checks compare every file with it. Changes made by WordPress updates are recognised and, where WordPress.org publishes checksums, verified automatically.', 'nsol-security-monitor' ),
				'fields'      => array(
					'schedule'            => array(
						'type'    => 'enum',
						'default' => 'daily',
						'options' => array(
							'off'        => __( 'Off (manual checks only)', 'nsol-security-monitor' ),
							'hourly'     => __( 'Hourly', 'nsol-security-monitor' ),
							'twicedaily' => __( 'Twice daily', 'nsol-security-monitor' ),
							'daily'      => __( 'Daily', 'nsol-security-monitor' ),
						),
						'label'   => __( 'Scheduled integrity checks', 'nsol-security-monitor' ),
						'help'    => __( 'Checks compare file sizes, timestamps and permissions and only re-read files that look different, so they are light enough to run often. Requires a working WP-Cron.', 'nsol-security-monitor' ),
					),
					'full_rehash_days'    => array(
						'type'    => 'int',
						'default' => 7,
						'min'     => 1,
						'max'     => 30,
						'label'   => __( 'Re-read every file every (days)', 'nsol-security-monitor' ),
						'help'    => __( 'Timestamps can be faked. Periodically every file is hashed again, which catches changes that kept the same size and timestamps.', 'nsol-security-monitor' ),
					),
					'check_after_updates' => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Check files shortly after updates and installs', 'nsol-security-monitor' ),
						'help'    => __( 'Runs a check two minutes after WordPress, a plugin or a theme is updated or installed, so the changes are matched to the update while it is fresh.', 'nsol-security-monitor' ),
					),
					'auto_trust'          => array(
						'type'    => 'enum',
						'default' => 'verified',
						'options' => array(
							'verified' => __( 'Only changes verified against WordPress.org checksums', 'nsol-security-monitor' ),
							'updates'  => __( 'Also unverifiable changes made during a WordPress update or install', 'nsol-security-monitor' ),
						),
						'label'   => __( 'Accept automatically', 'nsol-security-monitor' ),
						'help'    => __( 'Premium and custom plugins and themes have no public checksums. With the first option their update changes are listed for review, grouped by update; with the second they are accepted when they happened during an update. PHP files in the uploads folder are never accepted automatically.', 'nsol-security-monitor' ),
					),
					'wporg_checksums'     => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Verify WordPress.org plugins against official checksums', 'nsol-security-monitor' ),
						'help'    => __( 'Downloads the published checksums of each installed plugin version from downloads.wordpress.org, only for plugins that WordPress itself lists as coming from WordPress.org. Modified files are then identified exactly and genuine updates are accepted automatically.', 'nsol-security-monitor' ),
					),
					'monitor_core'        => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Monitor WordPress core and configuration files', 'nsol-security-monitor' ),
						'help'    => __( 'wp-admin, wp-includes, files in the WordPress folder (including wp-config.php and .htaccess) and wp-config.php one level above it.', 'nsol-security-monitor' ),
					),
					'monitor_plugins'     => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Monitor plugins and must-use plugins', 'nsol-security-monitor' ),
					),
					'monitor_themes'      => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Monitor themes', 'nsol-security-monitor' ),
					),
					'monitor_content'     => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Monitor files directly in the content folder (wp-content)', 'nsol-security-monitor' ),
						'help'    => __( 'Drop-ins such as object-cache.php and advanced-cache.php run on every request and are a common hiding place.', 'nsol-security-monitor' ),
					),
					'monitor_uploads'     => array(
						'type'    => 'enum',
						'default' => 'risky',
						'options' => array(
							'off'   => __( 'Do not monitor', 'nsol-security-monitor' ),
							'risky' => __( 'Code and configuration files only (PHP, scripts, HTML, SVG, .htaccess)', 'nsol-security-monitor' ),
							'all'   => __( 'All files, including media', 'nsol-security-monitor' ),
						),
						'label'   => __( 'Uploads folder', 'nsol-security-monitor' ),
						'help'    => __( 'Media uploads change all the time, so by default only file types that can run code are watched.', 'nsol-security-monitor' ),
					),
					'custom_paths'        => array(
						'type'    => 'path_list',
						'default' => array(),
						'max'     => 20,
						'label'   => __( 'Additional folders to monitor', 'nsol-security-monitor' ),
						'help'    => __( 'Folders inside the WordPress folder, relative to it, one per line.', 'nsol-security-monitor' ),
					),
					'excluded'            => array(
						'type'    => 'pattern_list',
						'default' => array_merge(
							Paths::relative_children( Paths::content_dir(), array( 'cache', 'upgrade', 'upgrade-temp-backup', 'wflogs', 'updraft', 'ai1wm-backups', 'et-cache' ) ),
							Paths::relative_children( Paths::uploads_basedir(), array( 'wc-logs' ) ),
							array( '*.log', 'error_log', '.DS_Store', '*.tmp', '*.swp' )
						),
						'max'     => 100,
						'label'   => __( 'Exclusions', 'nsol-security-monitor' ),
						'help'    => __( 'One per line. A path relative to the WordPress folder excludes that file or folder (wp-content/cache). A name without a slash matches that file or folder name in every folder (error_log); * and ? are wildcards (*.log). A pattern with a slash and a wildcard matches the whole relative path (wp-content/uploads/*/cache). Keep caches, logs and backups out to avoid noise.', 'nsol-security-monitor' ),
					),
					'keep_copies'         => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Keep copies of text files for comparison', 'nsol-security-monitor' ),
						'help'    => __( 'Stores compressed copies of small text files (up to 256 KB) that have no public original, such as configuration files, premium and custom plugins and themes, so you can see exactly what changed. Passwords and keys in configuration files are removed before storing. Copies are kept in your database only.', 'nsol-security-monitor' ),
					),
					'copies_limit_mb'     => array(
						'type'    => 'int',
						'default' => 25,
						'min'     => 1,
						'max'     => 500,
						'label'   => __( 'Storage limit for copies (MB, compressed)', 'nsol-security-monitor' ),
						'help'    => __( 'When the limit is reached no further copies are stored; comparisons for those files show only the current content.', 'nsol-security-monitor' ),
					),
				),
			),
			'login'           => array(
				'label'       => __( 'Login security', 'nsol-security-monitor' ),
				'description' => __( 'Brute-force protection, two-factor authentication and login alerts. Lockouts apply to IP addresses only, never to accounts, so an attacker cannot lock a real user out. If you are ever locked out, see "Emergency access" on the Login Security screen or in the plugin documentation.', 'nsol-security-monitor' ),
				'fields'      => array(
					'protection'         => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Limit failed login attempts', 'nsol-security-monitor' ),
						'help'    => __( 'Temporarily blocks login attempts from an IP address after too many failures. Applies to the login page, XML-RPC, application passwords and any login form that uses the standard WordPress login functions (for example WooCommerce).', 'nsol-security-monitor' ),
					),
					'max_attempts'       => array(
						'type'    => 'int',
						'default' => 5,
						'min'     => 2,
						'max'     => 50,
						'label'   => __( 'Failed attempts before a lockout', 'nsol-security-monitor' ),
					),
					'window_minutes'     => array(
						'type'    => 'int',
						'default' => 15,
						'min'     => 1,
						'max'     => 1440,
						'label'   => __( 'Counting period (minutes)', 'nsol-security-monitor' ),
						'help'    => __( 'Failures older than this are not counted.', 'nsol-security-monitor' ),
					),
					'lockout_minutes'    => array(
						'type'    => 'int',
						'default' => 15,
						'min'     => 1,
						'max'     => 1440,
						'label'   => __( 'First lockout duration (minutes)', 'nsol-security-monitor' ),
						'help'    => __( 'A second lockout of the same address within 24 hours lasts four times as long.', 'nsol-security-monitor' ),
					),
					'long_lockout_hours' => array(
						'type'    => 'int',
						'default' => 24,
						'min'     => 1,
						'max'     => 720,
						'label'   => __( 'Lockout duration for repeated attacks (hours)', 'nsol-security-monitor' ),
						'help'    => __( 'Used from the third lockout of the same address within 24 hours.', 'nsol-security-monitor' ),
					),
					'username_threshold' => array(
						'type'    => 'int',
						'default' => 5,
						'min'     => 2,
						'max'     => 100,
						'label'   => __( 'Slow down attempts on one username after this many failures', 'nsol-security-monitor' ),
						'help'    => __( 'Attacks spread over many IP addresses are slowed per username instead: after this many failures in the counting period, each further attempt on that username must wait a few seconds (doubling up to one minute). The account itself is never locked.', 'nsol-security-monitor' ),
					),
					'allowlist'          => array(
						'type'    => 'ip_list',
						'default' => array(),
						'max'     => 200,
						'label'   => __( 'Never lock out these addresses', 'nsol-security-monitor' ),
						'help'    => __( 'One IP address or CIDR range per line, for example your office. Keep the list short: these addresses can guess passwords without limit.', 'nsol-security-monitor' ),
					),
					'generic_errors'     => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Use one error message for wrong usernames and wrong passwords', 'nsol-security-monitor' ),
						'help'    => __( 'WordPress normally says whether a username exists. A single message makes guessing usernames harder.', 'nsol-security-monitor' ),
					),
					'alert_new_login'    => array(
						'type'    => 'enum',
						'default' => 'privileged',
						'options' => array(
							'off'        => __( 'Off (record in the activity log only)', 'nsol-security-monitor' ),
							'privileged' => __( 'Email administrators, editors and shop managers', 'nsol-security-monitor' ),
							'all'        => __( 'Email every user', 'nsol-security-monitor' ),
						),
						'label'   => __( 'Email users about logins from a new network or browser', 'nsol-security-monitor' ),
						'help'    => __( 'The email goes to the account owner and shows the time, browser and IP address. Nothing is sent for the first recorded login of an account.', 'nsol-security-monitor' ),
					),
					'twofa_roles'        => array(
						'type'    => 'multi_enum',
						'default' => array(),
						'options' => self::role_options(),
						'label'   => __( 'Require two-factor authentication for these roles', 'nsol-security-monitor' ),
						'help'    => __( 'Every user can turn on two-factor authentication under Users > Two-Factor Authentication. Users in the selected roles must set it up; after the grace period they can only reach the setup screen in the dashboard until they do.', 'nsol-security-monitor' ),
					),
					'twofa_grace_days'   => array(
						'type'    => 'int',
						'default' => 7,
						'min'     => 0,
						'max'     => 60,
						'label'   => __( 'Grace period for required two-factor setup (days)', 'nsol-security-monitor' ),
					),
					'xmlrpc'             => array(
						'type'    => 'enum',
						'default' => 'default',
						'options' => array(
							'default'    => __( 'WordPress default (users with two-factor authentication are always refused)', 'nsol-security-monitor' ),
							'block_auth' => __( 'Refuse all logins through XML-RPC (pingbacks keep working)', 'nsol-security-monitor' ),
							'disable'    => __( 'Turn XML-RPC off completely', 'nsol-security-monitor' ),
						),
						'label'   => __( 'XML-RPC', 'nsol-security-monitor' ),
						'help'    => __( 'XML-RPC is an old remote interface used by some apps and services (for example the Jetpack connection uses its own authentication and is not affected by refusing logins). It is a common target for password guessing.', 'nsol-security-monitor' ),
					),
					'app_passwords'      => array(
						'type'    => 'enum',
						'default' => 'allow',
						'options' => array(
							'allow'   => __( 'Allowed (WordPress default)', 'nsol-security-monitor' ),
							'disable' => __( 'Turned off for everyone', 'nsol-security-monitor' ),
						),
						'label'   => __( 'Application passwords', 'nsol-security-monitor' ),
						'help'    => __( 'Application passwords let apps and scripts use the REST API. They are separate random passwords that bypass two-factor authentication by design and can be revoked individually on each profile page. Turn them off if nothing on your site uses them.', 'nsol-security-monitor' ),
					),
				),
			),
			'vulnerabilities' => array(
				'label'       => __( 'Vulnerability monitoring', 'nsol-security-monitor' ),
				'description' => __( 'Checks installed WordPress, plugins and themes against known vulnerabilities and WordPress.org status once a day. Matching plugin and theme vulnerabilities needs a vulnerability database; add your own free Wordfence Intelligence API key on the Vulnerabilities screen. Without it, NSOL Security Monitor still checks WordPress core security releases, available updates and plugins closed or no longer updated on WordPress.org.', 'nsol-security-monitor' ),
				'fields'      => array(
					'enabled'               => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Check for vulnerabilities daily', 'nsol-security-monitor' ),
						'help'    => __( 'Contacts WordPress.org (and Wordfence, if a key is set) once a day. Requires a working WP-Cron. Manual checks remain available when this is off.', 'nsol-security-monitor' ),
					),
					'wporg_lookups'         => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Look up plugins and themes in the WordPress.org directory', 'nsol-security-monitor' ),
						'help'    => __( 'Finds plugins that were closed on WordPress.org (for example for a security issue) and software that has not been updated for a long time. Sends only plugin and theme folder names to api.wordpress.org.', 'nsol-security-monitor' ),
					),
					'abandoned_years'       => array(
						'type'    => 'int',
						'default' => 2,
						'min'     => 1,
						'max'     => 10,
						'label'   => __( 'Flag software not updated for (years)', 'nsol-security-monitor' ),
						'help'    => __( 'Based on the last update date in the WordPress.org directory. Software from other sources cannot be judged.', 'nsol-security-monitor' ),
					),
					'include_informational' => array(
						'type'    => 'bool',
						'default' => false,
						'label'   => __( 'Include informational records', 'nsol-security-monitor' ),
						'help'    => __( 'Some databases publish informational entries (for example hardening notes) that are not exploitable vulnerabilities.', 'nsol-security-monitor' ),
					),
					'notify'                => array(
						'type'    => 'enum',
						'default' => 'high',
						'options' => array(
							'off'      => __( 'Off', 'nsol-security-monitor' ),
							'critical' => __( 'Critical only', 'nsol-security-monitor' ),
							'high'     => __( 'High and critical', 'nsol-security-monitor' ),
							'all'      => __( 'Every new finding', 'nsol-security-monitor' ),
						),
						'label'   => __( 'Alerts for new vulnerabilities', 'nsol-security-monitor' ),
						'help'    => __( 'Which new findings go into the one summary alert sent per check. Insecure WordPress versions and plugins closed for a security issue are always included unless alerts are off. Findings without a severity rating are sent only with "Every new finding". Recipients and channels are set under Notifications.', 'nsol-security-monitor' ),
					),
				),
			),
			'quarantine'      => array(
				'label'       => __( 'Quarantine', 'nsol-security-monitor' ),
				'description' => __( 'Quarantine moves a file into an encrypted, protected folder so it can no longer run, and keeps it so it can be restored. Every quarantine is checked: the copy is verified before the original is removed, and if the site stops working right afterwards the file is put back automatically.', 'nsol-security-monitor' ),
				'fields'      => array(
					'auto'   => array(
						'type'    => 'bool',
						'default' => false,
						'label'   => __( 'Automatically quarantine known malware', 'nsol-security-monitor' ),
						'help'    => __( 'After each scan, files matched by a high-confidence known malware signature (confidence 95 or more) are quarantined without waiting for you. Suspicious (heuristic) findings, WordPress core files, wp-config.php, files WordPress loads on every request and active plugin or theme main files are never quarantined automatically. Off by default.', 'nsol-security-monitor' ),
					),
					'notify' => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Alert me about automatic quarantines', 'nsol-security-monitor' ),
						'help'    => __( 'Sends one summary alert (to the recipients and channels set under Notifications) when files were quarantined automatically, including files that were put back because the site stopped working without them.', 'nsol-security-monitor' ),
					),
				),
			),
			'notifications'   => array(
				'label'       => __( 'Notifications', 'nsol-security-monitor' ),
				'description' => __( 'Where security alerts go. Each channel has a minimum severity. Repeats of the same alert are combined, and email and external channels are sent in the background and retried if delivery fails. Slack and webhook addresses are configured on the Notifications screen.', 'nsol-security-monitor' ),
				'fields'      => array(
					'dashboard_min_severity' => array(
						'type'    => 'enum',
						'default' => 'warning',
						'options' => NotificationTypes::threshold_options(),
						'label'   => __( 'Show on the NSOL Security Monitor dashboard', 'nsol-security-monitor' ),
						'help'    => __( 'Alerts at or above this severity are listed on the Notifications screen and counted on the menu. Unread high and critical alerts are also announced at the top of other admin screens.', 'nsol-security-monitor' ),
					),
					'email_enabled'          => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Send email alerts', 'nsol-security-monitor' ),
					),
					'email_min_severity'     => array(
						'type'    => 'enum',
						'default' => 'high',
						'options' => NotificationTypes::threshold_options(),
						'label'   => __( 'Email alerts from severity', 'nsol-security-monitor' ),
					),
					'email_recipients'       => array(
						'type'    => 'email_list',
						'default' => array(),
						'max'     => 10,
						'label'   => __( 'Email recipients', 'nsol-security-monitor' ),
						'help'    => __( 'One email address per line. Empty: the site administration email address. Only add people who may see security details of this site.', 'nsol-security-monitor' ),
					),
					'email_details'          => array(
						'type'    => 'bool',
						'default' => true,
						'label'   => __( 'Include details in emails', 'nsol-security-monitor' ),
						'help'    => __( 'Details can name user accounts, files and plugins. Turn this off if emails go to a shared or forwarded mailbox; the email then only says what kind of alert it is, with a link to sign in.', 'nsol-security-monitor' ),
					),
					'email_hourly_limit'     => array(
						'type'    => 'int',
						'default' => 20,
						'min'     => 1,
						'max'     => 200,
						'label'   => __( 'Maximum alert emails per hour', 'nsol-security-monitor' ),
						'help'    => __( 'Protects your mailbox and your mail server reputation during an attack. Alerts over the limit are not emailed but stay in the notification history.', 'nsol-security-monitor' ),
					),
					'slack_min_severity'     => array(
						'type'    => 'enum',
						'default' => 'high',
						'options' => NotificationTypes::threshold_options(),
						'label'   => __( 'Slack alerts from severity', 'nsol-security-monitor' ),
						'help'    => __( 'Used only when a Slack incoming webhook is configured on the Notifications screen.', 'nsol-security-monitor' ),
					),
					'webhook_min_severity'   => array(
						'type'    => 'enum',
						'default' => 'high',
						'options' => NotificationTypes::threshold_options(),
						'label'   => __( 'Webhook alerts from severity', 'nsol-security-monitor' ),
						'help'    => __( 'Used only when a webhook URL is configured on the Notifications screen.', 'nsol-security-monitor' ),
					),
					'external_details'       => array(
						'type'    => 'enum',
						'default' => 'summary',
						'options' => array(
							'summary' => __( 'Summary only: alert type, severity, site and link', 'nsol-security-monitor' ),
							'details' => __( 'Include the description (can name users, files and plugins)', 'nsol-security-monitor' ),
						),
						'label'   => __( 'Information sent to Slack and webhooks', 'nsol-security-monitor' ),
						'help'    => __( 'Chat channels and monitoring tools are often visible to more people than the site administrators. The summary never contains user names, IP addresses or file paths.', 'nsol-security-monitor' ),
					),
					'suppress_minutes'       => array(
						'type'    => 'int',
						'default' => 60,
						'min'     => 0,
						'max'     => 1440,
						'label'   => __( 'Combine repeated alerts for (minutes)', 'nsol-security-monitor' ),
						'help'    => __( 'The same alert about the same thing is sent once per period; repeats only increase its counter. A more severe repeat is always sent. 0 sends every alert.', 'nsol-security-monitor' ),
					),
					'disabled_types'         => array(
						'type'    => 'multi_enum',
						'default' => array(),
						'options' => NotificationTypes::configurable(),
						'label'   => __( 'Never notify about', 'nsol-security-monitor' ),
						'help'    => __( 'These alerts are not raised on any channel. The events are still recorded in the activity log.', 'nsol-security-monitor' ),
					),
				),
			),
			'hardening'       => array(
				'label'       => __( 'Hardening', 'nsol-security-monitor' ),
				'description' => __( 'Optional measures that reduce what an attacker can do. All are off by default, take effect immediately and are undone by turning them off; none of them edits wp-config.php or server files. The Hardening screen explains each one and checks your site.', 'nsol-security-monitor' ),
				'fields'      => array(
					'disable_file_editor' => array(
						'type'    => 'bool',
						'default' => false,
						'label'   => __( 'Turn off the plugin and theme file editor', 'nsol-security-monitor' ),
						'help'    => __( 'Removes the Theme File Editor and Plugin File Editor screens for everyone. Same effect as DISALLOW_FILE_EDIT in wp-config.php, without editing that file.', 'nsol-security-monitor' ),
					),
					'security_headers'    => array(
						'type'    => 'bool',
						'default' => false,
						'label'   => __( 'Send basic security headers', 'nsol-security-monitor' ),
						'help'    => __( 'X-Content-Type-Options: nosniff, X-Frame-Options: SAMEORIGIN and Referrer-Policy: strict-origin-when-cross-origin. Stops other sites from showing your pages in frames.', 'nsol-security-monitor' ),
					),
					'hsts'                => array(
						'type'    => 'bool',
						'default' => false,
						'label'   => __( 'Send Strict Transport Security (HSTS) on HTTPS', 'nsol-security-monitor' ),
						'help'    => __( 'Browsers remember it for 180 days and then refuse plain HTTP for this site, even after you turn this off. Turn on only when HTTPS works reliably everywhere on the site.', 'nsol-security-monitor' ),
					),
					'hide_generator'      => array(
						'type'    => 'bool',
						'default' => false,
						'label'   => __( 'Remove the WordPress version tag', 'nsol-security-monitor' ),
						'help'    => __( 'Removes the generator meta tag from pages and feeds. This hides the version number only; it does not make an outdated WordPress safe.', 'nsol-security-monitor' ),
					),
					'restrict_rest_users' => array(
						'type'    => 'bool',
						'default' => false,
						'label'   => __( 'Hide the REST API user list from visitors', 'nsol-security-monitor' ),
						'help'    => __( 'Visitors who are not allowed to list users get an error from /wp-json/wp/v2/users. Logged-in users can still read their own record.', 'nsol-security-monitor' ),
					),
					'block_author_scans'  => array(
						'type'    => 'bool',
						'default' => false,
						'label'   => __( 'Block username discovery through ?author=N', 'nsol-security-monitor' ),
						'help'    => __( 'Numeric author requests from visitors who are not logged in get "not found". Author pages at /author/name/ keep working.', 'nsol-security-monitor' ),
					),
				),
			),
			'advanced'        => array(
				'label'       => __( 'Advanced', 'nsol-security-monitor' ),
				'description' => __( 'Data handling when the plugin is removed.', 'nsol-security-monitor' ),
				'fields'      => array(
					'delete_data_on_uninstall' => array(
						'type'    => 'bool',
						'default' => false,
						'label'   => __( 'Delete all NSOL Security Monitor data when the plugin is deleted', 'nsol-security-monitor' ),
						'help'    => __( 'Removes tables, settings, logs, scan history, findings, the file integrity baseline and change history, lockouts, and every user\'s two-factor settings (users then log in with their password only).', 'nsol-security-monitor' ),
					),
				),
			),
		);

		/**
		 * Filters the settings schema. Modules add their own sections here.
		 *
		 * @param array<string, array<string, mixed>> $sections Settings sections.
		 */
		$filtered = apply_filters( 'nsolsm_settings_schema', $sections );

		$this->cache = is_array( $filtered ) ? $filtered : $sections;
		return $this->cache;
	}

	/**
	 * Roles for the two-factor requirement, keyed by role slug.
	 *
	 * @return array<string, string>
	 */
	private static function role_options(): array {
		if ( ! function_exists( 'wp_roles' ) ) {
			return array();
		}
		$out = array();
		foreach ( wp_roles()->get_names() as $slug => $name ) {
			$out[ (string) $slug ] = function_exists( 'translate_user_role' ) ? translate_user_role( (string) $name ) : (string) $name;
		}
		return $out;
	}

	/**
	 * @return array<string, array<string, mixed>>|null
	 */
	public function fields( string $section ): ?array {
		return $this->sections()[ $section ]['fields'] ?? null;
	}

	/**
	 * @return array<string, mixed>
	 */
	public function defaults( string $section ): array {
		$out = array();
		foreach ( $this->fields( $section ) ?? array() as $key => $field ) {
			$out[ $key ] = $field['default'] ?? null;
		}
		return $out;
	}

	/**
	 * Schema for the REST API / admin UI (labels, types, bounds; no values).
	 *
	 * @return array<string, mixed>
	 */
	public function public_schema(): array {
		return $this->sections();
	}
}
