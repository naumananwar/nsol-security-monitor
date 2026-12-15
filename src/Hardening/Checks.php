<?php
/**
 * Hardening checklist.
 *
 * Every check reports what it found and, when something can be improved:
 * the issue, the risk, a suggested fix, whether the fix can be undone and
 * what it could break. Checks only read configuration and request the site
 * as an anonymous visitor would; the one exception is the "PHP in uploads"
 * test, which writes a harmless test file, requests it and deletes it
 * immediately.
 *
 * Statuses: pass, warning, fail, info (worth knowing, no clear right
 * answer) and unknown (could not be tested here).
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Hardening;

use NsolSecurityMonitor\Core\Paths;

use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Login\LoginMonitor;
use NsolSecurityMonitor\Login\TwoFactor\TwoFactorManager;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class Checks {

	public const PASS    = 'pass';
	public const WARNING = 'warning';
	public const FAIL    = 'fail';
	public const INFO    = 'info';
	public const UNKNOWN = 'unknown';

	/** End of security support per PHP branch (php.net/supported-versions). */
	public const PHP_EOL = array(
		'8.1' => '2025-12-31',
		'8.2' => '2026-12-31',
		'8.3' => '2027-12-31',
		'8.4' => '2028-12-31',
		'8.5' => '2029-12-31',
	);

	public const DEFAULT_SALT = 'put your unique phrase here';

	/** Files that should never be downloadable from the web root. */
	public const SENSITIVE_FILES = array( '.env', '.git/HEAD', '.svn/entries', 'wp-config.php.bak', 'wp-config.php.old', 'wp-config.php.orig', 'wp-config.php.save', 'wp-config.php~', 'wp-config.bak', 'wp-config.old', 'wp-config.txt', '.wp-config.php.swp', 'phpinfo.php', 'info.php', 'debug.log', 'error_log', 'backup.sql', 'database.sql', 'dump.sql', 'db.sql', 'backup.zip', 'site.zip', 'www.zip', 'public_html.zip' );

	public function __construct(
		private Settings $settings,
		private TwoFactorManager $twofa,
		private ServerRules $rules,
		private Probe $probe
	) {}

	/**
	 * Group labels in display order.
	 *
	 * @return array<string, string>
	 */
	public static function groups(): array {
		return array(
			'accounts' => __( 'Logins and accounts', 'nsol-security-monitor' ),
			'config'   => __( 'WordPress configuration', 'nsol-security-monitor' ),
			'server'   => __( 'Server and files', 'nsol-security-monitor' ),
			'exposure' => __( 'Information visible to visitors', 'nsol-security-monitor' ),
		);
	}

	/**
	 * Run every check.
	 *
	 * @param bool $network Run checks that request the site over HTTP.
	 * @return list<array<string, mixed>>
	 */
	public function run( bool $network = true ): array {
		$out = array(
			$this->admin_accounts(),
			$this->admin_twofa(),
			$this->xmlrpc(),
			$this->registration(),
			$this->file_editor(),
			$this->debug_display(),
			$this->salts(),
			$this->database(),
			$this->auto_updates(),
			$this->php_version(),
			$this->inactive_plugins(),
			$this->https(),
			$this->file_permissions(),
		);
		if ( $network ) {
			$home  = $this->probe->get( home_url( '/' ) );
			$out[] = $this->security_headers( $home );
			$out[] = $this->hsts( $home );
			$out[] = $this->uploads_php();
			$out[] = $this->directory_listing();
			$out[] = $this->sensitive_files();
			$out[] = $this->debug_log();
			$out[] = $this->rest_users();
			$out[] = $this->author_scans();
			$out[] = $this->version_exposure( $home );
		}
		return $out;
	}

	/**
	 * @param array<string, mixed> $fields  issue, risk, fix, reversible, compatibility, action, details.
	 * @return array<string, mixed>
	 */
	private static function result( string $id, string $group, string $title, string $status, string $summary, array $fields = array() ): array {
		$severity = array(
			self::FAIL    => EventTypes::SEVERITY_HIGH,
			self::WARNING => EventTypes::SEVERITY_WARNING,
		)[ $status ] ?? EventTypes::SEVERITY_INFO;
		return array_merge(
			array(
				'id'            => $id,
				'group'         => $group,
				'title'         => $title,
				'status'        => $status,
				'severity'      => (int) ( $fields['severity'] ?? $severity ),
				'summary'       => $summary,
				'issue'         => '',
				'risk'          => '',
				'fix'           => '',
				'reversible'    => '',
				'compatibility' => '',
				'action'        => null,
				'details'       => array(),
			),
			array_diff_key( $fields, array( 'severity' => true ) )
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	private static function policy_action( string $policy, bool $enabled ): array {
		return array(
			'kind'    => 'policy',
			'policy'  => $policy,
			'enabled' => $enabled,
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	private static function setting_action( string $section, string $key, string $label ): array {
		return array(
			'kind'    => 'setting',
			'section' => $section,
			'key'     => $key,
			'label'   => $label,
		);
	}

	// ----- Logins and accounts -----

	/**
	 * @return array<string, mixed>
	 */
	public function admin_accounts(): array {
		$admins   = get_users(
			array(
				'role'   => 'administrator',
				'fields' => array( 'ID', 'user_login' ),
				'number' => 200,
			)
		);
		$count    = count( $admins );
		$named    = array();
		$inactive = array();
		$cutoff   = time() - 180 * DAY_IN_SECONDS;
		foreach ( $admins as $a ) {
			if ( in_array( strtolower( (string) $a->user_login ), array( 'admin', 'administrator', 'root', 'test' ), true ) ) {
				$named[] = (string) $a->user_login;
			}
			$last = (int) get_user_meta( (int) $a->ID, LoginMonitor::META_LAST_LOGIN, true );
			if ( $last > 0 && $last < $cutoff ) {
				$inactive[] = (string) $a->user_login;
			}
		}
		$problems = array();
		if ( $named ) {
			/* translators: %s: usernames. */
			$problems[] = sprintf( __( 'Easily guessed administrator usernames: %s.', 'nsol-security-monitor' ), implode( ', ', $named ) );
		}
		if ( $inactive ) {
			/* translators: %s: usernames. */
			$problems[] = sprintf( __( 'Administrators who have not logged in for over 180 days: %s.', 'nsol-security-monitor' ), implode( ', ', $inactive ) );
		}
		if ( $count > 5 ) {
			/* translators: %d: number of administrators. */
			$problems[] = sprintf( __( '%d administrator accounts.', 'nsol-security-monitor' ), $count );
		}
		/* translators: %d: number of administrators. */
		$summary = sprintf( _n( '%d administrator account.', '%d administrator accounts.', $count, 'nsol-security-monitor' ), $count );
		return self::result(
			'admin_accounts',
			'accounts',
			__( 'Administrator accounts', 'nsol-security-monitor' ),
			$problems ? self::WARNING : self::PASS,
			$problems ? implode( ' ', $problems ) : $summary,
			array(
				'issue'         => __( 'Every administrator account can take over the whole site. Unused accounts, generic names such as "admin" and a large number of administrators make that easier.', 'nsol-security-monitor' ),
				'risk'          => __( 'Generic usernames are the first ones attackers try. Forgotten accounts often keep old, reused passwords and nobody notices when they are misused.', 'nsol-security-monitor' ),
				'fix'           => __( 'Remove administrator accounts that are no longer needed (WordPress lets you assign their content to another user), give the others a lower role where possible, and replace a generic "admin" account with a personal one.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Role changes can be undone. Deleting a user cannot; give the account a lower role first if you are unsure.', 'nsol-security-monitor' ),
				'compatibility' => __( 'Check that no integration (for example a deployment tool or a service connection) logs in with an account before removing it.', 'nsol-security-monitor' ),
				'action'        => array(
					'kind'  => 'link',
					'url'   => admin_url( 'users.php?role=administrator' ),
					'label' => __( 'Review administrators', 'nsol-security-monitor' ),
				),
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function admin_twofa(): array {
		$admins  = get_users(
			array(
				'role'   => 'administrator',
				'fields' => array( 'ID', 'user_login' ),
				'number' => 200,
			)
		);
		$without = array();
		foreach ( $admins as $a ) {
			if ( ! $this->twofa->is_enabled( (int) $a->ID ) ) {
				$without[] = (string) $a->user_login;
			}
		}
		$required = in_array( 'administrator', $this->twofa->required_roles(), true );
		$status   = array() === $without ? self::PASS : ( $required ? self::WARNING : self::FAIL );
		return self::result(
			'admin_twofa',
			'accounts',
			__( 'Two-factor authentication for administrators', 'nsol-security-monitor' ),
			$status,
			array() === $without
				? __( 'Every administrator uses two-factor authentication.', 'nsol-security-monitor' )
				/* translators: 1: number, 2: usernames. */
				: sprintf( _n( '%1$d administrator logs in with a password only: %2$s.', '%1$d administrators log in with a password only: %2$s.', count( $without ), 'nsol-security-monitor' ), count( $without ), implode( ', ', array_slice( $without, 0, 10 ) ) ) . ( $required ? ' ' . __( 'Two-factor authentication is required for administrators; they will be asked to set it up.', 'nsol-security-monitor' ) : '' ),
			array(
				'issue'         => __( 'An administrator account protected only by a password is lost as soon as the password is guessed, reused from a breach or phished.', 'nsol-security-monitor' ),
				'risk'          => __( 'Stolen passwords are the most common way WordPress sites are taken over.', 'nsol-security-monitor' ),
				'fix'           => __( 'Ask each administrator to set up two-factor authentication on their profile, or require it for the Administrator role under Settings > Login security (users get a grace period to set it up).', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes. The requirement can be turned off, and an administrator can reset another user\'s two-factor authentication.', 'nsol-security-monitor' ),
				'compatibility' => __( 'Apps that log in with a password through XML-RPC stop working for those users; application passwords keep working.', 'nsol-security-monitor' ),
				'action'        => $required ? null : self::setting_action( 'login', 'twofa_roles', __( 'Open login settings', 'nsol-security-monitor' ) ),
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function xmlrpc(): array {
		$mode = (string) $this->settings->get( 'login', 'xmlrpc', 'default' );
		$jet  = defined( 'JETPACK__VERSION' );
		return self::result(
			'xmlrpc',
			'accounts',
			__( 'XML-RPC', 'nsol-security-monitor' ),
			'default' === $mode ? self::WARNING : self::PASS,
			array(
				'default'    => __( 'XML-RPC accepts password logins (users with two-factor authentication are refused).', 'nsol-security-monitor' ),
				'block_auth' => __( 'Logins through XML-RPC are refused.', 'nsol-security-monitor' ),
				'disable'    => __( 'XML-RPC is turned off.', 'nsol-security-monitor' ),
			)[ $mode ] ?? '',
			array(
				'issue'         => __( 'XML-RPC is an old remote interface. It lets software try many passwords per request.', 'nsol-security-monitor' ),
				'risk'          => __( 'Password guessing through XML-RPC is common. NsolSecurityMonitor\'s failed-login limit covers it, but refusing these logins removes the target entirely.', 'nsol-security-monitor' ),
				'fix'           => __( 'Choose "Refuse all logins through XML-RPC" under Settings > Login security. Pingbacks keep working. Turn it off completely only if nothing uses it.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, change the setting back at any time.', 'nsol-security-monitor' ),
				'compatibility' => $jet
					? __( 'Jetpack is active: its connection uses its own authentication and keeps working when logins are refused, but turning XML-RPC off completely breaks it.', 'nsol-security-monitor' )
					: __( 'Old mobile apps and some publishing tools log in through XML-RPC. The official WordPress app and the block editor use the REST API instead.', 'nsol-security-monitor' ),
				'action'        => 'default' === $mode ? self::setting_action( 'login', 'xmlrpc', __( 'Open login settings', 'nsol-security-monitor' ) ) : null,
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function registration(): array {
		$open = (bool) get_option( 'users_can_register' );
		$role = (string) get_option( 'default_role', 'subscriber' );
		$obj  = get_role( $role );
		$bad  = $obj && ( $obj->has_cap( 'edit_posts' ) || $obj->has_cap( 'upload_files' ) || $obj->has_cap( 'edit_users' ) || $obj->has_cap( 'manage_options' ) );
		if ( ! $open ) {
			$status  = self::PASS;
			$summary = __( 'Anyone can register: off.', 'nsol-security-monitor' );
		} elseif ( $bad ) {
			$status = self::FAIL;
			/* translators: %s: role name. */
			$summary = sprintf( __( 'Anyone can register and new accounts get the "%s" role, which can publish or upload content.', 'nsol-security-monitor' ), $role );
		} else {
			$status = self::INFO;
			/* translators: %s: role name. */
			$summary = sprintf( __( 'Anyone can register; new accounts get the "%s" role.', 'nsol-security-monitor' ), $role );
		}
		return self::result(
			'registration',
			'accounts',
			__( 'Open registration', 'nsol-security-monitor' ),
			$status,
			$summary,
			array(
				'severity'      => self::FAIL === $status ? EventTypes::SEVERITY_CRITICAL : null,
				'issue'         => __( 'When anyone can register, the default role decides what a stranger can do on your site.', 'nsol-security-monitor' ),
				'risk'          => __( 'A default role that can write posts or upload files lets anyone publish spam or upload files; attackers sometimes switch this setting after a break-in.', 'nsol-security-monitor' ),
				'fix'           => __( 'Under Settings > General, turn off "Anyone can register" if you do not need it, or set the new user default role to Subscriber (or your shop\'s Customer role).', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, both are ordinary settings.', 'nsol-security-monitor' ),
				'compatibility' => __( 'Shops, forums and membership sites need registration; they normally use a low role such as Customer or Subscriber.', 'nsol-security-monitor' ),
				'action'        => self::PASS === $status ? null : array(
					'kind'  => 'link',
					'url'   => admin_url( 'options-general.php' ),
					'label' => __( 'Open general settings', 'nsol-security-monitor' ),
				),
			)
		);
	}

	// ----- WordPress configuration -----

	/**
	 * @return array<string, mixed>
	 */
	public function file_editor(): array {
		$const  = defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT;
		$mods   = ! wp_is_file_mod_allowed( 'capability_edit_themes' );
		$policy = (bool) $this->settings->get( 'hardening', 'disable_file_editor', false );
		$off    = $const || $mods || $policy;
		return self::result(
			'file_editor',
			'config',
			__( 'Plugin and theme file editor', 'nsol-security-monitor' ),
			$off ? self::PASS : self::WARNING,
			$off
				? ( $policy && ! $const && ! $mods ? __( 'The file editor is turned off by NSOL Security Monitor.', 'nsol-security-monitor' ) : __( 'The file editor is turned off in wp-config.php.', 'nsol-security-monitor' ) )
				: __( 'Administrators can edit plugin and theme PHP code from the dashboard.', 'nsol-security-monitor' ),
			array(
				'issue'         => __( 'The built-in editor lets anyone with an administrator session change PHP code that runs on every page.', 'nsol-security-monitor' ),
				'risk'          => __( 'After stealing an administrator session, attackers commonly use the editor to plant a backdoor in a theme or plugin. A typo in the editor can also take the site down.', 'nsol-security-monitor' ),
				'fix'           => __( 'Turn the editor off. NSOL Security Monitor can do this without touching wp-config.php; developers should change code through files or version control instead.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, switch it back on here at any time.', 'nsol-security-monitor' ),
				'compatibility' => __( 'Only the Theme File Editor and Plugin File Editor screens disappear. Updates, the Customizer and Additional CSS keep working.', 'nsol-security-monitor' ),
				'action'        => $const || $mods ? null : self::policy_action( 'disable_file_editor', $policy ),
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function debug_display(): array {
		$debug   = defined( 'WP_DEBUG' ) && WP_DEBUG;
		$display = $debug && ( ! defined( 'WP_DEBUG_DISPLAY' ) || WP_DEBUG_DISPLAY );
		$env     = function_exists( 'wp_get_environment_type' ) ? wp_get_environment_type() : 'production';
		$dev     = in_array( $env, array( 'local', 'development' ), true );
		if ( ! $display ) {
			$status  = self::PASS;
			$summary = $debug ? __( 'Debug mode is on, but errors are not shown to visitors.', 'nsol-security-monitor' ) : __( 'Debug mode is off.', 'nsol-security-monitor' );
		} else {
			$status = $dev ? self::INFO : self::FAIL;
			/* translators: %s: environment type. */
			$summary = sprintf( __( 'PHP errors are shown on the page (WP_DEBUG and WP_DEBUG_DISPLAY). Environment type: %s.', 'nsol-security-monitor' ), $env );
		}
		return self::result(
			'debug_display',
			'config',
			__( 'Error messages shown to visitors', 'nsol-security-monitor' ),
			$status,
			$summary,
			array(
				'issue'         => __( 'With debug display on, PHP warnings and errors appear in the page, including file paths and sometimes database details.', 'nsol-security-monitor' ),
				'risk'          => __( 'Error output tells attackers where files are and which code is failing, and can leak data. It also breaks pages and REST responses for visitors.', 'nsol-security-monitor' ),
				'fix'           => __( 'In wp-config.php set WP_DEBUG to false on live sites. If you need logs, keep WP_DEBUG true and add define( \'WP_DEBUG_DISPLAY\', false ); with WP_DEBUG_LOG pointing to a file outside the web root.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, it is a line in wp-config.php. NSOL Security Monitor does not change wp-config.php for you.', 'nsol-security-monitor' ),
				'compatibility' => __( 'None for visitors. Developers lose on-screen errors and should read the log instead.', 'nsol-security-monitor' ),
			)
		);
	}

	/**
	 * Weak salt and key constants.
	 *
	 * @param array<string, mixed>|null $values Constant values (null: read the real ones).
	 * @return list<string> Names of missing, default or short keys.
	 */
	public static function weak_salts( ?array $values = null ): array {
		$names = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );
		$weak  = array();
		foreach ( $names as $n ) {
			$v = null === $values ? ( defined( $n ) ? (string) constant( $n ) : null ) : ( isset( $values[ $n ] ) ? (string) $values[ $n ] : null );
			if ( null === $v || strlen( $v ) < 32 || self::DEFAULT_SALT === $v ) {
				$weak[] = $n;
			}
		}
		return $weak;
	}

	/**
	 * @return array<string, mixed>
	 */
	public function salts(): array {
		$weak = self::weak_salts();
		return self::result(
			'salts',
			'config',
			__( 'Security keys and salts', 'nsol-security-monitor' ),
			$weak ? self::FAIL : self::PASS,
			$weak
				/* translators: %s: constant names. */
				? sprintf( __( 'Missing, default or too short: %s.', 'nsol-security-monitor' ), implode( ', ', $weak ) )
				: __( 'All eight keys and salts are set to long unique values.', 'nsol-security-monitor' ),
			array(
				'issue'         => __( 'WordPress signs login cookies with the keys and salts in wp-config.php.', 'nsol-security-monitor' ),
				'risk'          => __( 'With a default or empty value, login cookies can be forged far more easily.', 'nsol-security-monitor' ),
				'fix'           => __( 'Replace the eight AUTH_KEY … NONCE_SALT lines in wp-config.php with fresh values from https://api.wordpress.org/secret-key/1.1/salt/.', 'nsol-security-monitor' ),
				'reversible'    => __( 'The old lines can be put back, but changing keys logs every user out (which is also how you end stolen sessions).', 'nsol-security-monitor' ),
				'compatibility' => __( 'Everyone has to log in again. Data encrypted with the old keys by some plugins (including NsolSecurityMonitor\'s two-factor secrets, unless NSOLSM_ENCRYPTION_KEY is set) must be set up again.', 'nsol-security-monitor' ),
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function database(): array {
		global $wpdb;
		$notes  = array();
		$status = self::PASS;
		if ( defined( 'DB_PASSWORD' ) && '' === (string) DB_PASSWORD ) {
			$status  = self::FAIL;
			$notes[] = __( 'The database user has no password.', 'nsol-security-monitor' );
		}
		if ( defined( 'DB_USER' ) && 'root' === (string) DB_USER ) {
			$status  = self::FAIL === $status ? $status : self::WARNING;
			$notes[] = __( 'WordPress connects to the database as "root".', 'nsol-security-monitor' );
		}
		$default_prefix = 'wp_' === $wpdb->base_prefix;
		if ( $default_prefix ) {
			$notes[] = __( 'The table prefix is the default "wp_" (this alone is not a security problem).', 'nsol-security-monitor' );
		}
		$env = function_exists( 'wp_get_environment_type' ) ? wp_get_environment_type() : 'production';
		if ( self::PASS !== $status && in_array( $env, array( 'local', 'development' ), true ) ) {
			$status = self::INFO;
		}
		return self::result(
			'database',
			'config',
			__( 'Database connection', 'nsol-security-monitor' ),
			$status,
			$notes ? implode( ' ', $notes ) : __( 'WordPress uses a dedicated database user with a password.', 'nsol-security-monitor' ),
			array(
				'issue'         => __( 'WordPress should connect with its own database user that has a strong password and rights to its own database only.', 'nsol-security-monitor' ),
				'risk'          => __( 'A root or password-less database user means any SQL injection or leaked configuration exposes every database on the server.', 'nsol-security-monitor' ),
				'fix'           => __( 'Ask your host (or use the hosting panel) to create a dedicated database user with a strong password for this site, then update DB_USER and DB_PASSWORD in wp-config.php. Changing the table prefix of an existing site is risky and gives little protection; NSOL Security Monitor does not recommend it.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, by restoring the previous values in wp-config.php.', 'nsol-security-monitor' ),
				'compatibility' => __( 'The new user needs full rights on the WordPress database or updates and plugins that create tables fail.', 'nsol-security-monitor' ),
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function auto_updates(): array {
		$all_off  = defined( 'AUTOMATIC_UPDATER_DISABLED' ) && AUTOMATIC_UPDATER_DISABLED;
		$core_off = defined( 'WP_AUTO_UPDATE_CORE' ) && false === WP_AUTO_UPDATE_CORE;
		$filtered = false !== has_filter( 'allow_minor_auto_core_updates', '__return_false' ) || false !== has_filter( 'automatic_updater_disabled', '__return_true' );
		$off      = $all_off || $core_off || $filtered;
		return self::result(
			'auto_updates',
			'config',
			__( 'Automatic security updates', 'nsol-security-monitor' ),
			$off ? self::WARNING : self::PASS,
			$off ? __( 'Automatic WordPress security releases are turned off.', 'nsol-security-monitor' ) : __( 'WordPress installs security releases automatically.', 'nsol-security-monitor' ),
			array(
				'issue'         => __( 'WordPress ships fixes for actively exploited problems as minor releases that install themselves unless this is turned off.', 'nsol-security-monitor' ),
				'risk'          => __( 'With automatic updates off, the site stays vulnerable until someone updates by hand.', 'nsol-security-monitor' ),
				'fix'           => __( 'Remove AUTOMATIC_UPDATER_DISABLED or WP_AUTO_UPDATE_CORE = false from wp-config.php, or make sure your host or deployment process installs security releases promptly.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes.', 'nsol-security-monitor' ),
				'compatibility' => __( 'Sites deployed from version control often turn this off on purpose; then updates must be part of the deployment routine.', 'nsol-security-monitor' ),
			)
		);
	}

	/**
	 * Support status of a PHP version.
	 *
	 * @return array{status: string, branch: string, eol: string}
	 */
	public static function php_support( string $version, int $now ): array {
		$branch = implode( '.', array_slice( explode( '.', $version ), 0, 2 ) );
		$eol    = self::PHP_EOL[ $branch ] ?? '';
		if ( '' === $eol ) {
			$status = version_compare( $branch, '8.1', '<' ) ? self::FAIL : self::PASS;
		} else {
			$end    = (int) strtotime( $eol . ' 23:59:59 UTC' );
			$status = $now > $end ? self::FAIL : ( $now > $end - 180 * DAY_IN_SECONDS ? self::WARNING : self::PASS );
		}
		return array(
			'status' => $status,
			'branch' => $branch,
			'eol'    => $eol,
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function php_version(): array {
		$s = self::php_support( PHP_VERSION, time() );
		return self::result(
			'php_version',
			'config',
			__( 'PHP version', 'nsol-security-monitor' ),
			$s['status'],
			'' !== $s['eol']
				? sprintf(
					/* translators: 1: PHP version, 2: date. */
					self::FAIL === $s['status'] ? __( 'PHP %1$s stopped receiving security fixes on %2$s.', 'nsol-security-monitor' ) : __( 'PHP %1$s receives security fixes until %2$s.', 'nsol-security-monitor' ),
					PHP_VERSION,
					$s['eol']
				)
				/* translators: %s: PHP version. */
				: sprintf( __( 'PHP %s.', 'nsol-security-monitor' ), PHP_VERSION ),
			array(
				'issue'         => __( 'Each PHP version gets security fixes for a limited time.', 'nsol-security-monitor' ),
				'risk'          => __( 'Vulnerabilities in an unsupported PHP version are not fixed anymore, unless your host backports fixes (some do).', 'nsol-security-monitor' ),
				'fix'           => __( 'Switch to a supported PHP version in your hosting panel. Test on a staging copy first if you can.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, hosts let you switch back.', 'nsol-security-monitor' ),
				'compatibility' => __( 'Old plugins and themes may not work with newer PHP versions; check their requirements first.', 'nsol-security-monitor' ),
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function inactive_plugins(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			\NsolSecurityMonitor\Core\Paths::admin_include( 'plugin.php' );
		}
		$active   = (array) get_option( 'active_plugins', array() );
		$network  = is_multisite() ? array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) : array();
		$inactive = array();
		foreach ( get_plugins() as $file => $data ) {
			if ( ! in_array( $file, $active, true ) && ! in_array( $file, $network, true ) ) {
				$inactive[] = (string) $data['Name'];
			}
		}
		$count = count( $inactive );
		return self::result(
			'inactive_plugins',
			'config',
			__( 'Unused plugins', 'nsol-security-monitor' ),
			0 === $count ? self::PASS : self::INFO,
			0 === $count
				? __( 'No inactive plugins are installed.', 'nsol-security-monitor' )
				/* translators: 1: number, 2: plugin names. */
				: sprintf( _n( '%1$d inactive plugin: %2$s.', '%1$d inactive plugins: %2$s.', $count, 'nsol-security-monitor' ), $count, implode( ', ', array_slice( $inactive, 0, 8 ) ) . ( $count > 8 ? ', …' : '' ) ),
			array(
				'issue'         => __( 'Inactive plugins stay on the server. Their files can still be requested directly, and they are easy to forget when updating.', 'nsol-security-monitor' ),
				'risk'          => __( 'Vulnerable code in an inactive plugin can sometimes still be exploited by requesting its files directly.', 'nsol-security-monitor' ),
				'fix'           => __( 'Delete plugins you no longer use. Reinstall them later if you need them.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Deleting removes the plugin files (its settings usually stay in the database); you can reinstall it.', 'nsol-security-monitor' ),
				'compatibility' => __( 'Keep a plugin installed if you switch it on occasionally on purpose, but keep it updated.', 'nsol-security-monitor' ),
				'action'        => 0 === $count ? null : array(
					'kind'  => 'link',
					'url'   => self_admin_url( 'plugins.php?plugin_status=inactive' ),
					'label' => __( 'Review inactive plugins', 'nsol-security-monitor' ),
				),
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function https(): array {
		$home  = str_starts_with( (string) get_option( 'home' ), 'https://' );
		$site  = str_starts_with( (string) get_option( 'siteurl' ), 'https://' );
		$force = force_ssl_admin();
		$env   = function_exists( 'wp_get_environment_type' ) ? wp_get_environment_type() : 'production';
		$local = 'local' === $env || str_ends_with( (string) wp_parse_url( home_url(), PHP_URL_HOST ), '.local' );
		if ( $home && $site ) {
			$status  = self::PASS;
			$summary = __( 'The site uses HTTPS.', 'nsol-security-monitor' );
		} elseif ( $site ) {
			$status  = self::WARNING;
			$summary = __( 'The dashboard uses HTTPS but the public site address does not.', 'nsol-security-monitor' );
		} else {
			$status  = $local ? self::INFO : self::FAIL;
			$summary = $local ? __( 'The site uses plain HTTP (normal for a local development copy).', 'nsol-security-monitor' ) : __( 'The site uses plain HTTP: passwords and login cookies travel unencrypted.', 'nsol-security-monitor' );
		}
		return self::result(
			'https',
			'server',
			__( 'HTTPS', 'nsol-security-monitor' ),
			$status,
			$summary . ( $force && ! $home ? ' ' . __( 'Logins and the dashboard are forced to HTTPS (FORCE_SSL_ADMIN).', 'nsol-security-monitor' ) : '' ),
			array(
				'issue'         => __( 'Without HTTPS, anyone on the same network or along the way can read and change traffic, including passwords and login cookies.', 'nsol-security-monitor' ),
				'risk'          => __( 'Account takeover on public Wi-Fi, injected content, and browsers marking the site "Not secure".', 'nsol-security-monitor' ),
				'fix'           => __( 'Get a certificate from your host (most offer free Let\'s Encrypt certificates), then change both addresses under Settings > General to https:// (Tools > Site Health helps with this).', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, the addresses can be changed back.', 'nsol-security-monitor' ),
				'compatibility' => __( 'Content embedded with http:// links may need updating to avoid mixed-content warnings.', 'nsol-security-monitor' ),
			)
		);
	}

	/**
	 * Evaluate a POSIX permission mode.
	 *
	 * @return string pass|warning|fail
	 */
	public static function mode_status( int $mode, bool $is_config ): string {
		if ( $mode & 0002 ) {
			return self::FAIL; // World-writable.
		}
		if ( $is_config && ( $mode & 0004 ) ) {
			return self::INFO; // Readable by other users on the server.
		}
		return self::PASS;
	}

	/**
	 * @return array<string, mixed>
	 */
	public function file_permissions(): array {
		if ( 'WIN' === strtoupper( substr( PHP_OS, 0, 3 ) ) ) {
			return self::result( 'file_permissions', 'server', __( 'File permissions', 'nsol-security-monitor' ), self::UNKNOWN, __( 'Windows servers use a different permission model; this check does not apply.', 'nsol-security-monitor' ) );
		}
		$core    = Paths::core_root();
		$home    = Paths::home_root();
		$targets = array(
			$home . '/.htaccess'  => false,
			$home                 => false,
			$core                 => false,
			Paths::content_dir()  => false,
			Paths::plugins_dir()  => false,
			Paths::includes_dir() => false,
			Paths::admin_dir()    => false,
			$core . '/index.php'  => false,
		);
		foreach ( Paths::theme_roots() as $theme_root ) {
			$targets[ $theme_root ] = false;
		}
		$config = Paths::wp_config_file();
		if ( '' !== $config ) {
			$targets = array( $config => true ) + $targets;
		}
		$worst   = self::PASS;
		$details = array();
		foreach ( $targets as $path => $is_config ) {
			if ( ! file_exists( $path ) ) {
				continue;
			}
			$perms = @fileperms( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false === $perms ) {
				continue;
			}
			$mode   = $perms & 0777;
			$status = self::mode_status( $mode, $is_config );
			if ( self::PASS !== $status ) {
				$details[] = array(
					'path'   => Paths::display( rtrim( $path, '/' ) ),
					'mode'   => sprintf( '%04o', $mode ),
					'status' => $status,
				);
				$rank      = array(
					self::PASS => 0,
					self::INFO => 1,
					self::FAIL => 2,
				);
				$worst     = $rank[ $status ] > $rank[ $worst ] ? $status : $worst;
			}
		}
		$summary = self::PASS === $worst
			? __( 'wp-config.php, .htaccess and the main WordPress folders are not writable by every user on the server.', 'nsol-security-monitor' )
			: ( self::FAIL === $worst
				? __( 'Some files or folders are writable by every user on the server (permission x7x7 or 0666).', 'nsol-security-monitor' )
				: __( 'wp-config.php is readable by other users on the server. On shared hosting, 0640 or 0600 is safer if your host supports it.', 'nsol-security-monitor' ) );
		return self::result(
			'file_permissions',
			'server',
			__( 'File permissions', 'nsol-security-monitor' ),
			$worst,
			$summary,
			array(
				'issue'         => __( 'World-writable files and folders can be changed by any account or process on the server, not only by WordPress.', 'nsol-security-monitor' ),
				'risk'          => __( 'On shared servers, another compromised site can inject code into yours. wp-config.php holds the database password.', 'nsol-security-monitor' ),
				'fix'           => __( 'Typical safe values: folders 0755, files 0644, wp-config.php 0640 or 0600. Change them with your hosting file manager, FTP client or "chmod". NSOL Security Monitor only reports permissions and never changes them, because wrong values can make the site inaccessible.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, permissions can be set back.', 'nsol-security-monitor' ),
				'compatibility' => __( 'On some hosts PHP runs as a different user; too strict permissions can stop updates and uploads or even make wp-config.php unreadable. Ask your host for the right values.', 'nsol-security-monitor' ),
				'details'       => $details,
			)
		);
	}

	// ----- Checks that request the site -----

	/**
	 * @param array<string, mixed> $home Home page response.
	 * @return array<string, mixed>
	 */
	public function security_headers( array $home ): array {
		$policy = (bool) $this->settings->get( 'hardening', 'security_headers', false );
		if ( 0 === (int) $home['code'] ) {
			return self::result( 'security_headers', 'exposure', __( 'Security headers', 'nsol-security-monitor' ), self::UNKNOWN, __( 'The home page could not be requested from the server itself (loopback requests are blocked).', 'nsol-security-monitor' ), array( 'action' => self::policy_action( 'security_headers', $policy ) ) );
		}
		$h       = (array) $home['headers'];
		$csp     = (string) ( $h['content-security-policy'] ?? '' );
		$missing = array();
		if ( 'nosniff' !== strtolower( trim( (string) ( $h['x-content-type-options'] ?? '' ) ) ) ) {
			$missing[] = 'X-Content-Type-Options';
		}
		if ( ! isset( $h['x-frame-options'] ) && ! str_contains( $csp, 'frame-ancestors' ) ) {
			$missing[] = 'X-Frame-Options';
		}
		if ( ! isset( $h['referrer-policy'] ) ) {
			$missing[] = 'Referrer-Policy';
		}
		return self::result(
			'security_headers',
			'exposure',
			__( 'Security headers', 'nsol-security-monitor' ),
			$missing ? self::WARNING : self::PASS,
			$missing
				/* translators: %s: header names. */
				? sprintf( __( 'Missing: %s.', 'nsol-security-monitor' ), implode( ', ', $missing ) )
				: __( 'The basic security headers are sent.', 'nsol-security-monitor' ),
			array(
				'issue'         => __( 'Browsers can be told not to guess file types, not to show the site inside frames on other sites, and to share less of the address when visitors follow links.', 'nsol-security-monitor' ),
				'risk'          => __( 'Without them, other sites can frame yours to trick visitors into clicks (clickjacking), and full page addresses (which can contain private tokens) are sent to other sites.', 'nsol-security-monitor' ),
				'fix'           => __( 'Let NSOL Security Monitor send X-Content-Type-Options: nosniff, X-Frame-Options: SAMEORIGIN and Referrer-Policy: strict-origin-when-cross-origin, or add them in the server or CDN configuration. A full Content-Security-Policy needs to be designed for each site and is not set automatically.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, turn it off here.', 'nsol-security-monitor' ),
				'compatibility' => __( 'Embedding your pages in frames on other domains (some page builders\' previews, external dashboards) stops working. Headers sent by a cache or CDN may override these.', 'nsol-security-monitor' ),
				'action'        => self::policy_action( 'security_headers', $policy ),
				'details'       => array( 'missing' => $missing ),
			)
		);
	}

	/**
	 * @param array<string, mixed> $home Home page response.
	 * @return array<string, mixed>
	 */
	public function hsts( array $home ): array {
		$policy = (bool) $this->settings->get( 'hardening', 'hsts', false );
		$https  = str_starts_with( home_url(), 'https://' );
		if ( ! $https ) {
			return self::result( 'hsts', 'exposure', __( 'Strict Transport Security (HSTS)', 'nsol-security-monitor' ), self::INFO, __( 'Not applicable: the site does not use HTTPS.', 'nsol-security-monitor' ) );
		}
		$sent = isset( $home['headers']['strict-transport-security'] );
		return self::result(
			'hsts',
			'exposure',
			__( 'Strict Transport Security (HSTS)', 'nsol-security-monitor' ),
			$sent ? self::PASS : self::INFO,
			$sent ? __( 'The HSTS header is sent.', 'nsol-security-monitor' ) : __( 'Browsers are not told to always use HTTPS for this site.', 'nsol-security-monitor' ),
			array(
				'issue'         => __( 'HSTS tells browsers to use only HTTPS for this site, even when someone types http:// or follows an old link.', 'nsol-security-monitor' ),
				'risk'          => __( 'Without it, the first request can be intercepted and redirected on hostile networks.', 'nsol-security-monitor' ),
				'fix'           => __( 'Let NSOL Security Monitor send Strict-Transport-Security with a 180-day lifetime (subdomains are not included), or set it in the server or CDN.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Only partly: turning it off stops sending the header, but browsers that already received it keep insisting on HTTPS for up to 180 days.', 'nsol-security-monitor' ),
				'compatibility' => __( 'Turn this on only when HTTPS works reliably for the whole site and will stay that way; if the certificate expires, visitors cannot click through the warning.', 'nsol-security-monitor' ),
				'action'        => self::policy_action( 'hsts', $policy ),
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function uploads_php(): array {
		$applied = $this->rules->applied( ServerRules::UPLOADS_PHP );
		// No test file is written: executable files are never created on the site.
		$status    = $applied ? self::PASS : self::UNKNOWN;
		$summary   = $applied
			? __( 'The rule that refuses PHP files in the uploads folder is in place (.htaccess in the uploads folder).', 'nsol-security-monitor' )
			: __( 'Not tested: NSOL Security Monitor does not place test scripts on your site. Unless your host already blocks PHP in the uploads folder, add the rule below.', 'nsol-security-monitor' );
		$supported = ServerRules::supported();
		return self::result(
			'uploads_php',
			'server',
			__( 'PHP in the uploads folder', 'nsol-security-monitor' ),
			$status,
			$summary,
			array(
				'issue'         => __( 'The uploads folder only needs to hold images and documents, but by default most servers will run a PHP file placed there.', 'nsol-security-monitor' ),
				'risk'          => __( 'Many attacks start by uploading a PHP backdoor through a vulnerable plugin form. If the server refuses to run PHP from uploads, such a file is harmless.', 'nsol-security-monitor' ),
				'fix'           => $supported
					? __( 'Let NSOL Security Monitor add a rule to the .htaccess file in the uploads folder that refuses PHP files. The site is tested right after the change and the rule is removed automatically if anything breaks.', 'nsol-security-monitor' )
					: __( 'This server does not read .htaccess files. Ask your host to add this to the server configuration:', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, remove the rule here; the marked block is deleted and the file is restored.', 'nsol-security-monitor' ),
				'compatibility' => __( 'A few badly written plugins run PHP scripts from the uploads folder; they would stop working. Images, documents and cached CSS or JavaScript are not affected.', 'nsol-security-monitor' ),
				'action'        => array(
					'kind'      => 'server_rule',
					'rule'      => ServerRules::UPLOADS_PHP,
					'applied'   => $applied,
					'supported' => $supported,
					'nginx'     => ServerRules::definitions()[ ServerRules::UPLOADS_PHP ]['nginx'],
				),
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function directory_listing(): array {
		$dir     = wp_get_upload_dir();
		$targets = array( trailingslashit( (string) $dir['baseurl'] ), plugins_url( 'src/', NSOLSM_FILE ) );
		$listed  = array();
		$tested  = false;
		foreach ( $targets as $url ) {
			$r = $this->probe->get( $url );
			if ( 0 === $r['code'] ) {
				continue;
			}
			$tested = true;
			if ( 200 === $r['code'] && 1 === preg_match( '#<title>\s*Index of /|<h1>\s*Index of /|Directory listing for#i', $r['body'] ) ) {
				$listed[] = (string) wp_parse_url( $url, PHP_URL_PATH );
			}
		}
		$applied   = $this->rules->applied( ServerRules::NO_INDEXES );
		$supported = ServerRules::supported();
		return self::result(
			'directory_listing',
			'server',
			__( 'Folder listings', 'nsol-security-monitor' ),
			! $tested ? self::UNKNOWN : ( $listed ? self::WARNING : self::PASS ),
			! $tested
				? __( 'Could not be tested (loopback requests are blocked).', 'nsol-security-monitor' )
				: ( $listed
					/* translators: %s: paths. */
					? sprintf( __( 'The server lists the files in folders without an index page, for example %s.', 'nsol-security-monitor' ), implode( ', ', $listed ) )
					: __( 'The server does not list folder contents.', 'nsol-security-monitor' ) ),
			array(
				'issue'         => __( 'When a folder has no index page, some servers show a list of every file in it.', 'nsol-security-monitor' ),
				'risk'          => __( 'Visitors can browse uploads (including private documents with unguessable names), backups and plugin files, and learn exact plugin versions.', 'nsol-security-monitor' ),
				'fix'           => $supported
					? __( 'Let NSOL Security Monitor add "Options -Indexes" to the main .htaccess file. The site is tested right after the change and the rule is removed automatically if the host does not allow it.', 'nsol-security-monitor' )
					: __( 'This server does not read .htaccess files. Ask your host to turn off directory listings:', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, remove the rule here.', 'nsol-security-monitor' ),
				'compatibility' => __( 'None for normal pages. Folders that are meant to be browsed (rare) show "Forbidden" instead.', 'nsol-security-monitor' ),
				'action'        => $listed || $applied ? array(
					'kind'      => 'server_rule',
					'rule'      => ServerRules::NO_INDEXES,
					'applied'   => $applied,
					'supported' => $supported,
					'nginx'     => ServerRules::definitions()[ ServerRules::NO_INDEXES ]['nginx'],
				) : null,
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function sensitive_files(): array {
		$found   = array();
		$exposed = array();
		// The public root and the WordPress folder differ when WordPress is
		// installed in a subdirectory; check both.
		$roots = array_unique( array( Paths::home_root(), Paths::core_root() ) );
		foreach ( $roots as $root ) {
			foreach ( self::SENSITIVE_FILES as $rel ) {
				$abs = $root . '/' . $rel;
				if ( ! file_exists( $abs ) ) {
					continue;
				}
				$label = Paths::display( $abs );
				if ( in_array( $label, $found, true ) ) {
					continue;
				}
				$found[] = $label;
				$url     = Paths::url_for( $abs );
				if ( '' !== $url && true === $this->probe->reachable( $url ) ) {
					$exposed[] = $label;
				}
			}
		}
		$status = $exposed ? self::FAIL : ( $found ? self::WARNING : self::PASS );
		return self::result(
			'sensitive_files',
			'exposure',
			__( 'Sensitive files in the web root', 'nsol-security-monitor' ),
			$status,
			$exposed
				/* translators: %s: file names. */
				? sprintf( __( 'Downloadable by anyone: %s.', 'nsol-security-monitor' ), implode( ', ', $exposed ) )
				: ( $found
					/* translators: %s: file names. */
					? sprintf( __( 'Present but not served to visitors: %s.', 'nsol-security-monitor' ), implode( ', ', $found ) )
					: __( 'No configuration backups, database dumps, archives, .env or version-control files were found in the web root.', 'nsol-security-monitor' ) ),
			array(
				'severity'      => $exposed ? EventTypes::SEVERITY_CRITICAL : null,
				'issue'         => __( 'Backups of wp-config.php, database dumps, archives, .env files and version-control folders often contain passwords and the whole site\'s data.', 'nsol-security-monitor' ),
				'risk'          => __( 'Attackers scan for these exact names. A downloadable wp-config backup gives them the database password.', 'nsol-security-monitor' ),
				'fix'           => __( 'Move these files out of the web root (to a folder above public_html) or delete them if they are not needed. If one was downloadable, change the passwords it contains. NSOL Security Monitor does not move or delete them for you, because some tools expect them in place.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Moving a file can be undone; deleting cannot, so keep a copy outside the web root first.', 'nsol-security-monitor' ),
				'compatibility' => __( 'Deployment tools may use .git or .env; such files should still be blocked from the web by the server configuration.', 'nsol-security-monitor' ),
				'details'       => array(
					'found'   => $found,
					'exposed' => $exposed,
				),
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function debug_log(): array {
		$log = defined( 'WP_DEBUG_LOG' ) ? constant( 'WP_DEBUG_LOG' ) : false;
		// WordPress's default log location is debug.log in the configured content folder.
		$path = is_string( $log ) && '' !== $log && ! in_array( strtolower( $log ), array( '1', 'true' ), true ) ? $log : Paths::content_dir() . '/debug.log';
		if ( ! file_exists( $path ) ) {
			return self::result( 'debug_log', 'exposure', __( 'Debug log', 'nsol-security-monitor' ), self::PASS, __( 'No debug log file was found.', 'nsol-security-monitor' ) );
		}
		$real = wp_normalize_path( (string) realpath( $path ) );
		// Map the file to a URL with the function for the folder it is in
		// (uploads, plugins, content, WordPress or home folder).
		$url = Paths::url_for( $path );
		if ( '' === $url && '' !== $real ) {
			$url = Paths::url_for( $real );
		}
		$inside = '' !== $url;
		foreach ( array_merge( array( Paths::home_root() ), Paths::site_roots() ) as $root ) {
			$inside = $inside || Paths::within( $path, $root ) || ( '' !== $real && Paths::within( $real, $root ) );
		}
		$open  = '' !== $url ? $this->probe->reachable( $url ) : null;
		$size  = (int) @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$shown = Paths::display( $path );
		if ( $inside && '' === $url ) {
			$status = self::UNKNOWN;
			/* translators: %s: path. */
			$summary = sprintf( __( 'A debug log exists inside the site folders (%s), but its web address could not be determined, so it was not tested.', 'nsol-security-monitor' ), $shown );
		} elseif ( true === $open ) {
			$status = self::FAIL;
			/* translators: 1: path, 2: size. */
			$summary = sprintf( __( 'The debug log %1$s (%2$s) can be downloaded by anyone.', 'nsol-security-monitor' ), $shown, size_format( $size ) );
		} elseif ( $inside && null === $open ) {
			$status = self::UNKNOWN;
			/* translators: %s: path. */
			$summary = sprintf( __( 'A debug log exists inside the web root (%s); whether it is served could not be tested.', 'nsol-security-monitor' ), $shown );
		} elseif ( $inside ) {
			$status = self::WARNING;
			/* translators: %s: path. */
			$summary = sprintf( __( 'A debug log exists inside the web root (%s) but is not served right now.', 'nsol-security-monitor' ), $shown );
		} else {
			$status  = self::PASS;
			$summary = __( 'The debug log is stored outside the web root.', 'nsol-security-monitor' );
		}
		return self::result(
			'debug_log',
			'exposure',
			__( 'Debug log', 'nsol-security-monitor' ),
			$status,
			$summary,
			array(
				'issue'         => __( 'WordPress writes PHP errors to debug.log in the content folder by default, which is inside the public web folder.', 'nsol-security-monitor' ),
				'risk'          => __( 'The log reveals file paths, plugin names and sometimes data from requests, such as email addresses.', 'nsol-security-monitor' ),
				'fix'           => __( 'Set WP_DEBUG_LOG in wp-config.php to a path outside the web root, for example define( \'WP_DEBUG_LOG\', \'/home/user/logs/wp-debug.log\' );, then delete the old file. Or turn logging off when you do not need it.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, it is a line in wp-config.php.', 'nsol-security-monitor' ),
				'compatibility' => __( 'None.', 'nsol-security-monitor' ),
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function rest_users(): array {
		$policy = (bool) $this->settings->get( 'hardening', 'restrict_rest_users', false );
		$r      = $this->probe->get( rest_url( 'wp/v2/users' ) );
		if ( 0 === $r['code'] ) {
			return self::result( 'rest_users', 'exposure', __( 'User list in the REST API', 'nsol-security-monitor' ), self::UNKNOWN, __( 'Could not be tested (loopback requests are blocked).', 'nsol-security-monitor' ), array( 'action' => self::policy_action( 'restrict_rest_users', $policy ) ) );
		}
		$data  = json_decode( $r['body'], true );
		$users = 200 === $r['code'] && is_array( $data ) && isset( $data[0]['slug'] );
		return self::result(
			'rest_users',
			'exposure',
			__( 'User list in the REST API', 'nsol-security-monitor' ),
			$users ? self::INFO : self::PASS,
			$users
				/* translators: %d: number of users. */
				? sprintf( __( 'Anyone can list %d user names (of authors with published posts) at /wp-json/wp/v2/users.', 'nsol-security-monitor' ), count( $data ) )
				: __( 'The REST API does not list users to anonymous visitors.', 'nsol-security-monitor' ),
			array(
				'issue'         => __( 'WordPress lists the login slugs of everyone who has published posts at /wp-json/wp/v2/users.', 'nsol-security-monitor' ),
				'risk'          => __( 'Low. Usernames are not secret, but a list saves attackers a step in password guessing. Two-factor authentication and the failed-login limit are the real protection.', 'nsol-security-monitor' ),
				'fix'           => __( 'Let NSOL Security Monitor refuse the user endpoints to visitors who are not allowed to list users.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, turn it off here.', 'nsol-security-monitor' ),
				'compatibility' => __( 'Themes or apps that show author details through the REST API for visitors (rare) lose them. The block editor is not affected.', 'nsol-security-monitor' ),
				'action'        => self::policy_action( 'restrict_rest_users', $policy ),
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function author_scans(): array {
		$policy = (bool) $this->settings->get( 'hardening', 'block_author_scans', false );
		$admins = get_users(
			array(
				'fields'  => array( 'ID' ),
				'number'  => 1,
				'orderby' => 'ID',
			)
		);
		$id     = $admins ? (int) $admins[0]->ID : 1;
		$r      = $this->probe->get( add_query_arg( 'author', $id, home_url( '/' ) ) );
		if ( 0 === $r['code'] ) {
			return self::result( 'author_scans', 'exposure', __( 'Username discovery through author archives', 'nsol-security-monitor' ), self::UNKNOWN, __( 'Could not be tested (loopback requests are blocked).', 'nsol-security-monitor' ), array( 'action' => self::policy_action( 'block_author_scans', $policy ) ) );
		}
		$leak = in_array( $r['code'], array( 301, 302, 307, 308 ), true ) && str_contains( $r['location'], '/author/' );
		return self::result(
			'author_scans',
			'exposure',
			__( 'Username discovery through author archives', 'nsol-security-monitor' ),
			$leak ? self::INFO : self::PASS,
			$leak ? __( 'Requesting ?author=1 redirects to an address that contains the username.', 'nsol-security-monitor' ) : __( 'Numeric author requests do not reveal usernames.', 'nsol-security-monitor' ),
			array(
				'issue'         => __( 'WordPress redirects ?author=1, ?author=2 … to /author/username/, so usernames can be collected by counting.', 'nsol-security-monitor' ),
				'risk'          => __( 'Low, for the same reason as the REST user list: usernames help password guessing but are not secret.', 'nsol-security-monitor' ),
				'fix'           => __( 'Let NSOL Security Monitor answer numeric author requests from visitors who are not logged in with "not found".', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, turn it off here.', 'nsol-security-monitor' ),
				'compatibility' => __( 'Author archive pages at /author/name/ keep working. Only old links of the form ?author=N stop working for visitors.', 'nsol-security-monitor' ),
				'action'        => self::policy_action( 'block_author_scans', $policy ),
			)
		);
	}

	/**
	 * @param array<string, mixed> $home Home page response.
	 * @return array<string, mixed>
	 */
	public function version_exposure( array $home ): array {
		$policy    = (bool) $this->settings->get( 'hardening', 'hide_generator', false );
		$generator = 1 === preg_match( '#<meta[^>]+name=["\']generator["\'][^>]+WordPress\s*[0-9.]+#i', (string) $home['body'] );
		$readme    = file_exists( Paths::core_root() . '/readme.html' ) && true === $this->probe->reachable( Paths::url_for( Paths::core_root() . '/readme.html' ) );
		$shown     = array();
		if ( $generator ) {
			$shown[] = __( 'generator tag in the page source', 'nsol-security-monitor' );
		}
		if ( $readme ) {
			$shown[] = 'readme.html';
		}
		return self::result(
			'version_exposure',
			'exposure',
			__( 'WordPress version shown to visitors', 'nsol-security-monitor' ),
			$shown ? self::INFO : ( 0 === (int) ( $home['code'] ?? 0 ) ? self::UNKNOWN : self::PASS ),
			$shown
				/* translators: %s: where the version is shown. */
				? sprintf( __( 'The WordPress version is visible: %s.', 'nsol-security-monitor' ), implode( ', ', $shown ) )
				: ( 0 === (int) ( $home['code'] ?? 0 )
					? __( 'The home page could not be requested from the server, so this was not tested.', 'nsol-security-monitor' )
					: __( 'The WordPress version is not advertised in the page source.', 'nsol-security-monitor' ) ),
			array(
				'issue'         => __( 'WordPress adds its version to the page source by default.', 'nsol-security-monitor' ),
				'risk'          => __( 'Very low. Automated attacks try exploits regardless of the version, and the version can be inferred in other ways. Keeping WordPress updated matters; hiding the number does not make an old version safe.', 'nsol-security-monitor' ),
				'fix'           => __( 'Let NSOL Security Monitor remove the generator tag if you prefer not to advertise it. readme.html is restored by every WordPress update, so deleting it has little lasting effect.', 'nsol-security-monitor' ),
				'reversible'    => __( 'Yes, turn it off here.', 'nsol-security-monitor' ),
				'compatibility' => __( 'None.', 'nsol-security-monitor' ),
				'action'        => self::policy_action( 'hide_generator', $policy ),
			)
		);
	}
}
