<?php
/**
 * Event type and severity registry.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Events;

defined( 'ABSPATH' ) || exit;

final class EventTypes {

	public const SEVERITY_INFO     = 1;
	public const SEVERITY_WARNING  = 2;
	public const SEVERITY_HIGH     = 3;
	public const SEVERITY_CRITICAL = 4;

	public const AUTH_LOGIN_SUCCESS = 'auth.login_success';
	public const AUTH_LOGIN_FAILED  = 'auth.login_failed';
	public const AUTH_LOGOUT        = 'auth.logout';

	public const AUTH_LOCKOUT          = 'auth.lockout';
	public const AUTH_LOCKOUT_RELEASED = 'auth.lockout_released';
	public const AUTH_IP_BLOCKED       = 'auth.ip_blocked';
	public const AUTH_NEW_DEVICE       = 'auth.new_device';
	public const AUTH_AFTER_FAILURES   = 'auth.success_after_failures';
	public const AUTH_SESSIONS_ENDED   = 'auth.sessions_destroyed';

	public const TWOFA_ENABLED     = 'twofa.enabled';
	public const TWOFA_DISABLED    = 'twofa.disabled';
	public const TWOFA_RESET       = 'twofa.reset';
	public const TWOFA_FAILED      = 'twofa.failed';
	public const TWOFA_BACKUP_USED = 'twofa.backup_code_used';
	public const TWOFA_CODES_NEW   = 'twofa.backup_codes_regenerated';
	public const TWOFA_REFUSED     = 'twofa.login_refused';

	public const USER_ADMIN_UNEXPLAINED = 'user.admin_unexplained';

	public const USER_CREATED          = 'user.created';
	public const USER_DELETED          = 'user.deleted';
	public const USER_ROLE_CHANGED     = 'user.role_changed';
	public const USER_PASSWORD_CHANGED = 'user.password_changed';
	public const USER_RESET_REQUESTED  = 'user.password_reset_requested';
	public const USER_EMAIL_CHANGED    = 'user.email_changed';
	public const USER_APP_PW_CREATED   = 'user.app_password_created';
	public const USER_APP_PW_DELETED   = 'user.app_password_deleted';
	public const USER_SUPER_ADMIN      = 'user.super_admin_changed';

	public const SITE_OPTION_CHANGED = 'site.option_changed';

	public const PROBE_REST_DENIED = 'probe.rest_denied';
	public const PROBE_USER_ENUM   = 'probe.user_enumeration';

	public const PLUGIN_INSTALLED   = 'plugin.installed';
	public const PLUGIN_UPDATED     = 'plugin.updated';
	public const PLUGIN_ACTIVATED   = 'plugin.activated';
	public const PLUGIN_DEACTIVATED = 'plugin.deactivated';
	public const PLUGIN_DELETED     = 'plugin.deleted';

	public const THEME_INSTALLED = 'theme.installed';
	public const THEME_UPDATED   = 'theme.updated';
	public const THEME_SWITCHED  = 'theme.switched';
	public const THEME_DELETED   = 'theme.deleted';

	public const CORE_UPDATED = 'core.updated';

	public const SCAN_STARTED   = 'scan.started';
	public const SCAN_COMPLETED = 'scan.completed';
	public const SCAN_CANCELLED = 'scan.cancelled';
	public const SCAN_FAILED    = 'scan.failed';
	public const SCAN_FINDINGS  = 'scan.findings';
	public const FINDING_STATUS = 'scan.finding_status';

	public const INTEGRITY_BASELINE    = 'integrity.baseline';
	public const INTEGRITY_CHECK       = 'integrity.check_completed';
	public const INTEGRITY_CHANGES     = 'integrity.changes';
	public const INTEGRITY_STATUS      = 'integrity.change_status';
	public const INTEGRITY_FILE_VIEWED = 'integrity.file_viewed';

	public const VULN_FOUND             = 'vuln.found';
	public const VULN_RESOLVED          = 'vuln.resolved';
	public const VULN_STATUS            = 'vuln.status_changed';
	public const VULN_SOFTWARE_CLOSED   = 'vuln.software_closed';
	public const VULN_SOURCE_ERROR      = 'vuln.source_error';
	public const VULN_SOURCE_CONFIGURED = 'vuln.source_configured';
	public const VULN_CHECK             = 'vuln.check_completed';

	public const QUARANTINE_DONE       = 'quarantine.completed';
	public const QUARANTINE_FAILED     = 'quarantine.failed';
	public const QUARANTINE_ROLLBACK   = 'quarantine.rolled_back';
	public const RECOVERY_DONE         = 'quarantine.restored';
	public const RECOVERY_FAILED       = 'quarantine.restore_failed';
	public const QUARANTINE_DELETED    = 'quarantine.deleted';
	public const QUARANTINE_DOWNLOADED = 'quarantine.downloaded';
	public const QUARANTINE_EXCLUDED   = 'quarantine.excluded';

	public const SETTINGS_CHANGED        = 'nsolsm.settings_changed';
	public const PLUGIN_SELF_ACTIVATED   = 'nsolsm.activated';
	public const PLUGIN_SELF_DEACTIVATED = 'nsolsm.deactivated';
	public const EVENTS_PURGED           = 'nsolsm.events_purged';
	public const LOG_EXPORTED            = 'nsolsm.log_exported';
	public const PRIVACY_ERASED          = 'nsolsm.privacy_erased';

	public const HARDENING_REGRESSED = 'hardening.regressed';
	public const HARDENING_APPLIED   = 'hardening.applied';
	public const HARDENING_REVERTED  = 'hardening.reverted';
	public const NOTIFY_FAILED       = 'nsolsm.notification_failed';
	public const LICENSE_CHANGED     = 'nsolsm.license_changed';
	public const REPORT_CREATED      = 'nsolsm.report_created';
	public const SETUP_COMPLETED     = 'nsolsm.setup_completed';

	/**
	 * @return array<int, string>
	 */
	public static function severities(): array {
		return array(
			self::SEVERITY_INFO     => 'info',
			self::SEVERITY_WARNING  => 'warning',
			self::SEVERITY_HIGH     => 'high',
			self::SEVERITY_CRITICAL => 'critical',
		);
	}

	public static function severity_name( int $level ): string {
		return self::severities()[ $level ] ?? 'info';
	}

	public static function severity_from_name( string $name ): ?int {
		$flip = array_flip( self::severities() );
		return $flip[ $name ] ?? null;
	}

	/**
	 * Human labels per type for the UI and CSV export.
	 *
	 * @return array<string, string>
	 */
	public static function labels(): array {
		$labels = array(
			self::AUTH_LOGIN_SUCCESS      => __( 'Login succeeded', 'nsol-security-monitor' ),
			self::AUTH_LOGIN_FAILED       => __( 'Login failed', 'nsol-security-monitor' ),
			self::AUTH_LOGOUT             => __( 'Logout', 'nsol-security-monitor' ),
			self::AUTH_LOCKOUT            => __( 'IP address locked out', 'nsol-security-monitor' ),
			self::AUTH_LOCKOUT_RELEASED   => __( 'Lockout released', 'nsol-security-monitor' ),
			self::AUTH_IP_BLOCKED         => __( 'IP address blocked manually', 'nsol-security-monitor' ),
			self::AUTH_NEW_DEVICE         => __( 'Login from a new network or browser', 'nsol-security-monitor' ),
			self::AUTH_AFTER_FAILURES     => __( 'Login succeeded after many failures', 'nsol-security-monitor' ),
			self::AUTH_SESSIONS_ENDED     => __( 'User logged out everywhere', 'nsol-security-monitor' ),
			self::TWOFA_ENABLED           => __( 'Two-factor authentication turned on', 'nsol-security-monitor' ),
			self::TWOFA_DISABLED          => __( 'Two-factor authentication turned off', 'nsol-security-monitor' ),
			self::TWOFA_RESET             => __( 'Two-factor authentication reset by an administrator', 'nsol-security-monitor' ),
			self::TWOFA_FAILED            => __( 'Wrong two-factor code', 'nsol-security-monitor' ),
			self::TWOFA_BACKUP_USED       => __( 'Backup code used', 'nsol-security-monitor' ),
			self::TWOFA_CODES_NEW         => __( 'New backup codes created', 'nsol-security-monitor' ),
			self::TWOFA_REFUSED           => __( 'Login refused: two-factor authentication required', 'nsol-security-monitor' ),
			self::USER_ADMIN_UNEXPLAINED  => __( 'Administrator changed outside WordPress', 'nsol-security-monitor' ),
			self::USER_CREATED            => __( 'User created', 'nsol-security-monitor' ),
			self::USER_DELETED            => __( 'User deleted', 'nsol-security-monitor' ),
			self::USER_ROLE_CHANGED       => __( 'User role changed', 'nsol-security-monitor' ),
			self::USER_PASSWORD_CHANGED   => __( 'Password changed', 'nsol-security-monitor' ),
			self::USER_RESET_REQUESTED    => __( 'Password reset requested', 'nsol-security-monitor' ),
			self::USER_EMAIL_CHANGED      => __( 'Account email changed', 'nsol-security-monitor' ),
			self::USER_APP_PW_CREATED     => __( 'Application password created', 'nsol-security-monitor' ),
			self::USER_APP_PW_DELETED     => __( 'Application password revoked', 'nsol-security-monitor' ),
			self::USER_SUPER_ADMIN        => __( 'Network administrator rights changed', 'nsol-security-monitor' ),
			self::SITE_OPTION_CHANGED     => __( 'Important site setting changed', 'nsol-security-monitor' ),
			self::PROBE_REST_DENIED       => __( 'Many refused REST API requests', 'nsol-security-monitor' ),
			self::PROBE_USER_ENUM         => __( 'Username discovery attempt', 'nsol-security-monitor' ),
			self::PLUGIN_INSTALLED        => __( 'Plugin installed', 'nsol-security-monitor' ),
			self::PLUGIN_UPDATED          => __( 'Plugin updated', 'nsol-security-monitor' ),
			self::PLUGIN_ACTIVATED        => __( 'Plugin activated', 'nsol-security-monitor' ),
			self::PLUGIN_DEACTIVATED      => __( 'Plugin deactivated', 'nsol-security-monitor' ),
			self::PLUGIN_DELETED          => __( 'Plugin deleted', 'nsol-security-monitor' ),
			self::THEME_INSTALLED         => __( 'Theme installed', 'nsol-security-monitor' ),
			self::THEME_UPDATED           => __( 'Theme updated', 'nsol-security-monitor' ),
			self::THEME_SWITCHED          => __( 'Theme switched', 'nsol-security-monitor' ),
			self::THEME_DELETED           => __( 'Theme deleted', 'nsol-security-monitor' ),
			self::CORE_UPDATED            => __( 'WordPress updated', 'nsol-security-monitor' ),
			self::SCAN_STARTED            => __( 'Scan started', 'nsol-security-monitor' ),
			self::SCAN_COMPLETED          => __( 'Scan completed', 'nsol-security-monitor' ),
			self::SCAN_CANCELLED          => __( 'Scan cancelled', 'nsol-security-monitor' ),
			self::SCAN_FAILED             => __( 'Scan failed', 'nsol-security-monitor' ),
			self::SCAN_FINDINGS           => __( 'Scan found problems', 'nsol-security-monitor' ),
			self::FINDING_STATUS          => __( 'Finding status changed', 'nsol-security-monitor' ),
			self::INTEGRITY_BASELINE      => __( 'Integrity baseline recorded', 'nsol-security-monitor' ),
			self::INTEGRITY_CHECK         => __( 'Integrity check completed', 'nsol-security-monitor' ),
			self::INTEGRITY_CHANGES       => __( 'File changes need review', 'nsol-security-monitor' ),
			self::INTEGRITY_STATUS        => __( 'File change reviewed', 'nsol-security-monitor' ),
			self::INTEGRITY_FILE_VIEWED   => __( 'File contents viewed', 'nsol-security-monitor' ),
			self::VULN_FOUND              => __( 'Vulnerability found', 'nsol-security-monitor' ),
			self::VULN_RESOLVED           => __( 'Vulnerability resolved', 'nsol-security-monitor' ),
			self::VULN_STATUS             => __( 'Vulnerability finding status changed', 'nsol-security-monitor' ),
			self::VULN_SOFTWARE_CLOSED    => __( 'Installed plugin closed on WordPress.org', 'nsol-security-monitor' ),
			self::VULN_SOURCE_ERROR       => __( 'Vulnerability data could not be updated', 'nsol-security-monitor' ),
			self::VULN_SOURCE_CONFIGURED  => __( 'Vulnerability data source changed', 'nsol-security-monitor' ),
			self::VULN_CHECK              => __( 'Vulnerability check completed', 'nsol-security-monitor' ),
			self::QUARANTINE_DONE         => __( 'File quarantined', 'nsol-security-monitor' ),
			self::QUARANTINE_FAILED       => __( 'Quarantine failed', 'nsol-security-monitor' ),
			self::QUARANTINE_ROLLBACK     => __( 'Quarantine rolled back', 'nsol-security-monitor' ),
			self::RECOVERY_DONE           => __( 'File restored', 'nsol-security-monitor' ),
			self::RECOVERY_FAILED         => __( 'File restore failed', 'nsol-security-monitor' ),
			self::QUARANTINE_DELETED      => __( 'Quarantined file deleted', 'nsol-security-monitor' ),
			self::QUARANTINE_DOWNLOADED   => __( 'Quarantined file downloaded', 'nsol-security-monitor' ),
			self::QUARANTINE_EXCLUDED     => __( 'File excluded from scans', 'nsol-security-monitor' ),
			self::SETTINGS_CHANGED        => __( 'Security settings changed', 'nsol-security-monitor' ),
			self::PLUGIN_SELF_ACTIVATED   => __( 'NSOL Security Monitor activated', 'nsol-security-monitor' ),
			self::PLUGIN_SELF_DEACTIVATED => __( 'NSOL Security Monitor deactivated', 'nsol-security-monitor' ),
			self::EVENTS_PURGED           => __( 'Old events purged', 'nsol-security-monitor' ),
			self::LOG_EXPORTED            => __( 'Activity log exported', 'nsol-security-monitor' ),
			self::PRIVACY_ERASED          => __( 'Personal data erased from the activity log', 'nsol-security-monitor' ),
			self::HARDENING_REGRESSED     => __( 'Hardening check got worse', 'nsol-security-monitor' ),
			self::HARDENING_APPLIED       => __( 'Hardening measure turned on', 'nsol-security-monitor' ),
			self::HARDENING_REVERTED      => __( 'Hardening measure turned off', 'nsol-security-monitor' ),
			self::NOTIFY_FAILED           => __( 'Notification could not be delivered', 'nsol-security-monitor' ),
			self::LICENSE_CHANGED         => __( 'Add-on licence changed', 'nsol-security-monitor' ),
			self::REPORT_CREATED          => __( 'Security report created', 'nsol-security-monitor' ),
			self::SETUP_COMPLETED         => __( 'Setup wizard completed', 'nsol-security-monitor' ),
		);
		/**
		 * Filters event type labels; modules add their own types here.
		 *
		 * @param array<string, string> $labels Labels keyed by type.
		 */
		return (array) apply_filters( 'nsolsm_event_labels', $labels );
	}

	/**
	 * Event categories for filtering, keyed by id, with the type prefixes they cover.
	 *
	 * @return array<string, array{label: string, prefixes: list<string>}>
	 */
	public static function categories(): array {
		return array(
			'auth'       => array(
				'label'    => __( 'Logins and two-factor', 'nsol-security-monitor' ),
				'prefixes' => array( 'auth', 'twofa' ),
			),
			'users'      => array(
				'label'    => __( 'Users and accounts', 'nsol-security-monitor' ),
				'prefixes' => array( 'user' ),
			),
			'software'   => array(
				'label'    => __( 'Plugins, themes and WordPress updates', 'nsol-security-monitor' ),
				'prefixes' => array( 'plugin', 'theme', 'core' ),
			),
			'site'       => array(
				'label'    => __( 'Site settings', 'nsol-security-monitor' ),
				'prefixes' => array( 'site' ),
			),
			'probe'      => array(
				'label'    => __( 'Suspicious requests', 'nsol-security-monitor' ),
				'prefixes' => array( 'probe' ),
			),
			'scan'       => array(
				'label'    => __( 'Malware scans', 'nsol-security-monitor' ),
				'prefixes' => array( 'scan' ),
			),
			'integrity'  => array(
				'label'    => __( 'File integrity', 'nsol-security-monitor' ),
				'prefixes' => array( 'integrity' ),
			),
			'vuln'       => array(
				'label'    => __( 'Vulnerabilities', 'nsol-security-monitor' ),
				'prefixes' => array( 'vuln' ),
			),
			'quarantine' => array(
				'label'    => __( 'Quarantine and recovery', 'nsol-security-monitor' ),
				'prefixes' => array( 'quarantine' ),
			),
			'hardening'  => array(
				'label'    => __( 'Hardening', 'nsol-security-monitor' ),
				'prefixes' => array( 'hardening' ),
			),
			'nsolsm'     => array(
				'label'    => __( 'NSOL Security Monitor settings and maintenance', 'nsol-security-monitor' ),
				'prefixes' => array( 'nsolsm' ),
			),
		);
	}

	/**
	 * Category id of an event type ('' when unknown).
	 */
	public static function category_of( string $type ): string {
		$prefix = strstr( $type, '.', true );
		foreach ( self::categories() as $id => $cat ) {
			if ( in_array( $prefix, $cat['prefixes'], true ) ) {
				return $id;
			}
		}
		return '';
	}

	/**
	 * Event types shown in the login history.
	 *
	 * @return list<string>
	 */
	public static function login_types(): array {
		return array(
			self::AUTH_LOGIN_SUCCESS,
			self::AUTH_LOGIN_FAILED,
			self::AUTH_LOGOUT,
			self::AUTH_LOCKOUT,
			self::AUTH_LOCKOUT_RELEASED,
			self::AUTH_IP_BLOCKED,
			self::AUTH_NEW_DEVICE,
			self::AUTH_AFTER_FAILURES,
			self::AUTH_SESSIONS_ENDED,
			self::TWOFA_ENABLED,
			self::TWOFA_DISABLED,
			self::TWOFA_RESET,
			self::TWOFA_FAILED,
			self::TWOFA_BACKUP_USED,
			self::TWOFA_CODES_NEW,
			self::TWOFA_REFUSED,
		);
	}

	/**
	 * Event types are stored in an indexed column; keep them short and safe.
	 */
	public static function is_valid_type( string $type ): bool {
		return 1 === preg_match( '/^[a-z0-9_]+\.[a-z0-9_]+$/', $type ) && strlen( $type ) <= 64;
	}
}
