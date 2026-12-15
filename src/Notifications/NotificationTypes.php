<?php
/**
 * Notification types and which security events raise them.
 *
 * A notification is raised from an activity log event. Its severity is the
 * event's severity; the channel settings then decide where it goes (each
 * channel has a minimum severity). Vulnerability findings and automatic
 * quarantines are not raised per event: those modules send one summary per
 * run instead, through the same notification center.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Notifications;

use NsolSecurityMonitor\Events\EventTypes;

defined( 'ABSPATH' ) || exit;

final class NotificationTypes {

	public const MALWARE           = 'malware';
	public const FILE_CHANGE       = 'file_change';
	public const VULNERABILITY     = 'vulnerability';
	public const FAILED_LOGINS     = 'failed_logins';
	public const ADMIN_CHANGE      = 'admin_change';
	public const UNUSUAL_LOGIN     = 'unusual_login';
	public const QUARANTINE        = 'quarantine';
	public const QUARANTINE_FAILED = 'quarantine_failed';
	public const RECOVERY          = 'recovery';
	public const RECOVERY_FAILED   = 'recovery_failed';
	public const SCAN_COMPLETED    = 'scan_completed';
	public const SCAN_FAILED       = 'scan_failed';
	public const BASELINE          = 'baseline';
	public const SITE_SETTINGS     = 'site_settings';
	public const PROBE             = 'probe';
	public const HARDENING         = 'hardening';
	public const NSOLSM            = 'nsolsm';
	public const MONITORING        = 'monitoring';
	public const TEST              = 'test';

	/**
	 * @return array<string, string> Type => label.
	 */
	public static function labels(): array {
		return array(
			self::MALWARE           => __( 'Malware or suspicious code found', 'nsol-security-monitor' ),
			self::FILE_CHANGE       => __( 'Suspicious file changes', 'nsol-security-monitor' ),
			self::VULNERABILITY     => __( 'Vulnerable or closed software', 'nsol-security-monitor' ),
			self::FAILED_LOGINS     => __( 'Many failed logins (lockouts)', 'nsol-security-monitor' ),
			self::ADMIN_CHANGE      => __( 'New or changed administrators', 'nsol-security-monitor' ),
			self::UNUSUAL_LOGIN     => __( 'Unusual logins', 'nsol-security-monitor' ),
			self::QUARANTINE        => __( 'Quarantine completed', 'nsol-security-monitor' ),
			self::QUARANTINE_FAILED => __( 'Quarantine failed or rolled back', 'nsol-security-monitor' ),
			self::RECOVERY          => __( 'File recovery completed', 'nsol-security-monitor' ),
			self::RECOVERY_FAILED   => __( 'File recovery failed', 'nsol-security-monitor' ),
			self::SCAN_COMPLETED    => __( 'Scan completed', 'nsol-security-monitor' ),
			self::SCAN_FAILED       => __( 'Scan failed', 'nsol-security-monitor' ),
			self::BASELINE          => __( 'Integrity baseline changed', 'nsol-security-monitor' ),
			self::SITE_SETTINGS     => __( 'Important site settings changed', 'nsol-security-monitor' ),
			self::PROBE             => __( 'Probing by anonymous visitors', 'nsol-security-monitor' ),
			self::HARDENING         => __( 'Hardening checks got worse', 'nsol-security-monitor' ),
			self::NSOLSM            => __( 'NSOL Security Monitor deactivated', 'nsol-security-monitor' ),
			self::MONITORING        => __( 'Monitoring problems (data sources, delivery)', 'nsol-security-monitor' ),
			self::TEST              => __( 'Test notification', 'nsol-security-monitor' ),
		);
	}

	/**
	 * Types an administrator can switch off (the test type cannot be).
	 *
	 * @return array<string, string>
	 */
	public static function configurable(): array {
		$labels = self::labels();
		unset( $labels[ self::TEST ] );
		return $labels;
	}

	/**
	 * Which notification an event raises, if any.
	 *
	 * @param string               $event_type Event type.
	 * @param array<string, mixed> $meta       Decoded event meta.
	 * @return string|null Notification type, or null for events that do not notify.
	 */
	public static function for_event( string $event_type, int $severity, array $meta ): ?string {
		switch ( $event_type ) {
			case EventTypes::SCAN_FINDINGS:
				return self::MALWARE;
			case EventTypes::INTEGRITY_CHANGES:
				return self::FILE_CHANGE;
			case EventTypes::AUTH_LOCKOUT:
				return self::FAILED_LOGINS;
			case EventTypes::USER_ADMIN_UNEXPLAINED:
			case EventTypes::USER_SUPER_ADMIN:
				return self::ADMIN_CHANGE;
			case EventTypes::USER_CREATED:
				// Only privileged accounts (logged at high severity) are worth an alert.
				return $severity >= EventTypes::SEVERITY_HIGH ? self::ADMIN_CHANGE : null;
			case EventTypes::USER_ROLE_CHANGED:
				return ! empty( $meta['escalation'] ) ? self::ADMIN_CHANGE : null;
			case EventTypes::AUTH_AFTER_FAILURES:
			case EventTypes::AUTH_NEW_DEVICE:
				return self::UNUSUAL_LOGIN;
			case EventTypes::QUARANTINE_DONE:
				// Automatic quarantines are summarized once per scan by the quarantine module.
				return 'auto' === ( $meta['reason'] ?? '' ) ? null : self::QUARANTINE;
			case EventTypes::QUARANTINE_FAILED:
			case EventTypes::QUARANTINE_ROLLBACK:
				return 'auto' === ( $meta['reason'] ?? '' ) ? null : self::QUARANTINE_FAILED;
			case EventTypes::RECOVERY_DONE:
				return self::RECOVERY;
			case EventTypes::RECOVERY_FAILED:
				return self::RECOVERY_FAILED;
			case EventTypes::SCAN_COMPLETED:
				return self::SCAN_COMPLETED;
			case EventTypes::SCAN_FAILED:
				return self::SCAN_FAILED;
			case EventTypes::INTEGRITY_BASELINE:
				return self::BASELINE;
			case EventTypes::SITE_OPTION_CHANGED:
				return self::SITE_SETTINGS;
			case EventTypes::PROBE_REST_DENIED:
			case EventTypes::PROBE_USER_ENUM:
				return self::PROBE;
			case EventTypes::HARDENING_REGRESSED:
				return self::HARDENING;
			case EventTypes::PLUGIN_SELF_DEACTIVATED:
				return self::NSOLSM;
			case EventTypes::VULN_SOURCE_ERROR:
				return self::MONITORING;
		}
		return null;
	}

	/**
	 * Severity options for channel thresholds.
	 *
	 * @return array<string, string>
	 */
	public static function threshold_options(): array {
		return array(
			'off'      => __( 'Off', 'nsol-security-monitor' ),
			'critical' => __( 'Critical only', 'nsol-security-monitor' ),
			'high'     => __( 'High and critical', 'nsol-security-monitor' ),
			'warning'  => __( 'Warning and above', 'nsol-security-monitor' ),
			'info'     => __( 'Everything', 'nsol-security-monitor' ),
		);
	}

	/**
	 * Minimum severity for a threshold setting, or null when the channel is off.
	 */
	public static function threshold( string $setting ): ?int {
		if ( 'off' === $setting ) {
			return null;
		}
		return EventTypes::severity_from_name( $setting ) ?? EventTypes::SEVERITY_HIGH;
	}
}
