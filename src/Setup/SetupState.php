<?php
/**
 * Whether the setup wizard was completed or skipped.
 *
 * The wizard is never forced: there is no redirect on activation. The
 * dashboard offers it until it is completed or dismissed.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Setup;

defined( 'ABSPATH' ) || exit;

final class SetupState {

	public const OPTION = 'nsolsm_setup';

	/**
	 * @return array{completed_at: int, dismissed: bool, automatic: bool}
	 */
	public static function get(): array {
		$raw = get_site_option( self::OPTION, array() );
		$raw = is_array( $raw ) ? $raw : array();
		return array(
			'completed_at' => (int) ( $raw['completed_at'] ?? 0 ),
			'dismissed'    => ! empty( $raw['dismissed'] ),
			'automatic'    => self::automatic_allowed(),
		);
	}

	/**
	 * Whether automatic background work may run: scheduled checks, lookups
	 * on WordPress.org and requests to this site. Nothing runs on its own
	 * until an administrator has completed the setup wizard or saved the
	 * settings, so activation alone never contacts any server.
	 */
	public static function automatic_allowed(): bool {
		$raw = get_site_option( self::OPTION, array() );
		$raw = is_array( $raw ) ? $raw : array();
		$ok  = (int) ( $raw['completed_at'] ?? 0 ) > 0 || (int) ( $raw['consented_at'] ?? 0 ) > 0;
		/**
		 * Filters whether automatic background work is allowed.
		 *
		 * @param bool $ok Whether setup was completed or settings were saved.
		 */
		return (bool) apply_filters( 'nsolsm_automatic_allowed', $ok );
	}

	/**
	 * Record that an administrator chose the settings (Settings screen or
	 * setup wizard), which allows the automatic work they configured.
	 */
	public static function consent(): void {
		$raw = get_site_option( self::OPTION, array() );
		$raw = is_array( $raw ) ? $raw : array();
		if ( (int) ( $raw['consented_at'] ?? 0 ) > 0 ) {
			return;
		}
		$raw['consented_at'] = time();
		update_site_option( self::OPTION, $raw );
	}

	public static function complete(): void {
		update_site_option(
			self::OPTION,
			array(
				'completed_at' => time(),
				'consented_at' => time(),
				'completed_by' => get_current_user_id(),
				'dismissed'    => false,
			)
		);
	}

	public static function dismiss( bool $dismissed = true ): void {
		$raw              = get_site_option( self::OPTION, array() );
		$raw              = is_array( $raw ) ? $raw : array();
		$raw['dismissed'] = $dismissed;
		update_site_option( self::OPTION, $raw );
	}
}
