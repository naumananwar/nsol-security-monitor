<?php
/**
 * Custom capabilities, mapped onto core capabilities at runtime.
 *
 * Mapping (rather than adding caps to roles) means nothing is written to the
 * roles option, nothing goes stale after uninstall, and on a network-activated
 * multisite only super admins (manage_network_options) control file-level
 * security, because all sites share one filesystem.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Core;

defined( 'ABSPATH' ) || exit;

final class Capabilities {

	/** View dashboards, findings and logs. */
	public const VIEW = 'nsolsm_view';

	/** Change settings and run scans. */
	public const MANAGE = 'nsolsm_manage';

	/** Quarantine, restore and delete files. */
	public const QUARANTINE = 'nsolsm_manage_quarantine';

	/** Export activity logs. */
	public const EXPORT = 'nsolsm_export';

	/**
	 * @return list<string>
	 */
	public static function all(): array {
		return array( self::VIEW, self::MANAGE, self::QUARANTINE, self::EXPORT );
	}

	public function register(): void {
		add_filter( 'map_meta_cap', array( $this, 'map' ), 10, 2 );
	}

	/**
	 * @param string[] $caps Primitive caps.
	 * @param string   $cap  Requested cap.
	 * @return string[]
	 */
	public function map( array $caps, string $cap ): array {
		if ( ! in_array( $cap, self::all(), true ) ) {
			return $caps;
		}
		$base = self::is_network_mode() ? 'manage_network_options' : 'manage_options';
		/**
		 * Filters the core capability a NSOL Security Monitor capability maps to.
		 *
		 * Returning an unknown capability denies access to everyone except super admins.
		 *
		 * @param string $base Core capability.
		 * @param string $cap  NSOL Security Monitor capability.
		 */
		$mapped = apply_filters( 'nsolsm_capability_map', $base, $cap );
		return array( is_string( $mapped ) && '' !== $mapped ? $mapped : $base );
	}

	/**
	 * True when the plugin is network-activated on multisite.
	 */
	public static function is_network_mode(): bool {
		if ( ! is_multisite() ) {
			return false;
		}
		if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
			\NsolSecurityMonitor\Core\Paths::admin_include( 'plugin.php' );
		}
		return is_plugin_active_for_network( plugin_basename( NSOLSM_FILE ) );
	}
}
