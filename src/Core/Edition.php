<?php
/**
 * Feature availability by edition.
 *
 * The free plugin contains no locked code and no license checks (WordPress.org
 * guideline 5). Separately distributed add-ons declare extra features through
 * the add-on registry (or the `nsolsm_features` filter); security behaviour
 * never depends on licensing.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Core;

use NsolSecurityMonitor\Extensions\AddonRegistry;

defined( 'ABSPATH' ) || exit;

final class Edition {

	public static function has( string $feature ): bool {
		return in_array( $feature, self::features(), true );
	}

	/**
	 * @return list<string>
	 */
	public static function features(): array {
		$features = self::registry()?->features() ?? array();
		/**
		 * Filters the list of enabled add-on features.
		 *
		 * @param string[] $features Feature identifiers.
		 */
		$filtered = apply_filters( 'nsolsm_features', $features );
		return is_array( $filtered ) ? array_values( array_filter( $filtered, 'is_string' ) ) : $features;
	}

	/**
	 * Edition slug: free, pro or agency.
	 */
	public static function slug(): string {
		return self::registry()?->edition() ?? 'free';
	}

	/**
	 * Human-readable edition name for diagnostics.
	 */
	public static function name(): string {
		$default = match ( self::slug() ) {
			'agency' => 'Agency',
			'pro'    => 'Pro',
			default  => 'Free',
		};
		/**
		 * Filters the edition name shown in diagnostics and reports.
		 *
		 * @param string $name Edition name.
		 */
		$name = apply_filters( 'nsolsm_edition_name', $default );
		return is_string( $name ) && '' !== $name ? $name : $default;
	}

	private static function registry(): ?AddonRegistry {
		if ( ! class_exists( Plugin::class, false ) ) {
			return null;
		}
		try {
			$registry = Plugin::container()->get( AddonRegistry::class );
		} catch ( \Throwable $e ) {
			return null;
		}
		return $registry instanceof AddonRegistry ? $registry : null;
	}
}
