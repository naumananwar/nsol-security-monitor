<?php
/**
 * Central place for product naming so the brand can change without code rewrites.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Core;

defined( 'ABSPATH' ) || exit;

final class Branding {

	/** @var array<string, string>|null */
	private static ?array $cache = null;

	/**
	 * Branding values. White-label add-ons may filter these.
	 *
	 * @return array{name: string, short_name: string, tagline: string, menu_slug: string, support_url: string, docs_url: string}
	 */
	public static function all(): array {
		if ( null === self::$cache ) {
			$defaults = array(
				'name'        => 'NSOL Security Monitor',
				'short_name'  => 'NSOL Security',
				'tagline'     => __( 'Security monitoring and malware scanning for WordPress.', 'nsol-security-monitor' ),
				'menu_slug'   => 'nsolsm',
				'support_url' => 'https://wordpress.org/support/plugin/nsol-security-monitor/',
				'docs_url'    => 'https://wordpress.org/plugins/nsol-security-monitor/',
			);
			/**
			 * Filters the product branding.
			 *
			 * @param array<string, string> $branding Branding values.
			 */
			$filtered = apply_filters( 'nsolsm_branding', $defaults );
			$clean    = array();
			foreach ( $defaults as $key => $value ) {
				$clean[ $key ] = isset( $filtered[ $key ] ) && is_string( $filtered[ $key ] ) && '' !== $filtered[ $key ] ? $filtered[ $key ] : $value;
			}
			// The menu slug feeds URLs and hook names; keep it strictly safe.
			$clean['menu_slug'] = sanitize_key( $clean['menu_slug'] ) ?: 'nsolsm';
			self::$cache        = $clean;
		}
		return self::$cache;
	}

	public static function get( string $key ): string {
		return self::all()[ $key ] ?? '';
	}
}
