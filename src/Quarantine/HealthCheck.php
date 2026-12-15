<?php
/**
 * Site health probe used around quarantine operations.
 *
 * Requests the home page and admin-ajax.php over loopback (front end and
 * admin context load all active plugins and the theme). A PHP fatal error
 * shows as HTTP 500. Any other answer, including 400/403/404, means
 * WordPress finished loading. If loopback requests do not work on this
 * server, the result is "unknown" and nothing is rolled back automatically.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Quarantine;

defined( 'ABSPATH' ) || exit;

final class HealthCheck {

	public const OK      = 'ok';
	public const BROKEN  = 'broken';
	public const UNKNOWN = 'unknown';

	/**
	 * @return array{result: string, checks: array<string, int>}
	 */
	public function run(): array {
		/**
		 * Filters whether quarantine operations probe the site over loopback.
		 *
		 * @param bool $enabled Default true.
		 */
		if ( ! apply_filters( 'nsolsm_quarantine_health_check', true ) ) {
			return array(
				'result' => self::UNKNOWN,
				'checks' => array(),
			);
		}
		$targets = array(
			'home'  => add_query_arg( 'nsolsm-health', (string) wp_rand(), home_url( '/' ) ),
			'admin' => add_query_arg( 'action', 'nsolsm_health', admin_url( 'admin-ajax.php' ) ),
		);
		$checks  = array();
		$broken  = false;
		$unknown = false;
		foreach ( $targets as $name => $url ) {
			$response = wp_remote_get(
				$url,
				array(
					'timeout'     => 15,
					'redirection' => 0,
					'headers'     => array( 'Cache-Control' => 'no-cache' ),
					/** This filter is documented in wp-includes/class-wp-http-streams.php */
					'sslverify'   => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook used for loopback requests.
				)
			);
			$code            = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
			$checks[ $name ] = $code;
			if ( 0 === $code ) {
				$unknown = true;
			} elseif ( $code >= 500 ) {
				$broken = true;
			}
		}
		return array(
			'result' => $broken ? self::BROKEN : ( $unknown ? self::UNKNOWN : self::OK ),
			'checks' => $checks,
		);
	}
}
