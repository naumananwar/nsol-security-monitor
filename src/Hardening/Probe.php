<?php
/**
 * Loopback HTTP requests for hardening checks: requests this site the way a
 * visitor would (not logged in) to see what is really exposed.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Hardening;

defined( 'ABSPATH' ) || exit;

final class Probe {

	/**
	 * Set when a request to this site got no answer at all (timeout or
	 * connection error). Further requests in the same run are skipped, so a
	 * server that cannot request its own pages (loopback requests blocked,
	 * or a single-process development server) costs one timeout, not one
	 * per check.
	 *
	 * @var string Error message of the failed request, or ''.
	 */
	private string $unavailable = '';

	/**
	 * @return array{code: int, body: string, headers: array<string, string>, location: string, error: string}
	 */
	public function get( string $url, string $method = 'GET' ): array {
		if ( '' !== $this->unavailable ) {
			return array(
				'code'     => 0,
				'body'     => '',
				'headers'  => array(),
				'location' => '',
				'error'    => $this->unavailable,
			);
		}
		$response = wp_remote_request(
			$url,
			array(
				'method'              => $method,
				'timeout'             => 8,
				'redirection'         => 0,
				'limit_response_size' => 65536,
				'cookies'             => array(),
				'headers'             => array( 'Cache-Control' => 'no-cache' ),
				/** This filter is documented in wp-includes/class-wp-http-streams.php */
				'sslverify'           => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook used for loopback requests.
			)
		);
		if ( is_wp_error( $response ) ) {
			$this->unavailable = $response->get_error_message();
			return array(
				'code'     => 0,
				'body'     => '',
				'headers'  => array(),
				'location' => '',
				'error'    => $response->get_error_message(),
			);
		}
		$headers = array();
		$raw     = wp_remote_retrieve_headers( $response );
		$raw     = is_object( $raw ) && method_exists( $raw, 'getAll' ) ? $raw->getAll() : (array) $raw;
		foreach ( $raw as $name => $value ) {
			$headers[ strtolower( (string) $name ) ] = is_array( $value ) ? implode( ', ', $value ) : (string) $value;
		}
		return array(
			'code'     => (int) wp_remote_retrieve_response_code( $response ),
			'body'     => (string) wp_remote_retrieve_body( $response ),
			'headers'  => $headers,
			'location' => (string) ( $headers['location'] ?? '' ),
			'error'    => '',
		);
	}

	/**
	 * Whether a URL serves content to anonymous visitors (HTTP 200 with a body).
	 */
	public function reachable( string $url ): ?bool {
		$r = $this->get( $url );
		if ( 0 === $r['code'] ) {
			return null;
		}
		return 200 === $r['code'] && '' !== $r['body'];
	}
}
