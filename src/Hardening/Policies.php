<?php
/**
 * Opt-in hardening measures applied at runtime.
 *
 * Every measure is a setting (Settings > Hardening, or the Hardening
 * screen), off by default, and fully reversed by turning it off: nothing is
 * written to wp-config.php or server files. The one exception in effect is
 * HSTS, which browsers remember (see its help text).
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Hardening;

use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class Policies {

	public const HSTS_MAX_AGE = 15552000; // 180 days.

	public function __construct( private Settings $settings ) {}

	private function on( string $key ): bool {
		return (bool) $this->settings->get( 'hardening', $key, false );
	}

	public function register(): void {
		if ( $this->on( 'disable_file_editor' ) ) {
			add_filter( 'map_meta_cap', array( $this, 'block_file_editor' ), 10, 2 );
		}
		if ( $this->on( 'security_headers' ) || $this->on( 'hsts' ) ) {
			add_action( 'send_headers', array( $this, 'send_headers' ) );
			add_action( 'admin_init', array( $this, 'send_headers' ) );
			add_action( 'login_init', array( $this, 'send_headers' ) );
		}
		if ( $this->on( 'hide_generator' ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
		}
		if ( $this->on( 'restrict_rest_users' ) ) {
			add_filter( 'rest_pre_dispatch', array( $this, 'restrict_rest_users' ), 10, 3 );
		}
		if ( $this->on( 'block_author_scans' ) ) {
			add_action( 'parse_request', array( $this, 'block_author_scans' ), 1 );
		}
	}

	/**
	 * @param string[] $caps Primitive capabilities.
	 * @param string   $cap  Requested capability.
	 * @return string[]
	 */
	public function block_file_editor( $caps, $cap ): array {
		if ( in_array( $cap, array( 'edit_plugins', 'edit_themes', 'edit_files' ), true ) ) {
			return array( 'do_not_allow' );
		}
		return (array) $caps;
	}

	public function send_headers(): void {
		if ( headers_sent() ) {
			return;
		}
		foreach ( $this->headers( is_ssl() ) as $name => $value ) {
			header( $name . ': ' . $value );
		}
	}

	/**
	 * Headers the enabled measures send.
	 *
	 * @return array<string, string>
	 */
	public function headers( bool $https ): array {
		$out = array();
		if ( $this->on( 'security_headers' ) ) {
			$out['X-Content-Type-Options'] = 'nosniff';
			$out['X-Frame-Options']        = 'SAMEORIGIN';
			$out['Referrer-Policy']        = 'strict-origin-when-cross-origin';
		}
		if ( $https && $this->on( 'hsts' ) ) {
			$out['Strict-Transport-Security'] = 'max-age=' . self::HSTS_MAX_AGE;
		}
		return $out;
	}

	/**
	 * Refuse the user list endpoints to visitors who cannot list users.
	 *
	 * @param mixed            $result  Response to short-circuit with.
	 * @param \WP_REST_Server  $server  Server.
	 * @param \WP_REST_Request $request Request.
	 * @return mixed
	 */
	public function restrict_rest_users( $result, $server, $request ) {
		if ( null !== $result || ! $request instanceof \WP_REST_Request ) {
			return $result;
		}
		if ( 1 === preg_match( '#^/wp/v2/users(?:/|$)#', $request->get_route() ) && ! current_user_can( 'list_users' ) ) {
			// Logged-in users may still read their own record (/users/me).
			if ( is_user_logged_in() && 1 === preg_match( '#^/wp/v2/users/(me|' . get_current_user_id() . ')$#', $request->get_route() ) ) {
				return $result;
			}
			return new \WP_Error( 'rest_user_cannot_view', __( 'Sorry, you are not allowed to list users.', 'nsol-security-monitor' ), array( 'status' => rest_authorization_required_code() ) );
		}
		return $result;
	}

	/**
	 * ?author=N reveals usernames through the redirect to /author/name/.
	 * Answer such requests from anonymous visitors with "not found".
	 *
	 * @param \WP $wp Request.
	 */
	public function block_author_scans( $wp ): void {
		if ( is_admin() || is_user_logged_in() || ! $wp instanceof \WP ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only check of a public query variable.
		$raw = isset( $_GET['author'] ) && is_scalar( $_GET['author'] ) ? sanitize_text_field( wp_unslash( (string) $_GET['author'] ) ) : ( $wp->query_vars['author'] ?? null );
		if ( null === $raw || '' === $raw || ! is_scalar( $raw ) || ! preg_match( '/^-?\d+$/', (string) $raw ) ) {
			return;
		}
		status_header( 404 );
		nocache_headers();
		wp_die( esc_html__( 'Not found.', 'nsol-security-monitor' ), '', array( 'response' => 404 ) );
	}
}
