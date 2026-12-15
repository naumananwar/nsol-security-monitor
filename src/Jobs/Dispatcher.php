<?php
/**
 * Keeps background jobs moving between requests.
 *
 * Two independent mechanisms, so one failing does not stall a scan:
 *  - a non-blocking loopback request to admin-ajax.php, authenticated by a
 *    random per-job token (never sent to the browser); and
 *  - a WP-Cron single event as a watchdog, which runs on the next page load
 *    or server cron even when loopback requests are blocked.
 * When an administrator has the scan screen open, the screen's own polling
 * also advances the job. Every path goes through the same lock, so they never
 * run concurrently.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Jobs;

defined( 'ABSPATH' ) || exit;

final class Dispatcher {

	public const HOOK          = 'nsolsm_scan_tick';
	public const AJAX_ACTION   = 'nsolsm_scan_tick';
	private const TOKEN_OPTION = 'nsolsm_job_token';
	private const SLOW_FLAG    = 'nsolsm_loopback_blocking';

	/**
	 * Request another run of the job soon.
	 */
	public function dispatch( int $job_id ): void {
		if ( ! wp_next_scheduled( self::HOOK, array( $job_id ) ) ) {
			wp_schedule_single_event( time() + 60, self::HOOK, array( $job_id ) );
		}
		$this->loopback( self::AJAX_ACTION, array( 'job' => $job_id ) );
	}

	/**
	 * Continue another kind of background job: a WP-Cron single event as
	 * the watchdog plus a loopback request to the given AJAX action.
	 *
	 * @param string $hook   Cron hook that continues the job.
	 * @param string $action admin-ajax action that continues the job (checks the token).
	 */
	public function nudge( string $hook, string $action ): void {
		if ( ! wp_next_scheduled( $hook ) ) {
			wp_schedule_single_event( time() + 60, $hook );
		}
		$this->loopback( $action, array() );
	}

	public function clear( int $job_id ): void {
		wp_clear_scheduled_hook( self::HOOK, array( $job_id ) );
	}

	/**
	 * @param array<string, int|string> $body Extra POST fields.
	 */
	private function loopback( string $action, array $body ): void {
		/**
		 * Filters whether to use loopback requests to continue background jobs.
		 * Return false on hosts that block them; WP-Cron still advances jobs.
		 *
		 * @param bool $enabled Enabled.
		 */
		if ( ! apply_filters( 'nsolsm_use_loopback', true ) || get_site_transient( self::SLOW_FLAG ) ) {
			return;
		}
		$url     = add_query_arg( 'action', $action, admin_url( 'admin-ajax.php' ) );
		$started = microtime( true );
		wp_remote_post(
			$url,
			array(
				'timeout'   => 0.01,
				'blocking'  => false,
				'sslverify' => (bool) apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core filter.
				'body'      => $body + array( 'token' => self::token() ),
			)
		);
		// A non-blocking request returns at once. If it waited, this server
		// handles requests one at a time or ignores the timeout: stop using
		// loopbacks for a day so no page waits for a background job.
		// WP-Cron and the open admin screen keep jobs moving.
		if ( microtime( true ) - $started > 2.0 ) {
			set_site_transient( self::SLOW_FLAG, 1, DAY_IN_SECONDS );
		}
	}

	/**
	 * Verify a loopback token in constant time.
	 */
	public static function verify( string $token ): bool {
		return '' !== $token && hash_equals( self::token(), $token );
	}

	private static function token(): string {
		$token = (string) get_site_option( self::TOKEN_OPTION, '' );
		if ( strlen( $token ) < 32 ) {
			$token = wp_generate_password( 40, false, false );
			update_site_option( self::TOKEN_OPTION, $token );
		}
		return $token;
	}
}
