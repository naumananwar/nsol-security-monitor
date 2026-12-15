<?php
/**
 * Fixed-window rate limiter backed by transients (object cache when present).
 *
 * Used to throttle expensive admin operations (starting scans, exports) and
 * REST mutations, so a compromised low-trust session or a stuck UI cannot
 * hammer the server.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Security;

defined( 'ABSPATH' ) || exit;

final class RateLimiter {

	/**
	 * Record a hit and report whether it is within the limit.
	 *
	 * @param string $bucket Logical bucket, e.g. "settings_update:42".
	 * @param int    $limit  Max hits per window.
	 * @param int    $window Window length in seconds.
	 */
	public function hit( string $bucket, int $limit, int $window ): bool {
		$key   = 'nsolsm_rl_' . md5( $bucket . '|' . intdiv( time(), max( 1, $window ) ) );
		$count = (int) get_transient( $key );
		if ( $count >= $limit ) {
			return false;
		}
		set_transient( $key, $count + 1, $window );
		return true;
	}

	/**
	 * Convenience for REST handlers: returns a 429 error when over the limit.
	 */
	public function check( string $action, int $limit = 30, int $window = 60 ): ?\WP_Error {
		$bucket = $action . ':' . get_current_user_id();
		if ( $this->hit( $bucket, $limit, $window ) ) {
			return null;
		}
		return new \WP_Error(
			'nsolsm_rate_limited',
			__( 'Too many requests. Please wait a moment and try again.', 'nsol-security-monitor' ),
			array( 'status' => 429 )
		);
	}
}
