<?php
/**
 * Base REST controller with capability-based permission callbacks.
 *
 * Every route must declare a permission callback built from these helpers;
 * there are no public routes. Cookie-authenticated requests are protected
 * against CSRF by core's X-WP-Nonce check (without a valid nonce the user is
 * treated as logged out and the capability check fails).
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api;

use NsolSecurityMonitor\Core\Capabilities;
use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Security\RateLimiter;

defined( 'ABSPATH' ) || exit;

abstract class Controller {

	public function __construct( protected Container $container ) {}

	abstract public function register_routes(): void;

	/**
	 * @return callable(): (bool|\WP_Error)
	 */
	protected function can( string $capability ): callable {
		return static function () use ( $capability ) {
			if ( current_user_can( $capability ) ) {
				return true;
			}
			return new \WP_Error(
				'nsolsm_forbidden',
				__( 'You do not have permission to access NSOL Security Monitor.', 'nsol-security-monitor' ),
				array( 'status' => is_user_logged_in() ? 403 : 401 )
			);
		};
	}

	protected function can_view(): callable {
		return $this->can( Capabilities::VIEW );
	}

	protected function can_manage(): callable {
		return $this->can( Capabilities::MANAGE );
	}

	protected function rate_limit( string $action, int $limit = 30, int $window = 60 ): ?\WP_Error {
		return $this->container->get( RateLimiter::class )->check( $action, $limit, $window );
	}

	/**
	 * Wrap data in a response with no-store caching headers (security data must
	 * not land in shared caches).
	 */
	protected function respond( mixed $data, int $status = 200 ): \WP_REST_Response {
		$response = new \WP_REST_Response( $data, $status );
		$response->header( 'Cache-Control', 'no-store, private' );
		return $response;
	}

	/**
	 * Convert a UTC MySQL datetime to ISO-8601 for the client.
	 */
	protected static function iso( string $mysql_utc ): string {
		$ts = strtotime( $mysql_utc . ' UTC' );
		return false === $ts ? '' : gmdate( 'c', $ts );
	}
}
