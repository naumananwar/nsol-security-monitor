<?php
/**
 * Diagnostics endpoint.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Core\Diagnostics;

defined( 'ABSPATH' ) || exit;

final class SystemController extends Controller {

	public function register_routes(): void {
		register_rest_route(
			Router::NAMESPACE,
			'/system',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'report' ),
				'permission_callback' => $this->can_manage(),
			)
		);
	}

	public function report(): \WP_REST_Response {
		return $this->respond( array( 'groups' => ( new Diagnostics( $this->container ) )->report() ) );
	}
}
