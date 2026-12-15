<?php
/**
 * Edition, add-ons and add-on licences.
 *
 * Licence keys pass through to the add-on's provider and are never echoed
 * back, logged or stored by core.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Core\Edition;
use NsolSecurityMonitor\Extensions\AddonRegistry;
use NsolSecurityMonitor\Licensing\LicenseManager;

defined( 'ABSPATH' ) || exit;

final class AddonsController extends Controller {

	public function register_routes(): void {
		register_rest_route(
			Router::NAMESPACE,
			'/addons',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'index' ),
				'permission_callback' => $this->can_manage(),
			)
		);
		register_rest_route(
			Router::NAMESPACE,
			'/addons/(?P<addon>[a-z0-9_-]{1,64})/license',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'license' ),
				'permission_callback' => $this->can_manage(),
				'args'                => array(
					'action' => array(
						'type'     => 'string',
						'enum'     => array( 'activate', 'deactivate', 'refresh' ),
						'required' => true,
					),
					'key'    => array(
						'type'      => 'string',
						'default'   => '',
						'maxLength' => 200,
					),
				),
			)
		);
	}

	public function index(): \WP_REST_Response {
		return $this->respond(
			array(
				'edition'     => array(
					'slug' => Edition::slug(),
					'name' => Edition::name(),
				),
				'api_version' => AddonRegistry::API_VERSION,
				'features'    => Edition::features(),
				'addons'      => $this->container->get( LicenseManager::class )->overview(),
			)
		);
	}

	/**
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function license( \WP_REST_Request $request ) {
		$limited = $this->rate_limit( 'license', 10, 300 );
		if ( $limited ) {
			return $limited;
		}
		$result = $this->container->get( LicenseManager::class )->act( (string) $request['addon'], (string) $request['action'], (string) $request['key'] );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return $this->respond( array( 'license' => $result ) );
	}
}
