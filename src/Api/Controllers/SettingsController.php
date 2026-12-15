<?php
/**
 * Settings endpoints.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Setup\SetupState;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Settings\Schema;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class SettingsController extends Controller {

	public function register_routes(): void {
		register_rest_route(
			Router::NAMESPACE,
			'/settings',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'get_all' ),
				'permission_callback' => $this->can_manage(),
			)
		);
		register_rest_route(
			Router::NAMESPACE,
			'/settings/(?P<section>[a-z0-9_]+)',
			array(
				'methods'             => \WP_REST_Server::EDITABLE,
				'callback'            => array( $this, 'update' ),
				'permission_callback' => $this->can_manage(),
				'args'                => array(
					'section' => array(
						'type'     => 'string',
						'required' => true,
					),
					'values'  => array(
						'type'     => 'object',
						'required' => true,
					),
				),
			)
		);
	}

	public function get_all(): \WP_REST_Response {
		$schema   = $this->container->get( Schema::class );
		$settings = $this->container->get( Settings::class );
		$values   = array();
		foreach ( array_keys( $schema->sections() ) as $section ) {
			$values[ $section ] = $settings->section( $section );
		}
		return $this->respond(
			array(
				'schema' => $schema->public_schema(),
				'values' => $values,
			)
		);
	}

	public function update( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'settings_update', 20, 60 );
		if ( $limited ) {
			return $limited;
		}
		$section = (string) $request->get_param( 'section' );
		$values  = $request->get_param( 'values' );
		if ( ! is_array( $values ) ) {
			return new \WP_Error( 'nsolsm_invalid', __( 'Invalid payload.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}

		// Saving settings is the administrator's choice of what runs automatically.
		SetupState::consent();
		$settings = $this->container->get( Settings::class );
		$result   = $settings->update( $section, $values );
		if ( $result instanceof \WP_Error ) {
			return $result;
		}
		return $this->respond(
			array(
				'values'  => $settings->section( $section ),
				'changed' => array_keys( $result ),
			)
		);
	}
}
