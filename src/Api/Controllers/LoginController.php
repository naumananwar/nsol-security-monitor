<?php
/**
 * Login security administration: overview, lockouts, failed attempts and
 * user accounts.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Login\LoginManager;
use NsolSecurityMonitor\Login\TwoFactor\TwoFactorManager;

defined( 'ABSPATH' ) || exit;

final class LoginController extends Controller {

	public function register_routes(): void {
		$ns = Router::NAMESPACE;
		register_rest_route(
			$ns,
			'/login',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'overview' ),
				'permission_callback' => $this->can_view(),
			)
		);
		register_rest_route(
			$ns,
			'/login/lockouts',
			array(
				array(
					'methods'             => \WP_REST_Server::READABLE,
					'callback'            => array( $this, 'lockouts' ),
					'permission_callback' => $this->can_view(),
				),
				array(
					'methods'             => \WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'block' ),
					'permission_callback' => $this->can_manage(),
					'args'                => array(
						'ip'      => array(
							'type'     => 'string',
							'required' => true,
						),
						'minutes' => array(
							'type'    => 'integer',
							'minimum' => 5,
							'maximum' => 43200,
							'default' => 1440,
						),
						'note'    => array(
							'type'      => 'string',
							'maxLength' => 191,
							'default'   => '',
						),
					),
				),
			)
		);
		register_rest_route(
			$ns,
			'/login/lockouts/(?P<id>\d+)/release',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'release' ),
				'permission_callback' => $this->can_manage(),
			)
		);
		register_rest_route(
			$ns,
			'/login/attempts',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'attempts' ),
				'permission_callback' => $this->can_view(),
				'args'                => array(
					'hours' => array(
						'type'    => 'integer',
						'minimum' => 1,
						'maximum' => 48,
						'default' => 24,
					),
				),
			)
		);
		register_rest_route(
			$ns,
			'/login/users',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'users' ),
				'permission_callback' => $this->can_view(),
				'args'                => array(
					'search' => array(
						'type'      => 'string',
						'maxLength' => 60,
						'default'   => '',
					),
					'page'   => array(
						'type'    => 'integer',
						'minimum' => 1,
						'default' => 1,
					),
				),
			)
		);
		register_rest_route(
			$ns,
			'/login/users/(?P<id>\d+)/(?P<action>reset-2fa|logout-everywhere)',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'user_action' ),
				'permission_callback' => $this->can_manage(),
			)
		);
	}

	private function manager(): LoginManager {
		return $this->container->get( LoginManager::class );
	}

	public function overview(): \WP_REST_Response {
		return $this->respond( $this->manager()->overview() );
	}

	public function lockouts(): \WP_REST_Response {
		return $this->respond( $this->manager()->lockouts() );
	}

	public function attempts( \WP_REST_Request $request ): \WP_REST_Response {
		return $this->respond( array( 'items' => $this->manager()->attempts_by_address( (int) $request->get_param( 'hours' ) ) ) );
	}

	public function users( \WP_REST_Request $request ): \WP_REST_Response {
		return $this->respond( $this->manager()->users( sanitize_text_field( (string) $request->get_param( 'search' ) ), (int) $request->get_param( 'page' ) ) );
	}

	/**
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function block( \WP_REST_Request $request ) {
		$limited = $this->rate_limit( 'login_block', 20 );
		if ( $limited ) {
			return $limited;
		}
		$result = $this->manager()->block( (string) $request->get_param( 'ip' ), (int) $request->get_param( 'minutes' ), (string) $request->get_param( 'note' ), get_current_user_id() );
		return is_wp_error( $result ) ? $result : $this->respond( $result, 201 );
	}

	/**
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function release( \WP_REST_Request $request ) {
		$limited = $this->rate_limit( 'login_release', 30 );
		if ( $limited ) {
			return $limited;
		}
		$result = $this->manager()->release( (int) $request['id'], get_current_user_id() );
		return is_wp_error( $result ) ? $result : $this->respond( array( 'released' => true ) );
	}

	/**
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function user_action( \WP_REST_Request $request ) {
		$limited = $this->rate_limit( 'login_user_action', 20 );
		if ( $limited ) {
			return $limited;
		}
		$user = get_userdata( (int) $request['id'] );
		if ( ! $user ) {
			return new \WP_Error( 'nsolsm_not_found', __( 'User not found.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		if ( ! current_user_can( 'edit_user', $user->ID ) ) {
			return new \WP_Error( 'nsolsm_forbidden', __( 'You are not allowed to change this user.', 'nsol-security-monitor' ), array( 'status' => 403 ) );
		}
		if ( 'reset-2fa' === $request['action'] ) {
			$twofa = $this->container->get( TwoFactorManager::class );
			if ( ! $twofa->is_enabled( $user->ID ) ) {
				return new \WP_Error( 'nsolsm_2fa_off', __( 'Two-factor authentication is not turned on for this user.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
			}
			$twofa->disable( $user, get_current_user_id() );
		} else {
			$this->manager()->destroy_sessions( $user, get_current_user_id() );
		}
		return $this->respond( $this->manager()->user_row( $user ) );
	}
}
