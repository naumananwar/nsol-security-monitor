<?php
/**
 * The logged-in user's own two-factor authentication.
 *
 * Every change asks for the current password, so someone using a stolen
 * session cannot turn two-factor authentication on (locking the owner out)
 * or off.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Login\TwoFactor\TwoFactorManager;

defined( 'ABSPATH' ) || exit;

final class AccountController extends Controller {

	public function register_routes(): void {
		$ns       = Router::NAMESPACE;
		$loggedin = static fn() => is_user_logged_in() ? true : new \WP_Error( 'nsolsm_forbidden', __( 'You must be logged in.', 'nsol-security-monitor' ), array( 'status' => 401 ) );
		$password = array(
			'password' => array(
				'type'     => 'string',
				'required' => true,
			),
		);
		register_rest_route(
			$ns,
			'/account/2fa',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'status' ),
				'permission_callback' => $loggedin,
			)
		);
		register_rest_route(
			$ns,
			'/account/2fa/setup',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'setup' ),
				'permission_callback' => $loggedin,
				'args'                => $password,
			)
		);
		register_rest_route(
			$ns,
			'/account/2fa/confirm',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'confirm' ),
				'permission_callback' => $loggedin,
				'args'                => array(
					'code' => array(
						'type'     => 'string',
						'required' => true,
					),
				),
			)
		);
		register_rest_route(
			$ns,
			'/account/2fa/backup-codes',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'backup_codes' ),
				'permission_callback' => $loggedin,
				'args'                => $password,
			)
		);
		register_rest_route(
			$ns,
			'/account/2fa/disable',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'disable' ),
				'permission_callback' => $loggedin,
				'args'                => $password,
			)
		);
	}

	private function twofa(): TwoFactorManager {
		return $this->container->get( TwoFactorManager::class );
	}

	public function status(): \WP_REST_Response {
		$user   = wp_get_current_user();
		$status = $this->twofa()->status( $user );
		foreach ( array( 'enabled_at', 'backup_created', 'deadline' ) as $k ) {
			$status[ $k ] = $status[ $k ] ? gmdate( 'c', (int) $status[ $k ] ) : null;
		}
		$status['user'] = array(
			'login' => $user->user_login,
			'name'  => $user->display_name,
		);
		return $this->respond( $status );
	}

	/**
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function setup( \WP_REST_Request $request ) {
		$check = $this->check_password( $request );
		if ( $check ) {
			return $check;
		}
		return $this->respond( $this->twofa()->begin_setup( wp_get_current_user() ) );
	}

	/**
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function confirm( \WP_REST_Request $request ) {
		$limited = $this->rate_limit( 'account_2fa_confirm', 10 );
		if ( $limited ) {
			return $limited;
		}
		$codes = $this->twofa()->confirm_setup( wp_get_current_user(), sanitize_text_field( (string) $request->get_param( 'code' ) ) );
		return is_wp_error( $codes ) ? $codes : $this->respond( array( 'backup_codes' => $codes ) );
	}

	/**
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function backup_codes( \WP_REST_Request $request ) {
		$check = $this->check_password( $request );
		if ( $check ) {
			return $check;
		}
		$user = wp_get_current_user();
		if ( ! $this->twofa()->is_enabled( $user->ID ) ) {
			return new \WP_Error( 'nsolsm_2fa_off', __( 'Turn on two-factor authentication first.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		return $this->respond( array( 'backup_codes' => $this->twofa()->regenerate_codes( $user ) ) );
	}

	/**
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function disable( \WP_REST_Request $request ) {
		$check = $this->check_password( $request );
		if ( $check ) {
			return $check;
		}
		$user = wp_get_current_user();
		if ( ! $this->twofa()->is_enabled( $user->ID ) ) {
			return new \WP_Error( 'nsolsm_2fa_off', __( 'Two-factor authentication is already off.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		if ( $this->twofa()->is_required( $user ) ) {
			return new \WP_Error( 'nsolsm_2fa_required', __( 'Your role requires two-factor authentication, so it cannot be turned off. If you lost your device, use a backup code or ask an administrator to reset it.', 'nsol-security-monitor' ), array( 'status' => 403 ) );
		}
		$this->twofa()->disable( $user, $user->ID );
		return $this->status();
	}

	private function check_password( \WP_REST_Request $request ): ?\WP_Error {
		$limited = $this->rate_limit( 'account_2fa_password', 10 );
		if ( $limited ) {
			return $limited;
		}
		$user     = wp_get_current_user();
		$password = (string) $request->get_param( 'password' );
		if ( '' === $password || ! wp_check_password( $password, $user->user_pass, $user->ID ) ) {
			return new \WP_Error( 'nsolsm_wrong_password', __( 'Your current password is not correct.', 'nsol-security-monitor' ), array( 'status' => 403 ) );
		}
		return null;
	}
}
