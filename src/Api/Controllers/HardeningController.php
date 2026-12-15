<?php
/**
 * Hardening checklist, opt-in measures and server rules.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Hardening\Checks;
use NsolSecurityMonitor\Hardening\HardeningManager;
use NsolSecurityMonitor\Hardening\ServerRules;

defined( 'ABSPATH' ) || exit;

final class HardeningController extends Controller {

	public function register_routes(): void {
		$ns = Router::NAMESPACE;
		register_rest_route(
			$ns,
			'/hardening',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'index' ),
				'permission_callback' => $this->can_view(),
			)
		);
		register_rest_route(
			$ns,
			'/hardening/check',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'check' ),
				'permission_callback' => $this->can_manage(),
			)
		);
		register_rest_route(
			$ns,
			'/hardening/policies',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'policy' ),
				'permission_callback' => $this->can_manage(),
				'args'                => array(
					'policy'  => array(
						'type'     => 'string',
						'enum'     => HardeningManager::POLICIES,
						'required' => true,
					),
					'enabled' => array(
						'type'     => 'boolean',
						'required' => true,
					),
				),
			)
		);
		register_rest_route(
			$ns,
			'/hardening/rules/(?P<rule>uploads_php|directory_listing)',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'rule' ),
				'permission_callback' => $this->can_manage(),
				'args'                => array(
					'action' => array(
						'type'     => 'string',
						'enum'     => array( 'apply', 'revert' ),
						'required' => true,
					),
				),
			)
		);
	}

	private function manager(): HardeningManager {
		return $this->container->get( HardeningManager::class );
	}

	/**
	 * @param array{checked_at: int, results: list<array<string, mixed>>, regressions: list<string>} $data Results.
	 * @param array<string, mixed>                                                                   $extra Extra fields.
	 */
	private function payload( array $data, array $extra = array() ): \WP_REST_Response {
		$policies = array();
		foreach ( HardeningManager::POLICIES as $p ) {
			$policies[ $p ] = array(
				'label'   => HardeningManager::policy_label( $p ),
				'enabled' => (bool) $this->container->get( \NsolSecurityMonitor\Settings\Settings::class )->get( 'hardening', $p, false ),
			);
		}
		return $this->respond(
			array_merge(
				array(
					'checked_at'  => $data['checked_at'] ? gmdate( 'c', $data['checked_at'] ) : null,
					'results'     => $data['results'],
					'regressions' => $data['regressions'],
					'counts'      => HardeningManager::counts( $data['results'] ),
					'groups'      => Checks::groups(),
					'policies'    => $policies,
					'server'      => array(
						'htaccess' => ServerRules::supported(),
						'software' => isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( (string) $_SERVER['SERVER_SOFTWARE'] ) ) : '',
					),
				),
				$extra
			)
		);
	}

	public function index(): \WP_REST_Response {
		$data = $this->manager()->latest();
		if ( 0 === $data['checked_at'] && current_user_can( \NsolSecurityMonitor\Core\Capabilities::MANAGE ) ) {
			$data = $this->manager()->run( true );
		}
		return $this->payload( $data );
	}

	public function check(): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'hardening_check', 6, 60 );
		if ( $limited ) {
			return $limited;
		}
		return $this->payload( $this->manager()->run( true ) );
	}

	public function policy( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'hardening_change', 20, 60 );
		if ( $limited ) {
			return $limited;
		}
		$res = $this->manager()->set_policy( (string) $request['policy'], (bool) $request['enabled'] );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		// Policies take effect on the next request; re-run the checks that do not need one.
		return $this->payload( $this->manager()->run( false ), array( 'message' => __( 'Saved. Run the checks again to test it from a visitor\'s point of view.', 'nsol-security-monitor' ) ) );
	}

	public function rule( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'hardening_change', 20, 60 );
		if ( $limited ) {
			return $limited;
		}
		$rule = (string) $request['rule'];
		if ( 'apply' === $request['action'] ) {
			$res = $this->manager()->apply_rule( $rule, get_current_user_id() );
			if ( is_wp_error( $res ) ) {
				return $res;
			}
			$message = $res['message'];
			$ok      = $res['applied'];
		} else {
			$res = $this->manager()->revert_rule( $rule );
			if ( is_wp_error( $res ) ) {
				return $res;
			}
			$message = __( 'Rule removed.', 'nsol-security-monitor' );
			$ok      = true;
		}
		return $this->payload(
			$this->manager()->run( true ),
			array(
				'message' => $message,
				'ok'      => $ok,
			)
		);
	}
}
