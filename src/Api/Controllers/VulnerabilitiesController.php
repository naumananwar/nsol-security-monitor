<?php
/**
 * Vulnerability monitoring: overview, findings, checks and data sources.
 *
 * Times are Unix timestamps (seconds, UTC). API keys are accepted but never
 * returned.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Jobs\Budget;
use NsolSecurityMonitor\Vulnerabilities\Severity;
use NsolSecurityMonitor\Vulnerabilities\VulnerabilityManager;

defined( 'ABSPATH' ) || exit;

final class VulnerabilitiesController extends Controller {

	public function register_routes(): void {
		$ns = Router::NAMESPACE;
		register_rest_route(
			$ns,
			'/vulnerabilities',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'overview' ),
				'permission_callback' => $this->can_view(),
			)
		);
		register_rest_route(
			$ns,
			'/vulnerabilities/findings',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'findings' ),
				'permission_callback' => $this->can_view(),
				'args'                => array(
					'status'   => array(
						'type'    => 'string',
						'enum'    => array( 'open', 'ignored', 'resolved', 'active' ),
						'default' => 'open',
					),
					'severity' => array(
						'type'    => 'string',
						'enum'    => array( '', 'low', 'medium', 'high', 'critical' ),
						'default' => '',
					),
					'software' => array(
						'type'    => 'string',
						'default' => '',
						'pattern' => '^$|^(core|plugin|theme):[A-Za-z0-9._\-]+$',
					),
				),
			)
		);
		register_rest_route(
			$ns,
			'/vulnerabilities/check',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'check' ),
				'permission_callback' => $this->can_manage(),
				'args'                => array(
					'refresh' => array(
						'type'    => 'boolean',
						'default' => true,
					),
				),
			)
		);
		register_rest_route(
			$ns,
			'/vulnerabilities/tick',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'tick' ),
				'permission_callback' => $this->can_manage(),
			)
		);
		register_rest_route(
			$ns,
			'/vulnerabilities/findings/(?P<id>\d+)/status',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'set_status' ),
				'permission_callback' => $this->can_manage(),
				'args'                => array(
					'status' => array(
						'type'     => 'string',
						'enum'     => array( 'open', 'ignored' ),
						'required' => true,
					),
					'note'   => array(
						'type'      => 'string',
						'maxLength' => 191,
						'default'   => '',
					),
				),
			)
		);
		register_rest_route(
			$ns,
			'/vulnerabilities/providers/wordfence',
			array(
				array(
					'methods'             => \WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'set_key' ),
					'permission_callback' => $this->can_manage(),
					'args'                => array(
						'key' => array(
							'type'      => 'string',
							'required'  => true,
							'maxLength' => 256,
						),
					),
				),
				array(
					'methods'             => \WP_REST_Server::DELETABLE,
					'callback'            => array( $this, 'remove_key' ),
					'permission_callback' => $this->can_manage(),
				),
			)
		);
	}

	private function manager(): VulnerabilityManager {
		return $this->container->get( VulnerabilityManager::class );
	}

	public function overview(): \WP_REST_Response {
		return $this->respond( $this->manager()->overview() );
	}

	public function findings( \WP_REST_Request $request ): \WP_REST_Response {
		$severity = (string) $request->get_param( 'severity' );
		$items    = $this->manager()->findings(
			array(
				'status'       => (string) $request->get_param( 'status' ),
				'severity_min' => '' === $severity ? 0 : Severity::from_name( $severity ),
				'software'     => (string) $request->get_param( 'software' ),
			)
		);
		return $this->respond( array( 'items' => $items ) );
	}

	/**
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function check( \WP_REST_Request $request ) {
		$limited = $this->rate_limit( 'vuln_check', 10, 300 );
		if ( $limited ) {
			return $limited;
		}
		$job = $this->manager()->start( (bool) $request->get_param( 'refresh' ), 'manual', get_current_user_id() );
		// Do the first step now, so quick checks finish within this request.
		$after = $this->manager()->tick( Budget::interactive() );
		return $this->respond(
			array(
				'job'      => null === $after ? null : $this->manager()->job_info( $after ),
				'started'  => (string) $job['id'],
				'overview' => null === $after ? $this->manager()->overview() : null,
			)
		);
	}

	public function tick(): \WP_REST_Response {
		$after = $this->manager()->tick( Budget::interactive() );
		return $this->respond(
			array(
				'job' => null === $after ? null : $this->manager()->job_info( $after ),
			)
		);
	}

	/**
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function set_status( \WP_REST_Request $request ) {
		$limited = $this->rate_limit( 'vuln_status', 60 );
		if ( $limited ) {
			return $limited;
		}
		$result = $this->manager()->set_status( (int) $request['id'], (string) $request->get_param( 'status' ), (string) $request->get_param( 'note' ) );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return $this->respond( array( 'ok' => true ) );
	}

	/**
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function set_key( \WP_REST_Request $request ) {
		$limited = $this->rate_limit( 'vuln_key', 10, 300 );
		if ( $limited ) {
			return $limited;
		}
		$result = $this->manager()->set_wordfence_key( (string) $request->get_param( 'key' ) );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return $this->respond( array( 'ok' => true ) );
	}

	public function remove_key(): \WP_REST_Response {
		$this->manager()->remove_wordfence_key();
		return $this->respond( array( 'ok' => true ) );
	}
}
