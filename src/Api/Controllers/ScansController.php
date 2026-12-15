<?php
/**
 * Scan endpoints: start, list, status, cancel and an interactive tick.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Detection\Signatures\SignaturePack;
use NsolSecurityMonitor\Jobs\Budget;
use NsolSecurityMonitor\Scanner\ScanManager;
use NsolSecurityMonitor\Scanner\ScanRepository;
use NsolSecurityMonitor\Scanner\ScanTypes;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class ScansController extends Controller {

	public function register_routes(): void {
		register_rest_route(
			Router::NAMESPACE,
			'/scans',
			array(
				array(
					'methods'             => \WP_REST_Server::READABLE,
					'callback'            => array( $this, 'index' ),
					'permission_callback' => $this->can_view(),
				),
				array(
					'methods'             => \WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'start' ),
					'permission_callback' => $this->can_manage(),
					'args'                => array(
						'type'   => array(
							'type'     => 'string',
							'enum'     => ScanTypes::all(),
							'required' => true,
						),
						'origin' => array(
							'type'    => 'string',
							'enum'    => array( 'manual', 'setup' ),
							'default' => 'manual',
						),
						'paths'  => array(
							'type'     => 'array',
							'items'    => array(
								'type'      => 'string',
								'maxLength' => 1024,
							),
							'maxItems' => 20,
							'default'  => array(),
						),
					),
				),
			)
		);
		$id_arg = array(
			'id' => array(
				'type'     => 'integer',
				'minimum'  => 1,
				'required' => true,
			),
		);
		register_rest_route(
			Router::NAMESPACE,
			'/scans/(?P<id>\d+)',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'show' ),
				'permission_callback' => $this->can_view(),
				'args'                => $id_arg,
			)
		);
		register_rest_route(
			Router::NAMESPACE,
			'/scans/(?P<id>\d+)/cancel',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'cancel' ),
				'permission_callback' => $this->can_manage(),
				'args'                => $id_arg,
			)
		);
		register_rest_route(
			Router::NAMESPACE,
			'/scans/(?P<id>\d+)/tick',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'tick' ),
				'permission_callback' => $this->can_manage(),
				'args'                => $id_arg,
			)
		);
	}

	public function index(): \WP_REST_Response {
		$repo    = $this->container->get( ScanRepository::class );
		$manager = $this->container->get( ScanManager::class );
		$active  = $repo->active();
		$pack    = SignaturePack::bundled();
		$s       = $this->container->get( Settings::class );
		$next    = $manager->next_scheduled();

		return $this->respond(
			array(
				'active'     => $active ? $this->present( $manager->describe( $active ) ) : null,
				'history'    => array_map( fn( $row ) => $this->present( $manager->describe( $row ) ), $repo->history( 25 ) ),
				'types'      => ScanTypes::labels(),
				'signatures' => array(
					'valid'      => $pack->is_valid(),
					'error'      => $pack->error(),
					'version'    => $pack->version(),
					'created_at' => $pack->created_at(),
					'count'      => count( $pack->signatures() ),
				),
				'schedule'   => array(
					'frequency' => (string) $s->get( 'scanner', 'schedule', 'off' ),
					'type'      => (string) $s->get( 'scanner', 'scheduled_type', 'quick' ),
					'next'      => $next ? gmdate( 'c', $next ) : null,
				),
			)
		);
	}

	public function start( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'scan_start', 10, 300 );
		if ( $limited ) {
			return $limited;
		}
		$manager = $this->container->get( ScanManager::class );
		$id      = $manager->start( (string) $request['type'], array_values( (array) $request['paths'] ), 'setup' === $request['origin'] ? 'setup' : 'manual' );
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		$scan = $this->container->get( ScanRepository::class )->get( $id );
		return $this->respond( $scan ? $this->present( $manager->describe( $scan ) ) : array( 'id' => $id ), 201 );
	}

	public function show( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$scan = $this->container->get( ScanRepository::class )->get( (int) $request['id'] );
		if ( ! $scan ) {
			return new \WP_Error( 'nsolsm_not_found', __( 'Scan not found.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		return $this->respond( $this->present( $this->container->get( ScanManager::class )->describe( $scan ) ) );
	}

	public function cancel( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$manager = $this->container->get( ScanManager::class );
		$result  = $manager->cancel( (int) $request['id'] );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return $this->show( $request );
	}

	/**
	 * Advance the scan while the administrator watches. Safe to call often:
	 * if a background worker holds the lock, this returns the current state.
	 */
	public function tick( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'scan_tick', 120, 60 );
		if ( $limited ) {
			return $limited;
		}
		$id   = (int) $request['id'];
		$repo = $this->container->get( ScanRepository::class );
		$scan = $repo->get( $id );
		if ( ! $scan ) {
			return new \WP_Error( 'nsolsm_not_found', __( 'Scan not found.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		if ( in_array( $scan['status'], ScanRepository::ACTIVE_STATUSES, true ) ) {
			$this->container->get( ScanManager::class )->tick( $id, Budget::interactive() );
		}
		return $this->show( $request );
	}

	/**
	 * Convert timestamps to ISO-8601 for the client.
	 *
	 * @param array<string, mixed> $scan Described scan.
	 * @return array<string, mixed>
	 */
	private function present( array $scan ): array {
		foreach ( array( 'created_at', 'started_at', 'finished_at' ) as $k ) {
			$scan[ $k ] = ! empty( $scan[ $k ] ) ? self::iso( (string) $scan[ $k ] ) : null;
		}
		$user              = $scan['user_id'] ? get_userdata( (int) $scan['user_id'] ) : false;
		$scan['user_name'] = $user ? $user->display_name : '';
		return $scan;
	}
}
