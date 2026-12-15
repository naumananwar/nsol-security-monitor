<?php
/**
 * File integrity endpoints: overview, checks, change history, review
 * actions and the file comparison.
 *
 * Progress, cancellation and interactive ticks of a running check use the
 * /scans/{id} endpoints, because checks are jobs in the same queue.
 *
 * Paths are returned relative to the WordPress root. File contents are only
 * returned by the comparison endpoint, which requires the manage capability,
 * redacts credentials and logs each view.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Integrity\ChangeRepository;
use NsolSecurityMonitor\Integrity\IndexRepository;
use NsolSecurityMonitor\Integrity\IntegrityManager;
use NsolSecurityMonitor\Integrity\IntegrityRunner;
use NsolSecurityMonitor\Integrity\RiskAssessor;
use NsolSecurityMonitor\Integrity\Scope;
use NsolSecurityMonitor\Scanner\ScanManager;
use NsolSecurityMonitor\Scanner\ScanRepository;
use NsolSecurityMonitor\Security\SafePath;

defined( 'ABSPATH' ) || exit;

final class IntegrityController extends Controller {

	public function register_routes(): void {
		$id_arg = array(
			'id' => array(
				'type'     => 'integer',
				'minimum'  => 1,
				'required' => true,
			),
		);
		register_rest_route(
			Router::NAMESPACE,
			'/integrity',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'overview' ),
				'permission_callback' => $this->can_view(),
			)
		);
		register_rest_route(
			Router::NAMESPACE,
			'/integrity/checks',
			array(
				array(
					'methods'             => \WP_REST_Server::READABLE,
					'callback'            => array( $this, 'history' ),
					'permission_callback' => $this->can_view(),
				),
				array(
					'methods'             => \WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'start' ),
					'permission_callback' => $this->can_manage(),
					'args'                => array(
						'mode'    => array(
							'type'    => 'string',
							'enum'    => array( 'check', 'full', 'baseline' ),
							'default' => 'check',
						),
						'confirm' => array(
							'type'    => 'boolean',
							'default' => false,
						),
					),
				),
			)
		);
		register_rest_route(
			Router::NAMESPACE,
			'/integrity/changes',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'list' ),
				'permission_callback' => $this->can_view(),
				'args'                => array(
					'status'      => array(
						'type'    => 'string',
						'enum'    => array_merge( array( 'unresolved', 'all' ), ChangeRepository::STATUSES ),
						'default' => 'unresolved',
					),
					'risk'        => array(
						'type' => 'string',
						'enum' => array_merge( array( '' ), array_values( RiskAssessor::levels() ) ),
					),
					'area'        => array(
						'type' => 'string',
						'enum' => array( '', Scope::AREA_CORE, Scope::AREA_ROOT, Scope::AREA_CONFIG, Scope::AREA_PLUGIN, Scope::AREA_MU_PLUGIN, Scope::AREA_THEME, Scope::AREA_DROPIN, Scope::AREA_CONTENT, Scope::AREA_UPLOAD, Scope::AREA_CUSTOM ),
					),
					'change_type' => array(
						'type' => 'string',
						'enum' => array_merge( array( '' ), ChangeRepository::TYPES ),
					),
					'event_id'    => array(
						'type'    => 'string',
						'pattern' => '^[a-f0-9]{0,40}$',
					),
					'check_id'    => array(
						'type'    => 'integer',
						'minimum' => 0,
					),
					'search'      => array(
						'type'      => 'string',
						'maxLength' => 100,
					),
					'before_id'   => array(
						'type'    => 'integer',
						'minimum' => 0,
					),
					'per_page'    => array(
						'type'    => 'integer',
						'minimum' => 1,
						'maximum' => 100,
						'default' => 50,
					),
				),
			)
		);
		register_rest_route(
			Router::NAMESPACE,
			'/integrity/changes/(?P<id>\d+)',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'show' ),
				'permission_callback' => $this->can_view(),
				'args'                => $id_arg,
			)
		);
		register_rest_route(
			Router::NAMESPACE,
			'/integrity/changes/(?P<id>\d+)/status',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'set_status' ),
				'permission_callback' => $this->can_manage(),
				'args'                => array_merge(
					$id_arg,
					array(
						'status' => array(
							'type'     => 'string',
							'enum'     => array( 'trusted', 'investigating', 'open' ),
							'required' => true,
						),
						'note'   => array(
							'type'      => 'string',
							'maxLength' => 200,
							'default'   => '',
						),
					)
				),
			)
		);
		register_rest_route(
			Router::NAMESPACE,
			'/integrity/changes/bulk',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'bulk' ),
				'permission_callback' => $this->can_manage(),
				'args'                => array(
					'status'   => array(
						'type'     => 'string',
						'enum'     => array( 'trusted', 'investigating', 'open' ),
						'required' => true,
					),
					'ids'      => array(
						'type'     => 'array',
						'items'    => array(
							'type'    => 'integer',
							'minimum' => 1,
						),
						'maxItems' => 500,
						'default'  => array(),
					),
					'event_id' => array(
						'type'    => 'string',
						'pattern' => '^[a-f0-9]{0,40}$',
						'default' => '',
					),
				),
			)
		);
		register_rest_route(
			Router::NAMESPACE,
			'/integrity/changes/(?P<id>\d+)/compare',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'compare' ),
				// Shows file contents: manage capability, not just view.
				'permission_callback' => $this->can_manage(),
				'args'                => $id_arg,
			)
		);
	}

	public function overview(): \WP_REST_Response {
		$manager = $this->container->get( IntegrityManager::class );
		$data    = $manager->overview();
		foreach ( array( 'last', 'active', 'busy' ) as $k ) {
			$data[ $k ] = $data[ $k ] ? $this->present_job( $data[ $k ] ) : null;
		}
		return $this->respond( $data );
	}

	public function history(): \WP_REST_Response {
		$rows = $this->container->get( ScanRepository::class )->history( 25, true );
		return $this->respond( array_map( array( $this, 'present_job' ), $rows ) );
	}

	public function start( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'integrity_start', 10, 300 );
		if ( $limited ) {
			return $limited;
		}
		$mode = (string) $request['mode'];
		if ( 'baseline' === $mode && 'ready' === IntegrityRunner::baseline_info()['status'] && ! $request['confirm'] ) {
			return new \WP_Error(
				'nsolsm_confirm_required',
				__( 'Rebuilding the baseline accepts the current state of every file and closes all unresolved changes. Confirm to continue.', 'nsol-security-monitor' ),
				array( 'status' => 400 )
			);
		}
		$id = $this->container->get( IntegrityManager::class )->start( $mode, 'manual' );
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		$job = $this->container->get( ScanRepository::class )->get( $id );
		return $this->respond( $job ? $this->present_job( $job ) : array( 'id' => $id ), 201 );
	}

	public function list( \WP_REST_Request $request ): \WP_REST_Response {
		$repo    = $this->container->get( ChangeRepository::class );
		$status  = (string) $request['status'];
		$filters = array(
			'status'      => 'all' === $status ? '' : $status,
			'area'        => (string) $request['area'],
			'change_type' => (string) $request['change_type'],
			'event_id'    => (string) $request['event_id'],
			'check_id'    => (int) $request['check_id'],
			'search'      => (string) $request['search'],
			'before_id'   => (int) $request['before_id'],
		);
		if ( '' !== (string) $request['risk'] ) {
			$filters['risk_min'] = RiskAssessor::level_from_name( (string) $request['risk'] );
		}
		$result = $repo->query( $filters, (int) $request['per_page'] );
		return $this->respond(
			array(
				'items'    => array_map( array( $this, 'present_change' ), $result['items'] ),
				'has_more' => $result['has_more'],
				'summary'  => $repo->unresolved_summary(),
			)
		);
	}

	public function show( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$repo   = $this->container->get( ChangeRepository::class );
		$change = $repo->get( (int) $request['id'] );
		if ( ! $change ) {
			return new \WP_Error( 'nsolsm_not_found', __( 'Change not found.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		$data = $this->present_change( $change );

		$path    = (string) $change['path'];
		$exists  = is_file( $path ) && ! is_link( $path );
		$size    = $exists ? (int) filesize( $path ) : null;
		$current = $exists && $size <= IntegrityRunner::HASH_LIMIT ? (string) @hash_file( 'sha256', $path ) : ''; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file reported as unknown.
		$perms   = $exists ? ( (int) fileperms( $path ) & 0o7777 ) : null;

		$data['file']        = array(
			'exists'           => $exists,
			'size'             => $size,
			'perms'            => null === $perms ? null : self::octal( $perms ),
			'modified'         => $exists ? gmdate( 'c', (int) filemtime( $path ) ) : null,
			'sha256'           => $current,
			'same_as_detected' => 'deleted' === $change['change_type'] ? ! $exists : ( '' !== $current && hash_equals( (string) $change['new_sha256'], $current ) ),
		);
		$data['reasons']     = array_map(
			static fn( $code ) => array(
				'code' => $code,
				'text' => RiskAssessor::reason_text( $code ),
			),
			(array) $change['reasons']
		);
		$history             = $repo->query(
			array( 'path_hash' => (string) $change['path_hash'] ),
			20
		)['items'];
		$data['history']     = array_map(
			fn( $row ) => array(
				'id'          => (int) $row['id'],
				'change_type' => (string) $row['change_type'],
				'status'      => (string) $row['status'],
				'risk'        => RiskAssessor::level_name( (int) $row['risk'] ),
				'detected_at' => self::iso( (string) $row['detected_at'] ),
				'event_label' => (string) $row['event_label'],
			),
			$history
		);
		$index               = $this->container->get( IndexRepository::class )->get( (string) $change['path_hash'] );
		$data['baseline']    = $index ? array(
			'sha256'      => (string) $index['base_sha256'],
			'baseline_at' => $index['baseline_at'] ? self::iso( (string) $index['baseline_at'] ) : null,
			'changes'     => (int) $index['change_count'],
			'state'       => (string) $index['state'],
		) : null;
		$data['can_compare'] = current_user_can( \NsolSecurityMonitor\Core\Capabilities::MANAGE );
		return $this->respond( $data );
	}

	public function set_status( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'integrity_status', 60, 60 );
		if ( $limited ) {
			return $limited;
		}
		$result = $this->container->get( IntegrityManager::class )->set_status( array( (int) $request['id'] ), (string) $request['status'], get_current_user_id(), (string) $request['note'] );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		if ( 0 === $result['updated'] ) {
			return new \WP_Error( 'nsolsm_not_unresolved', __( 'This change is no longer open for review.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		return $this->show( $request );
	}

	public function bulk( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'integrity_status', 60, 60 );
		if ( $limited ) {
			return $limited;
		}
		$ids      = array_map( 'intval', (array) $request['ids'] );
		$event_id = (string) $request['event_id'];
		if ( '' !== $event_id ) {
			$ids = $this->container->get( ChangeRepository::class )->unresolved_ids( $event_id );
		}
		$result = $this->container->get( IntegrityManager::class )->set_status( $ids, (string) $request['status'], get_current_user_id() );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return $this->respond( $result );
	}

	public function compare( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'integrity_compare', 30, 60 );
		if ( $limited ) {
			return $limited;
		}
		$change = $this->container->get( ChangeRepository::class )->get( (int) $request['id'] );
		if ( ! $change ) {
			return new \WP_Error( 'nsolsm_not_found', __( 'Change not found.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		return $this->respond( $this->container->get( IntegrityManager::class )->compare( $change, get_current_user_id() ) );
	}

	/**
	 * @param array<string, mixed> $row Change row.
	 * @return array<string, mixed>
	 */
	private function present_change( array $row ): array {
		$changer = $row['status_by'] ? get_userdata( (int) $row['status_by'] ) : false;
		return array(
			'id'             => (int) $row['id'],
			'path'           => SafePath::relative_to_abspath( (string) $row['path'] ),
			'area'           => (string) $row['area'],
			'source'         => (string) $row['source'],
			'source_version' => (string) $row['source_version'],
			'change_type'    => (string) $row['change_type'],
			'old_sha256'     => (string) $row['old_sha256'],
			'new_sha256'     => (string) $row['new_sha256'],
			'old_size'       => $row['old_size'],
			'new_size'       => $row['new_size'],
			'old_perms'      => null === $row['old_perms'] ? null : self::octal( (int) $row['old_perms'] ),
			'new_perms'      => null === $row['new_perms'] ? null : self::octal( (int) $row['new_perms'] ),
			'old_mtime'      => $row['old_mtime'] ? gmdate( 'c', (int) $row['old_mtime'] ) : null,
			'new_mtime'      => $row['new_mtime'] ? gmdate( 'c', (int) $row['new_mtime'] ) : null,
			'reference'      => (string) $row['reference'],
			'event_id'       => (string) $row['event_id'],
			'event_label'    => (string) $row['event_label'],
			'risk'           => RiskAssessor::level_name( (int) $row['risk'] ),
			'reason_codes'   => (array) $row['reasons'],
			'status'         => (string) $row['status'],
			'auto'           => (bool) $row['auto'],
			'note'           => (string) $row['note'],
			'detected_at'    => self::iso( (string) $row['detected_at'] ),
			'last_seen_at'   => self::iso( (string) $row['last_seen_at'] ),
			'status_by'      => $changer ? $changer->display_name : '',
			'status_at'      => $row['status_at'] ? self::iso( (string) $row['status_at'] ) : null,
		);
	}

	/**
	 * @param array<string, mixed> $job Job row.
	 * @return array<string, mixed>
	 */
	private function present_job( array $job ): array {
		$d = $this->container->get( ScanManager::class )->describe( $job );
		foreach ( array( 'created_at', 'started_at', 'finished_at' ) as $k ) {
			$d[ $k ] = ! empty( $d[ $k ] ) ? self::iso( (string) $d[ $k ] ) : null;
		}
		$user           = $d['user_id'] ? get_userdata( (int) $d['user_id'] ) : false;
		$d['user_name'] = $user ? $user->display_name : '';
		return $d;
	}

	private static function octal( int $perms ): string {
		return sprintf( '%04o', $perms & 0o7777 );
	}
}
