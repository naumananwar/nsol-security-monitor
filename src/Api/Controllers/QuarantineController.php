<?php
/**
 * Quarantine and recovery endpoints.
 *
 * Listing requires the view capability; every action that moves, restores,
 * deletes, reveals or downloads file contents requires the quarantine
 * capability. Paths from requests are resolved and contained by the
 * manager; quarantine IDs are integers validated by the route.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Core\Paths;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Core\Capabilities;
use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Quarantine\QuarantineManager;
use NsolSecurityMonitor\Quarantine\QuarantineRepository;
use NsolSecurityMonitor\Scanner\FindingRepository;
use NsolSecurityMonitor\Security\SafePath;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class QuarantineController extends Controller {

	public function register_routes(): void {
		$id      = array(
			'type'    => 'integer',
			'minimum' => 1,
		);
		$target  = array(
			'finding_id' => array(
				'type'    => 'integer',
				'minimum' => 0,
				'default' => 0,
			),
			'path'       => array(
				'type'      => 'string',
				'maxLength' => 1024,
				'default'   => '',
			),
		);
		$confirm = array(
			'type'    => 'array',
			'items'   => array(
				'type' => 'string',
				'enum' => array( QuarantineManager::CONFIRM_LOADED, QuarantineManager::CONFIRM_MAIN, QuarantineManager::CONFIRM_CHANGED, QuarantineManager::CONFIRM_MALWARE, QuarantineManager::CONFIRM_REPLACE ),
			),
			'default' => array(),
		);
		$routes  = array(
			'/quarantine'                     => array(
				array(
					'methods'             => \WP_REST_Server::READABLE,
					'callback'            => array( $this, 'list' ),
					'permission_callback' => $this->can_view(),
					'args'                => array(
						'status'    => array(
							'type'    => 'string',
							'enum'    => array( '', 'all', 'quarantined', 'restored', 'deleted' ),
							'default' => 'quarantined',
						),
						'search'    => array(
							'type'      => 'string',
							'maxLength' => 100,
						),
						'before_id' => array(
							'type'    => 'integer',
							'minimum' => 0,
						),
					),
				),
				array(
					'methods'             => \WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'quarantine' ),
					'permission_callback' => $this->can_quarantine(),
					'args'                => $target + array(
						'confirm' => $confirm,
						'note'    => array(
							'type'      => 'string',
							'maxLength' => 191,
							'default'   => '',
						),
					),
				),
			),
			'/quarantine/preflight'           => array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'preflight' ),
				'permission_callback' => $this->can_quarantine(),
				'args'                => $target,
			),
			'/quarantine/history'             => array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'history' ),
				'permission_callback' => $this->can_view(),
				'args'                => array(
					'before_id' => array(
						'type'    => 'integer',
						'minimum' => 0,
					),
				),
			),
			'/quarantine/self-test'           => array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'self_test' ),
				'permission_callback' => $this->can_quarantine(),
			),
			'/quarantine/reindex'             => array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'reindex' ),
				'permission_callback' => $this->can_quarantine(),
			),
			'/quarantine/(?P<id>\d+)'         => array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'show' ),
				'permission_callback' => $this->can_view(),
				'args'                => array( 'id' => $id ),
			),
			'/quarantine/(?P<id>\d+)/restore' => array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'restore' ),
				'permission_callback' => $this->can_quarantine(),
				'args'                => array(
					'id'             => $id,
					'confirm'        => $confirm,
					'false_positive' => array(
						'type'    => 'boolean',
						'default' => false,
					),
				),
			),
			'/quarantine/(?P<id>\d+)/delete'  => array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'delete' ),
				'permission_callback' => $this->can_quarantine(),
				'args'                => array(
					'id'      => $id,
					'confirm' => array(
						'type'     => 'boolean',
						'required' => true,
					),
				),
			),
			'/quarantine/(?P<id>\d+)/verify'  => array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'verify' ),
				'permission_callback' => $this->can_quarantine(),
				'args'                => array( 'id' => $id ),
			),
			'/quarantine/(?P<id>\d+)/compare' => array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'compare' ),
				'permission_callback' => $this->can_quarantine(),
				'args'                => array(
					'id'      => $id,
					'against' => array(
						'type'    => 'string',
						'enum'    => array( 'current', 'official' ),
						'default' => 'current',
					),
				),
			),
			'/findings/(?P<id>\d+)/exclude'   => array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'exclude' ),
				'permission_callback' => $this->can_manage(),
				'args'                => array( 'id' => $id ),
			),
		);
		foreach ( $routes as $route => $args ) {
			register_rest_route( Router::NAMESPACE, $route, $args );
		}
	}

	private function can_quarantine(): callable {
		return $this->can( Capabilities::QUARANTINE );
	}

	private function manager(): QuarantineManager {
		return $this->container->get( QuarantineManager::class );
	}

	private function repo(): QuarantineRepository {
		return $this->container->get( QuarantineRepository::class );
	}

	public function list( \WP_REST_Request $request ): \WP_REST_Response {
		$result = $this->repo()->query(
			array(
				'status'    => 'all' === (string) $request['status'] ? '' : (string) $request['status'],
				'search'    => (string) $request['search'],
				'before_id' => (int) $request['before_id'],
			)
		);
		return $this->respond(
			array(
				'items'    => array_map( array( $this->manager(), 'present' ), $result['items'] ),
				'has_more' => $result['has_more'],
				'overview' => $this->manager()->overview(),
			)
		);
	}

	public function show( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$record = $this->repo()->get( (int) $request['id'] );
		if ( ! $record || 'cancelled' === $record['status'] ) {
			return new \WP_Error( 'nsolsm_not_found', __( 'Quarantine record not found.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		$data                   = $this->manager()->present( $record );
		$data['history']        = array_map( array( $this->manager(), 'present_history' ), $this->repo()->history( array( 'quarantine_id' => (int) $record['id'] ), 100 )['items'] );
		$can                    = current_user_can( Capabilities::QUARANTINE );
		$data['restore']        = $can && 'quarantined' === $record['status'] ? $this->manager()->restore_preflight( $record ) : null;
		$data['download_url']   = $can && in_array( $record['status'], array( 'quarantined', 'restored' ), true ) ? $this->manager()->download_url( (int) $record['id'] ) : '';
		$data['current_exists'] = is_file( (string) $record['original_path'] );
		return $this->respond( $data );
	}

	public function history( \WP_REST_Request $request ): \WP_REST_Response {
		$result = $this->repo()->history( array( 'before_id' => (int) $request['before_id'] ) );
		return $this->respond(
			array(
				'items'    => array_map( array( $this->manager(), 'present_history' ), $result['items'] ),
				'has_more' => $result['has_more'],
			)
		);
	}

	/**
	 * @return array{0: string, 1: array<string, mixed>|null}|\WP_Error Absolute path and finding.
	 */
	private function target( \WP_REST_Request $request ): array|\WP_Error {
		$finding = null;
		if ( (int) $request['finding_id'] > 0 ) {
			$finding = $this->container->get( FindingRepository::class )->get( (int) $request['finding_id'] );
			if ( ! $finding ) {
				return new \WP_Error( 'nsolsm_not_found', __( 'Finding not found.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
			}
			$path = wp_normalize_path( (string) $finding['path'] );
			if ( ! SafePath::is_syntactically_safe( $path ) ) {
				return new \WP_Error( 'nsolsm_bad_path', __( 'The path is not valid.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
			}
			return array( $path, $finding );
		}
		$raw = (string) $request['path'];
		$abs = $this->manager()->resolve_input( $raw );
		if ( null === $abs ) {
			return new \WP_Error( 'nsolsm_bad_path', __( 'No regular file exists at that path inside the WordPress folder. Enter a path relative to the WordPress folder, for example wp-content/uploads/2024/01/file.php.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		return array( $abs, null );
	}

	public function preflight( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$target = $this->target( $request );
		if ( is_wp_error( $target ) ) {
			return $target;
		}
		return $this->respond( $this->manager()->preflight( $target[0], $target[1] ) );
	}

	public function quarantine( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'quarantine', 20, 60 );
		if ( $limited ) {
			return $limited;
		}
		$target = $this->target( $request );
		if ( is_wp_error( $target ) ) {
			return $target;
		}
		$result = $this->manager()->quarantine(
			$target[0],
			$target[1],
			array(
				'confirm' => array_map( 'strval', (array) $request['confirm'] ),
				'note'    => (string) $request['note'],
			)
		);
		return is_wp_error( $result ) ? $result : $this->respond( $result );
	}

	public function restore( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'quarantine_restore', 20, 60 );
		if ( $limited ) {
			return $limited;
		}
		$result = $this->manager()->restore(
			(int) $request['id'],
			array(
				'confirm'        => array_map( 'strval', (array) $request['confirm'] ),
				'false_positive' => (bool) $request['false_positive'],
			)
		);
		return is_wp_error( $result ) ? $result : $this->respond( $result );
	}

	public function delete( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		if ( true !== $request['confirm'] ) {
			return new \WP_Error( 'nsolsm_confirm_required', __( 'Deleting a quarantined file must be confirmed.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		$result = $this->manager()->delete( (int) $request['id'] );
		return is_wp_error( $result ) ? $result : $this->respond( $result );
	}

	public function verify( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$result = $this->manager()->verify( (int) $request['id'] );
		return is_wp_error( $result ) ? $result : $this->respond( $result );
	}

	public function compare( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'quarantine_compare', 30, 60 );
		if ( $limited ) {
			return $limited;
		}
		$result = $this->manager()->compare( (int) $request['id'], (string) $request['against'] );
		return is_wp_error( $result ) ? $result : $this->respond( $result );
	}

	public function self_test(): \WP_REST_Response {
		return $this->respond( $this->manager()->self_test() );
	}

	public function reindex(): \WP_REST_Response {
		return $this->respond( $this->manager()->reindex( get_current_user_id() ) );
	}

	/**
	 * Add a finding's file to the scan exclusion list and ignore the finding.
	 */
	public function exclude( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$findings = $this->container->get( FindingRepository::class );
		$finding  = $findings->get( (int) $request['id'] );
		if ( ! $finding ) {
			return new \WP_Error( 'nsolsm_not_found', __( 'Finding not found.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		$rel = SafePath::relative_to_abspath( (string) $finding['path'] );
		if ( ! Paths::within( (string) $finding['path'], Paths::core_root() ) || str_contains( $rel, '..' ) ) {
			return new \WP_Error( 'nsolsm_bad_path', __( 'Only files inside the WordPress folder can be added to the exclusion list.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		$settings = $this->container->get( Settings::class );
		$list     = array_values( array_map( 'strval', (array) $settings->get( 'scanner', 'excluded_paths', array() ) ) );
		if ( ! in_array( $rel, $list, true ) ) {
			$list[] = $rel;
			$saved  = $settings->update( 'scanner', array( 'excluded_paths' => $list ) );
			if ( is_wp_error( $saved ) ) {
				return $saved;
			}
		}
		$path = (string) $finding['path'];
		$hash = is_file( $path ) ? (string) @hash_file( 'sha256', $path ) : ''; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Missing file yields empty hash.
		$findings->set_file_hash( (int) $finding['id'], $hash );
		$findings->set_status( (int) $finding['id'], 'ignored', get_current_user_id() );
		$logger = $this->container->get( EventLogger::class );
		$logger->log(
			EventTypes::QUARANTINE_EXCLUDED,
			array(
				'severity'    => EventTypes::SEVERITY_WARNING,
				'result'      => 'info',
				'object_type' => 'finding',
				'object_id'   => (string) $finding['id'],
				/* translators: %s: file path. */
				'message'     => sprintf( __( '%s was added to the scan exclusion list; it will no longer be scanned.', 'nsol-security-monitor' ), $rel ),
			)
		);
		$logger->flush();
		return $this->respond(
			array(
				'excluded' => $rel,
				'message'  => __( 'The file was added to the scan exclusion list (Settings > Malware scanner) and the finding is ignored. It will no longer be scanned until you remove it from the list.', 'nsol-security-monitor' ),
			)
		);
	}
}
