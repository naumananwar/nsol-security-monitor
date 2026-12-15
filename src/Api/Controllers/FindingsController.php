<?php
/**
 * Findings endpoints: list, detail and status changes.
 *
 * Paths are returned relative to the WordPress root. Evidence excerpts are
 * plain text; the client renders them as text, never as HTML.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Scanner\Classification;
use NsolSecurityMonitor\Scanner\FindingRepository;
use NsolSecurityMonitor\Security\SafePath;

defined( 'ABSPATH' ) || exit;

final class FindingsController extends Controller {

	public function register_routes(): void {
		register_rest_route(
			Router::NAMESPACE,
			'/findings',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'list' ),
				'permission_callback' => $this->can_view(),
				'args'                => array(
					'status'         => array(
						'type'    => 'string',
						'enum'    => array_merge( array( '', 'all' ), FindingRepository::STATUSES ),
						'default' => 'open',
					),
					'severity'       => array(
						'type' => 'string',
						'enum' => array_merge( array( '' ), array_values( Classification::severities() ) ),
					),
					'classification' => array(
						'type' => 'string',
						'enum' => array_merge( array( '' ), Classification::all() ),
					),
					'search'         => array(
						'type'      => 'string',
						'maxLength' => 100,
					),
					'scan_id'        => array(
						'type'    => 'integer',
						'minimum' => 0,
					),
					'before_id'      => array(
						'type'    => 'integer',
						'minimum' => 0,
					),
					'per_page'       => array(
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
			'/findings/(?P<id>\d+)',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'show' ),
				'permission_callback' => $this->can_view(),
				'args'                => array(
					'id' => array(
						'type'    => 'integer',
						'minimum' => 1,
					),
				),
			)
		);
		register_rest_route(
			Router::NAMESPACE,
			'/findings/(?P<id>\d+)/status',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'set_status' ),
				'permission_callback' => $this->can_manage(),
				'args'                => array(
					'id'     => array(
						'type'    => 'integer',
						'minimum' => 1,
					),
					'status' => array(
						'type'     => 'string',
						'enum'     => array( 'open', 'ignored', 'false_positive' ),
						'required' => true,
					),
				),
			)
		);
	}

	public function list( \WP_REST_Request $request ): \WP_REST_Response {
		$repo    = $this->container->get( FindingRepository::class );
		$status  = (string) $request['status'];
		$filters = array(
			'status'         => 'all' === $status ? '' : $status,
			'classification' => (string) $request['classification'],
			'search'         => (string) $request['search'],
			'scan_id'        => (int) $request['scan_id'],
			'before_id'      => (int) $request['before_id'],
		);
		if ( '' !== (string) $request['severity'] ) {
			$filters['severity_min'] = (int) Classification::severity_from_name( (string) $request['severity'] );
		}
		$result = $repo->query( $filters, (int) $request['per_page'] );

		return $this->respond(
			array(
				'items'    => array_map( array( $this, 'present' ), $result['items'] ),
				'has_more' => $result['has_more'],
				'summary'  => $repo->open_summary(),
			)
		);
	}

	public function show( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$row = $this->container->get( FindingRepository::class )->get( (int) $request['id'] );
		if ( ! $row ) {
			return new \WP_Error( 'nsolsm_not_found', __( 'Finding not found.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		$data = $this->present( $row );

		// Current state of the file, so the admin knows whether it changed since detection.
		$path                      = (string) $row['path'];
		$exists                    = is_file( $path );
		$current                   = $exists ? (string) @hash_file( 'sha256', $path ) : ''; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file reported as unknown.
		$data['file']              = array(
			'exists'         => $exists,
			'size'           => $exists ? (int) filesize( $path ) : null,
			'modified'       => $exists ? gmdate( 'c', (int) filemtime( $path ) ) : null,
			'sha256'         => $current,
			'detected_hash'  => (string) $row['file_hash'],
			'changed'        => $exists && '' !== (string) $row['file_hash'] && '' !== $current && ! hash_equals( (string) $row['file_hash'], $current ),
			'detected_mtime' => $row['file_mtime'] ? gmdate( 'c', (int) $row['file_mtime'] ) : null,
		);
		$data['description']       = (string) $row['description'];
		$data['recommendation']    = (string) $row['recommendation'];
		$data['evidence']          = is_array( $row['evidence'] ) ? $row['evidence'] : array();
		$changer                   = $row['status_changed_by'] ? get_userdata( (int) $row['status_changed_by'] ) : false;
		$data['status_changed_by'] = $changer ? $changer->display_name : '';
		$data['status_changed_at'] = $row['status_changed_at'] ? self::iso( (string) $row['status_changed_at'] ) : null;
		return $this->respond( $data );
	}

	/**
	 * Mark a finding as ignored / false positive, or reopen it. The decision is
	 * tied to the file's current SHA-256: if the file changes later, the
	 * finding reopens on the next scan.
	 */
	public function set_status( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'finding_status', 60, 60 );
		if ( $limited ) {
			return $limited;
		}
		$repo = $this->container->get( FindingRepository::class );
		$id   = (int) $request['id'];
		$row  = $repo->get( $id );
		if ( ! $row ) {
			return new \WP_Error( 'nsolsm_not_found', __( 'Finding not found.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		$status = (string) $request['status'];
		if ( 'resolved' === $row['status'] && 'open' !== $status ) {
			return new \WP_Error( 'nsolsm_resolved', __( 'This finding is already resolved.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		if ( in_array( $status, array( 'ignored', 'false_positive' ), true ) ) {
			$path = (string) $row['path'];
			$hash = is_file( $path ) ? (string) @hash_file( 'sha256', $path ) : ''; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Missing file yields empty hash.
			$repo->set_file_hash( $id, $hash );
		}
		$repo->set_status( $id, $status, get_current_user_id() );

		$labels = array(
			'open'           => __( 'reopened', 'nsol-security-monitor' ),
			'ignored'        => __( 'ignored', 'nsol-security-monitor' ),
			'false_positive' => __( 'marked as false positive', 'nsol-security-monitor' ),
		);
		$logger = $this->container->get( EventLogger::class );
		$logger->log(
			EventTypes::FINDING_STATUS,
			array(
				'severity'    => 'open' === $status ? EventTypes::SEVERITY_INFO : EventTypes::SEVERITY_WARNING,
				'result'      => 'info',
				'object_type' => 'finding',
				'object_id'   => (string) $id,
				/* translators: 1: finding title, 2: file path, 3: new status. */
				'message'     => sprintf( __( '"%1$s" in %2$s was %3$s.', 'nsol-security-monitor' ), (string) $row['title'], SafePath::relative_to_abspath( (string) $row['path'] ), $labels[ $status ] ),
				'meta'        => array(
					'rule' => (string) $row['rule_id'],
					'from' => (string) $row['status'],
					'to'   => $status,
				),
			)
		);
		$logger->flush();
		return $this->show( $request );
	}

	/**
	 * @param array<string, mixed> $row Finding row.
	 * @return array<string, mixed>
	 */
	private function present( array $row ): array {
		return array(
			'id'             => (int) $row['id'],
			'path'           => SafePath::relative_to_abspath( (string) $row['path'] ),
			'rule_id'        => (string) $row['rule_id'],
			'method'         => (string) $row['method'],
			'classification' => (string) $row['classification'],
			'severity'       => Classification::severity_name( (int) $row['severity'] ),
			'confidence'     => (int) $row['confidence'],
			'title'          => (string) $row['title'],
			'status'         => (string) $row['status'],
			'first_seen'     => self::iso( (string) $row['first_seen'] ),
			'last_seen'      => self::iso( (string) $row['last_seen'] ),
		);
	}
}
