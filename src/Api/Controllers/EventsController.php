<?php
/**
 * Activity log endpoints.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Core\Capabilities;
use NsolSecurityMonitor\Events\EventFilters;
use NsolSecurityMonitor\Events\EventRepository;
use NsolSecurityMonitor\Events\LogExporter;
use NsolSecurityMonitor\Events\Maintenance;
use NsolSecurityMonitor\Events\EventTypes;

defined( 'ABSPATH' ) || exit;

final class EventsController extends Controller {

	public function register_routes(): void {
		register_rest_route(
			Router::NAMESPACE,
			'/events',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'list' ),
				'permission_callback' => $this->can_view(),
				'args'                => self::list_args(),
			)
		);
		register_rest_route(
			Router::NAMESPACE,
			'/events/summary',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'summary' ),
				'permission_callback' => $this->can_view(),
				'args'                => self::list_args() + array(
					'days' => array(
						'type'    => 'integer',
						'minimum' => 1,
						'maximum' => 90,
						'default' => 30,
					),
				),
			)
		);
		register_rest_route(
			Router::NAMESPACE,
			'/events/facets',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'facets' ),
				'permission_callback' => $this->can_view(),
			)
		);
	}

	/**
	 * @return array<string, array<string, mixed>>
	 */
	public static function list_args(): array {
		return array(
			'type'        => array(
				'type'              => 'string',
				'validate_callback' => static fn( $v ) => '' === $v || ( is_string( $v ) && EventTypes::is_valid_type( $v ) ),
			),
			'severity'    => array(
				'type' => 'string',
				'enum' => array( '', 'info', 'warning', 'high', 'critical' ),
			),
			'group'       => array(
				'type' => 'string',
				'enum' => array( '', 'login' ),
			),
			'category'    => array(
				'type'              => 'string',
				'validate_callback' => static fn( $v ) => '' === $v || ( is_string( $v ) && isset( EventTypes::categories()[ $v ] ) ),
			),
			'user'        => array(
				'type'      => 'string',
				'maxLength' => 100,
			),
			'object_type' => array(
				'type'      => 'string',
				'maxLength' => 32,
			),
			'object_id'   => array(
				'type'      => 'string',
				'maxLength' => 191,
			),
			'user_id'     => array(
				'type'    => 'integer',
				'minimum' => 0,
			),
			'ip'          => array(
				'type'              => 'string',
				'validate_callback' => static fn( $v ) => '' === $v || false !== filter_var( $v, FILTER_VALIDATE_IP ),
			),
			'result'      => array(
				'type' => 'string',
				'enum' => array( '', 'success', 'failure', 'blocked', 'info' ),
			),
			'from'        => array(
				'type'   => 'string',
				'format' => 'date-time',
			),
			'to'          => array(
				'type'   => 'string',
				'format' => 'date-time',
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
		);
	}

	public function list( \WP_REST_Request $request ): \WP_REST_Response {
		$filters = self::filters_from_request( $request );
		$page    = $this->container->get( EventRepository::class )->query( $filters, (int) $request->get_param( 'per_page' ) );
		$users   = self::user_map( array_column( $page['items'], 'user_id' ) );
		$labels  = EventTypes::labels();

		$items = array_map(
			static function ( array $e ) use ( $users, $labels ) {
				$e['label']      = $labels[ $e['type'] ] ?? $e['type'];
				$e['category']   = EventTypes::category_of( $e['type'] );
				$e['user']       = $users[ $e['user_id'] ] ?? null;
				$e['created_at'] = self::iso( $e['created_at'] );
				return $e;
			},
			$page['items']
		);

		$last = end( $items );
		return $this->respond(
			array(
				'items'       => $items,
				'has_more'    => $page['has_more'],
				'next_cursor' => $page['has_more'] && $last ? $last['id'] : null,
			)
		);
	}

	public function summary( \WP_REST_Request $request ): \WP_REST_Response {
		$filters = self::filters_from_request( $request );
		$data    = $this->container->get( EventRepository::class )->summary( $filters, (int) $request->get_param( 'days' ) );
		$labels  = EventTypes::labels();
		$users   = self::user_map( array_column( $data['top_users'], 'user_id' ) );
		foreach ( $data['top_types'] as &$t ) {
			$t['label'] = $labels[ $t['type'] ] ?? $t['type'];
		}
		unset( $t );
		foreach ( $data['top_users'] as &$u ) {
			$u['user'] = $users[ $u['user_id'] ] ?? null;
		}
		unset( $u );
		$data['first'] = '' !== $data['first'] ? self::iso( $data['first'] ) : null;
		$data['last']  = '' !== $data['last'] ? self::iso( $data['last'] ) : null;
		return $this->respond( $data );
	}

	public function facets(): \WP_REST_Response {
		$labels = EventTypes::labels();
		$types  = array();
		foreach ( $this->container->get( EventRepository::class )->distinct_types() as $type ) {
			$types[] = array(
				'value'    => $type,
				'label'    => $labels[ $type ] ?? $type,
				'category' => EventTypes::category_of( $type ),
			);
		}
		$categories = array();
		foreach ( EventTypes::categories() as $id => $cat ) {
			$categories[] = array(
				'value' => $id,
				'label' => $cat['label'],
			);
		}
		$repo                 = $this->container->get( EventRepository::class );
		[ $days, $important ] = $this->container->get( Maintenance::class )->periods();
		$oldest               = $repo->oldest();
		$can_export           = current_user_can( Capabilities::EXPORT );
		$last                 = (int) get_site_option( 'nsolsm_last_maintenance', 0 );
		return $this->respond(
			array(
				'types'      => $types,
				'categories' => $categories,
				'severities' => array_values( EventTypes::severities() ),
				'can_export' => $can_export,
				'export'     => $can_export ? array(
					'url'      => admin_url( 'admin-post.php' ),
					'action'   => LogExporter::ACTION,
					'nonce'    => wp_create_nonce( LogExporter::ACTION ),
					'max_rows' => LogExporter::MAX_ROWS,
				) : null,
				'retention'  => array(
					'days'             => $days,
					'important_days'   => $important,
					'total'            => $repo->total(),
					'oldest'           => '' !== $oldest ? self::iso( $oldest ) : null,
					'last_maintenance' => $last > 0 ? gmdate( 'c', $last ) : null,
				),
				'privacy'    => array(
					'ip_storage' => (string) $this->container->get( \NsolSecurityMonitor\Settings\Settings::class )->get( 'logging', 'ip_storage', 'full' ),
					'user_agent' => (bool) $this->container->get( \NsolSecurityMonitor\Settings\Settings::class )->get( 'logging', 'store_user_agent', true ),
					'probes'     => (bool) $this->container->get( \NsolSecurityMonitor\Settings\Settings::class )->get( 'logging', 'detect_probes', true ),
				),
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public static function filters_from_request( \WP_REST_Request $request ): array {
		return EventFilters::from_array( $request->get_params() );
	}

	/**
	 * @param array<int|string> $ids User ids.
	 * @return array<int, array{id: int, login: string, name: string}>
	 */
	private static function user_map( array $ids ): array {
		$ids = array_values( array_unique( array_filter( array_map( 'intval', $ids ) ) ) );
		if ( ! $ids ) {
			return array();
		}
		$out = array();
		foreach ( get_users(
			array(
				'include' => $ids,
				'blog_id' => 0,
				'fields'  => array( 'ID', 'user_login', 'display_name' ),
			)
		) as $u ) {
			$out[ (int) $u->ID ] = array(
				'id'    => (int) $u->ID,
				'login' => (string) $u->user_login,
				'name'  => (string) $u->display_name,
			);
		}
		return $out;
	}
}
