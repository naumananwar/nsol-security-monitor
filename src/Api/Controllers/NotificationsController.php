<?php
/**
 * Notification history, read state, channel configuration and tests.
 *
 * Slack and webhook addresses can be set and removed here but are never
 * returned; the response only says whether a channel is configured.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Core\Capabilities;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Notifications\ChannelConfig;
use NsolSecurityMonitor\Notifications\NotificationCenter;
use NsolSecurityMonitor\Notifications\NotificationRepository;
use NsolSecurityMonitor\Notifications\NotificationTypes;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class NotificationsController extends Controller {

	private const PER_PAGE = 30;

	public function register_routes(): void {
		$ns = Router::NAMESPACE;
		register_rest_route(
			$ns,
			'/notifications',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'index' ),
				'permission_callback' => $this->can_view(),
				'args'                => array(
					'status'   => array(
						'type'    => 'string',
						'enum'    => array( '', 'active', 'unread', 'read', 'dismissed' ),
						'default' => 'active',
					),
					'type'     => array(
						'type'    => 'string',
						'enum'    => array_merge( array( '' ), array_keys( NotificationTypes::labels() ) ),
						'default' => '',
					),
					'severity' => array(
						'type'    => 'string',
						'enum'    => array( '', 'info', 'warning', 'high', 'critical' ),
						'default' => '',
					),
					'page'     => array(
						'type'    => 'integer',
						'minimum' => 1,
						'maximum' => 1000,
						'default' => 1,
					),
				),
			)
		);
		register_rest_route(
			$ns,
			'/notifications/status',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'set_status' ),
				'permission_callback' => $this->can_view(),
				'args'                => array(
					'ids'    => array(
						'type'     => 'array',
						'items'    => array( 'type' => 'integer' ),
						'maxItems' => 200,
						'default'  => array(),
					),
					'status' => array(
						'type'     => 'string',
						'enum'     => NotificationRepository::STATUSES,
						'required' => true,
					),
					'all'    => array(
						'type'    => 'boolean',
						'default' => false,
					),
				),
			)
		);
		register_rest_route(
			$ns,
			'/notifications/(?P<id>\d+)/retry',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'retry' ),
				'permission_callback' => $this->can_manage(),
			)
		);
		register_rest_route(
			$ns,
			'/notifications/test',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'test' ),
				'permission_callback' => $this->can_manage(),
				'args'                => array(
					'channel' => array(
						'type'     => 'string',
						'enum'     => NotificationCenter::CHANNELS,
						'required' => true,
					),
				),
			)
		);
		register_rest_route(
			$ns,
			'/notifications/channels/(?P<channel>slack|webhook)',
			array(
				array(
					'methods'             => \WP_REST_Server::EDITABLE,
					'callback'            => array( $this, 'set_channel' ),
					'permission_callback' => $this->can_manage(),
					'args'                => array(
						'url'        => array(
							'type'      => 'string',
							'required'  => true,
							'maxLength' => 500,
						),
						'new_secret' => array(
							'type'    => 'boolean',
							'default' => false,
						),
					),
				),
				array(
					'methods'             => \WP_REST_Server::DELETABLE,
					'callback'            => array( $this, 'remove_channel' ),
					'permission_callback' => $this->can_manage(),
				),
			)
		);
	}

	private function repo(): NotificationRepository {
		return $this->container->get( NotificationRepository::class );
	}

	private function center(): NotificationCenter {
		return $this->container->get( NotificationCenter::class );
	}

	public function index( \WP_REST_Request $request ): \WP_REST_Response {
		$status  = (string) $request['status'];
		$filters = array(
			'status'       => in_array( $status, NotificationRepository::STATUSES, true ) ? $status : '',
			'active'       => 'active' === $status,
			'type'         => (string) $request['type'],
			'severity_min' => '' !== (string) $request['severity'] ? EventTypes::severity_from_name( (string) $request['severity'] ) : 0,
		);
		$page    = (int) $request['page'];
		$result  = $this->repo()->query( $filters, self::PER_PAGE, ( $page - 1 ) * self::PER_PAGE );
		$labels  = NotificationTypes::labels();
		$items   = array();
		foreach ( $result['items'] as $n ) {
			$channels = array();
			foreach ( (array) $n['channels'] as $c => $state ) {
				$state      = is_array( $state ) ? $state : array();
				$channels[] = array(
					'channel'    => (string) $c,
					'status'     => (string) ( $state['status'] ?? '' ),
					'attempts'   => (int) ( $state['attempts'] ?? 0 ),
					'last_error' => (string) ( $state['last_error'] ?? '' ),
					'sent_at'    => isset( $state['sent_at'] ) ? gmdate( 'c', (int) $state['sent_at'] ) : null,
					'retry_at'   => isset( $state['retry_at'] ) ? gmdate( 'c', (int) $state['retry_at'] ) : null,
				);
			}
			$items[] = array(
				'id'           => $n['id'],
				'type'         => $n['type'],
				'type_label'   => $labels[ $n['type'] ] ?? $n['type'],
				'severity'     => EventTypes::severity_name( (int) $n['severity'] ),
				'title'        => $n['title'],
				'body'         => $n['body'],
				'link'         => $n['link'],
				'repeats'      => $n['repeats'],
				'status'       => $n['status'],
				'on_dashboard' => $n['on_dashboard'],
				'channels'     => $channels,
				'created_at'   => gmdate( 'c', $n['created_at'] ),
				'last_seen_at' => gmdate( 'c', $n['last_seen_at'] ),
			);
		}
		$settings = $this->container->get( Settings::class )->section( 'notifications' );
		$manage   = current_user_can( Capabilities::MANAGE );
		$unread   = $this->repo()->unread_by_severity();
		return $this->respond(
			array(
				'items'          => $items,
				'total'          => $result['total'],
				'page'           => $page,
				'per_page'       => self::PER_PAGE,
				'unread'         => array(
					'critical' => $unread[ EventTypes::SEVERITY_CRITICAL ] ?? 0,
					'high'     => $unread[ EventTypes::SEVERITY_HIGH ] ?? 0,
					'warning'  => $unread[ EventTypes::SEVERITY_WARNING ] ?? 0,
					'info'     => $unread[ EventTypes::SEVERITY_INFO ] ?? 0,
				),
				'types'          => $labels,
				'config'         => array(
					'dashboard'  => (string) $settings['dashboard_min_severity'],
					'email'      => $settings['email_enabled'] ? (string) $settings['email_min_severity'] : 'off',
					'slack'      => (string) $settings['slack_min_severity'],
					'webhook'    => (string) $settings['webhook_min_severity'],
					'external'   => (string) $settings['external_details'],
					'suppress'   => (int) $settings['suppress_minutes'],
					'disabled'   => array_values( (array) $settings['disabled_types'] ),
					// Recipient addresses are shown only to users who may change them.
					'recipients' => $manage ? $this->center()->recipients() : array(),
					'channels'   => $this->container->get( ChannelConfig::class )->public_state(),
				),
				'can_manage'     => $manage,
				'retention_days' => NotificationCenter::HISTORY_DAYS,
			)
		);
	}

	public function set_status( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$ids = array_values( array_filter( array_map( 'intval', (array) $request['ids'] ) ) );
		if ( array() === $ids && ! $request['all'] ) {
			return new \WP_Error( 'nsolsm_no_ids', __( 'Choose at least one notification.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		$changed = $this->repo()->set_status( $request['all'] ? array() : $ids, (string) $request['status'] );
		return $this->respond( array( 'changed' => $changed ) );
	}

	public function retry( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'notify_retry', 10, 60 );
		if ( $limited ) {
			return $limited;
		}
		if ( ! $this->center()->retry( (int) $request['id'] ) ) {
			return new \WP_Error( 'nsolsm_nothing_to_retry', __( 'This notification has no failed delivery to retry.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		$row = $this->repo()->get( (int) $request['id'] );
		return $this->respond( array( 'channels' => $row ? $row['channels'] : array() ) );
	}

	public function test( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'notify_test', 5, 60 );
		if ( $limited ) {
			return $limited;
		}
		$res = $this->center()->send_test( (string) $request['channel'] );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		return $this->respond(
			array(
				'sent'    => true,
				'message' => 'email' === $request['channel']
					/* translators: %s: email addresses. */
					? sprintf( __( 'Test email handed to the mail system for %s. If it does not arrive, check the spam folder and your site\'s email delivery (an SMTP plugin is often needed).', 'nsol-security-monitor' ), implode( ', ', $this->center()->recipients() ) )
					: __( 'The receiving server accepted the test notification.', 'nsol-security-monitor' ),
			)
		);
	}

	public function set_channel( \WP_REST_Request $request ): \WP_REST_Response|\WP_Error {
		$limited = $this->rate_limit( 'notify_channel', 10, 60 );
		if ( $limited ) {
			return $limited;
		}
		$config = $this->container->get( ChannelConfig::class );
		$secret = '';
		if ( 'slack' === $request['channel'] ) {
			$res = $config->set_slack( (string) $request['url'] );
		} else {
			$res    = $config->set_webhook( (string) $request['url'], (bool) $request['new_secret'] );
			$secret = is_string( $res ) ? $res : '';
		}
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		return $this->respond(
			array(
				'channels' => $config->public_state(),
				// Shown once so it can be copied into the receiving system.
				'secret'   => $secret,
			)
		);
	}

	public function remove_channel( \WP_REST_Request $request ): \WP_REST_Response {
		$config = $this->container->get( ChannelConfig::class );
		$config->remove( (string) $request['channel'] );
		return $this->respond( array( 'channels' => $config->public_state() ) );
	}
}
