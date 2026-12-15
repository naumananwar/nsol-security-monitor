<?php
/**
 * Detects two kinds of probing by visitors who are not logged in, and logs
 * one event per address and hour when a threshold is crossed:
 *
 * - many REST API requests refused with 401/403 (guessing endpoints or
 *   credentials), and
 * - username discovery: listing /wp/v2/users or walking ?author=N archives.
 *
 * Single requests are never logged; normal visitors and logged-in users are
 * not counted. Counters live in transients (the object cache when present)
 * and stop being written once an address has been reported, so an attack
 * cannot turn this into a flood of database writes.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Events;

use NsolSecurityMonitor\Security\IpResolver;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class ProbeMonitor {

	public const WINDOW = 600;

	/** @var array<string, int> kind => requests within the window that trigger an event. */
	public const THRESHOLDS = array(
		'rest' => 20,
		'enum' => 8,
	);

	private const QUIET = HOUR_IN_SECONDS;

	public function __construct( private EventLogger $logger, private IpResolver $ip, private Settings $settings ) {}

	public function register(): void {
		if ( ! $this->settings->get( 'logging', 'detect_probes', true ) ) {
			return;
		}
		add_filter( 'rest_post_dispatch', array( $this, 'on_rest_response' ), 99, 3 );
		add_action( 'parse_request', array( $this, 'on_parse_request' ) );
	}

	/**
	 * @param mixed            $response Response.
	 * @param \WP_REST_Server  $server   Server.
	 * @param \WP_REST_Request $request  Request.
	 * @return mixed
	 */
	public function on_rest_response( $response, $server, $request ) {
		if ( is_user_logged_in() || ! $request instanceof \WP_REST_Request || ! $response instanceof \WP_HTTP_Response ) {
			return $response;
		}
		$route  = (string) $request->get_route();
		$status = $response->get_status();
		if ( 'GET' === $request->get_method() && 1 === preg_match( '#^/wp/v2/users(/\d+)?/?$#', $route ) && $status < 400 ) {
			$this->record( 'enum', $route );
		} elseif ( in_array( $status, array( 401, 403 ), true ) ) {
			$this->record( 'rest', $request->get_method() . ' ' . $route );
		}
		return $response;
	}

	/**
	 * Author archive walking: /?author=1, /?author=2 ...
	 *
	 * @param \WP $wp Main query.
	 */
	public function on_parse_request( $wp ): void {
		if ( is_admin() || is_user_logged_in() || ! $wp instanceof \WP ) {
			return;
		}
		$author = $wp->query_vars['author'] ?? null;
		if ( null !== $author && is_numeric( $author ) ) {
			$this->record( 'enum', '?author=' . (int) $author );
		}
	}

	/**
	 * Count a request; log once when the threshold is crossed.
	 *
	 * @return bool True when an event was logged.
	 */
	public function record( string $kind, string $detail ): bool {
		$ip = $this->ip->client_ip();
		if ( '' === $ip || ! isset( self::THRESHOLDS[ $kind ] ) ) {
			return false;
		}
		$id = substr( md5( $kind . '|' . $ip ), 0, 20 );
		if ( get_transient( 'nsolsm_probe_done_' . $id ) ) {
			return false;
		}
		$key   = 'nsolsm_probe_' . $id;
		$state = get_transient( $key );
		$state = is_array( $state ) && ( (int) ( $state['start'] ?? 0 ) ) > time() - self::WINDOW ? $state : array(
			'start'   => time(),
			'count'   => 0,
			'samples' => array(),
		);
		++$state['count'];
		$detail = mb_substr( sanitize_text_field( $detail ), 0, 120 );
		if ( count( $state['samples'] ) < 5 && ! in_array( $detail, $state['samples'], true ) ) {
			$state['samples'][] = $detail;
		}
		if ( $state['count'] < self::THRESHOLDS[ $kind ] ) {
			set_transient( $key, $state, self::WINDOW );
			return false;
		}
		delete_transient( $key );
		set_transient( 'nsolsm_probe_done_' . $id, 1, self::QUIET );
		$minutes = max( 1, (int) ceil( ( time() - (int) $state['start'] ) / 60 ) );
		$this->logger->log(
			'rest' === $kind ? EventTypes::PROBE_REST_DENIED : EventTypes::PROBE_USER_ENUM,
			array(
				'severity'    => EventTypes::SEVERITY_WARNING,
				'user_id'     => 0,
				'result'      => 'rest' === $kind ? 'blocked' : 'info',
				'object_type' => 'request',
				'object_id'   => $state['samples'][0] ?? '',
				'message'     => sprintf(
					'rest' === $kind
						/* translators: 1: number of requests, 2: time span such as "3 minutes". */
						? __( '%1$d REST API requests from this address were refused within %2$s. This usually means a bot is probing for endpoints or guessing credentials.', 'nsol-security-monitor' )
						/* translators: 1: number of requests, 2: time span such as "3 minutes". */
						: __( '%1$d requests from this address looked up user accounts (user list or author archives) within %2$s. Bots do this to learn usernames before guessing passwords.', 'nsol-security-monitor' ),
					$state['count'],
					/* translators: %d: minutes. */
					sprintf( _n( '%d minute', '%d minutes', $minutes, 'nsol-security-monitor' ), $minutes )
				),
				'meta'        => array(
					'count'   => $state['count'],
					'window'  => self::WINDOW,
					'samples' => $state['samples'],
					'quiet'   => self::QUIET,
				),
			)
		);
		return true;
	}
}
