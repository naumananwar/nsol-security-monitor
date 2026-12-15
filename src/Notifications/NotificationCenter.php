<?php
/**
 * Turns security events into notifications and delivers them.
 *
 * Flow: an event is logged → if it maps to a notification type that is not
 * switched off, and its severity reaches at least one channel's threshold,
 * the notification is stored at the end of the request (one row; repeats
 * within the suppression period only increase a counter, unless the new
 * occurrence is more severe). External channels (email, Slack, webhook) are
 * delivered in the background - a loopback request plus a WP-Cron event as
 * a fallback - so visitors never wait for a mail server. Failed deliveries
 * are retried after 5 minutes, 30 minutes and 2 hours, then marked failed.
 *
 * Modules that summarize a whole run (vulnerability check, automatic
 * quarantine) submit a ready notification through the `nsolsm_notify`
 * filter instead of one per event.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Notifications;

use NsolSecurityMonitor\Admin\Menu;
use NsolSecurityMonitor\Core\Capabilities;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Jobs\Dispatcher;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class NotificationCenter {

	public const HOOK        = 'nsolsm_notifications_deliver';
	public const AJAX_ACTION = 'nsolsm_notify';

	public const CHANNELS = array( 'email', 'slack', 'webhook' );

	/** Seconds to wait before attempt 2, 3 and 4. */
	public const BACKOFF = array( 300, 1800, 7200 );

	public const MAX_ATTEMPTS = 4;

	public const HISTORY_DAYS = 180;

	private const LOCK = 'nsolsm_notify_lock';

	/** @var list<array<string, mixed>> Notifications raised during this request. */
	private array $pending = array();

	private bool $registered = false;

	public function __construct(
		private NotificationRepository $repo,
		private Delivery $delivery,
		private ChannelConfig $config,
		private Settings $settings,
		private Dispatcher $dispatcher
	) {}

	public function register(): void {
		if ( $this->registered ) {
			return;
		}
		$this->registered = true;
		add_action( 'nsolsm_event_logged', array( $this, 'on_event' ), 10, 2 );
		add_filter( 'nsolsm_notify', array( $this, 'on_notify' ), 10, 2 );
		// After the event logger (priority 1) has written the events.
		add_action( 'shutdown', array( $this, 'persist' ), 2 );
		add_action( self::HOOK, array( $this, 'run' ) );
		add_action( 'wp_ajax_nopriv_' . self::AJAX_ACTION, array( $this, 'ajax_deliver' ) );
		add_action( 'wp_ajax_' . self::AJAX_ACTION, array( $this, 'ajax_deliver' ) );
		add_action( Capabilities::is_network_mode() ? 'network_admin_notices' : 'admin_notices', array( $this, 'admin_notice' ) );
		add_filter( 'nsolsm_menu_badge', array( $this, 'menu_badge' ) );
	}

	// ----- Raising -----

	/**
	 * @param string               $type Event type.
	 * @param array<string, mixed> $row  Event row as logged.
	 */
	public function on_event( $type, $row ): void {
		if ( ! is_string( $type ) || ! is_array( $row ) ) {
			return;
		}
		$severity = (int) ( $row['severity'] ?? EventTypes::SEVERITY_INFO );
		$meta     = is_string( $row['meta'] ?? null ) ? json_decode( (string) $row['meta'], true ) : array();
		$meta     = is_array( $meta ) ? $meta : array();
		$ntype    = NotificationTypes::for_event( $type, $severity, $meta );
		if ( null === $ntype ) {
			return;
		}
		$labels = EventTypes::labels();
		$object = (string) ( $row['object_type'] ?? '' ) . ':' . (string) ( $row['object_id'] ?? '' );
		// Lockouts and probes come from many addresses at once: one alert per period, not one per address.
		$aggregate = in_array( $ntype, array( NotificationTypes::FAILED_LOGINS, NotificationTypes::PROBE ), true );
		$this->raise(
			array(
				'type'     => $ntype,
				'severity' => $severity,
				'title'    => $labels[ $type ] ?? NotificationTypes::labels()[ $ntype ],
				'body'     => (string) ( $row['message'] ?? '' ),
				'link'     => self::link_for( $ntype, $row ),
				'dedupe'   => $ntype . '|' . $type . '|' . ( $aggregate ? '*' : $object ),
				'blog_id'  => (int) ( $row['blog_id'] ?? get_current_blog_id() ),
				// NSOL Security Monitor will not be loaded for a background delivery after it is deactivated.
				'sync'     => EventTypes::PLUGIN_SELF_DEACTIVATED === $type,
			)
		);
	}

	/**
	 * Modules submit ready notifications through the `nsolsm_notify` filter.
	 *
	 * @param mixed                $accepted Previous value.
	 * @param array<string, mixed> $payload  type, severity, title, body, link, dedupe.
	 * @return bool Whether the notification will be delivered somewhere.
	 */
	public function on_notify( $accepted, $payload ): bool {
		if ( ! is_array( $payload ) || ! isset( NotificationTypes::labels()[ (string) ( $payload['type'] ?? '' ) ] ) ) {
			return (bool) $accepted;
		}
		return $this->raise( $payload ) || (bool) $accepted;
	}

	/**
	 * Queue a notification for storage at the end of the request.
	 *
	 * @param array<string, mixed> $n Notification.
	 * @return bool Whether any channel will receive it.
	 */
	public function raise( array $n ): bool {
		$type     = (string) $n['type'];
		$severity = max( EventTypes::SEVERITY_INFO, min( EventTypes::SEVERITY_CRITICAL, (int) ( $n['severity'] ?? EventTypes::SEVERITY_INFO ) ) );
		if ( NotificationTypes::TEST !== $type && in_array( $type, (array) $this->settings->get( 'notifications', 'disabled_types', array() ), true ) ) {
			return false;
		}
		$targets = $this->targets( $severity );
		if ( ! $targets['dashboard'] && array() === $targets['channels'] ) {
			return false;
		}
		$this->pending[] = array(
			'type'      => $type,
			'severity'  => $severity,
			'title'     => mb_substr( sanitize_text_field( (string) ( $n['title'] ?? '' ) ), 0, 250 ),
			'body'      => mb_substr( (string) ( $n['body'] ?? '' ), 0, 8000 ),
			'link'      => esc_url_raw( (string) ( $n['link'] ?? '' ) ),
			'dedupe'    => md5( (string) ( $n['dedupe'] ?? $type . '|' . ( $n['title'] ?? '' ) ) ),
			'blog_id'   => (int) ( $n['blog_id'] ?? get_current_blog_id() ),
			'sync'      => ! empty( $n['sync'] ),
			'dashboard' => $targets['dashboard'],
			'channels'  => $targets['channels'],
		);
		return true;
	}

	/**
	 * Where a notification of this severity goes.
	 *
	 * @return array{dashboard: bool, channels: list<string>}
	 */
	public function targets( int $severity ): array {
		$s        = $this->settings->section( 'notifications' );
		$channels = array();
		$min      = NotificationTypes::threshold( (string) ( $s['email_min_severity'] ?? 'high' ) );
		if ( ! empty( $s['email_enabled'] ) && null !== $min && $severity >= $min ) {
			$channels[] = 'email';
		}
		$min = NotificationTypes::threshold( (string) ( $s['slack_min_severity'] ?? 'off' ) );
		if ( null !== $min && $severity >= $min && '' !== $this->config->slack_url() ) {
			$channels[] = 'slack';
		}
		$min = NotificationTypes::threshold( (string) ( $s['webhook_min_severity'] ?? 'off' ) );
		if ( null !== $min && $severity >= $min && '' !== $this->config->webhook_url() ) {
			$channels[] = 'webhook';
		}
		$dash = NotificationTypes::threshold( (string) ( $s['dashboard_min_severity'] ?? 'warning' ) );
		return array(
			'dashboard' => null !== $dash && $severity >= $dash,
			'channels'  => $channels,
		);
	}

	/**
	 * Store the notifications raised during this request (shutdown).
	 */
	public function persist(): void {
		if ( array() === $this->pending ) {
			return;
		}
		$pending       = $this->pending;
		$this->pending = array();
		$now           = time();
		$window        = max( 0, (int) $this->settings->get( 'notifications', 'suppress_minutes', 60 ) ) * MINUTE_IN_SECONDS;
		$queued        = false;
		$sync          = array();

		try {
			foreach ( $this->merge_request_duplicates( $pending ) as $n ) {
				$existing = $window > 0 ? $this->repo->recent_by_key( $n['dedupe'], $now - $window ) : null;
				if ( null !== $existing && $n['severity'] <= $existing['severity'] ) {
					$this->repo->add_repeat( (int) $existing['id'], $now );
					continue;
				}
				$channels = array();
				foreach ( $n['channels'] as $c ) {
					$channels[ $c ] = array(
						'status'   => 'pending',
						'attempts' => 0,
					);
				}
				$id = $this->repo->insert(
					array(
						'blog_id'       => $n['blog_id'],
						'type'          => $n['type'],
						'severity'      => $n['severity'],
						'title'         => $n['title'],
						'body'          => $n['body'],
						'link'          => $n['link'],
						'dedupe_key'    => $n['dedupe'],
						'repeats'       => max( 1, (int) ( $n['repeats'] ?? 1 ) ),
						'status'        => $n['dashboard'] ? 'unread' : 'read',
						'on_dashboard'  => $n['dashboard'] ? 1 : 0,
						'channels'      => $channels,
						'next_retry_at' => $channels ? $now : 0,
						'created_at'    => $now,
						'last_seen_at'  => $now,
					)
				);
				if ( $id > 0 && $channels ) {
					$queued = true;
					if ( $n['sync'] ) {
						$sync[] = $id;
					}
				}
			}
		} catch ( \Throwable $e ) {
			// Notifications must never break the request that raised them.
			if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
				error_log( 'NSOL Security Monitor: failed to store notifications: ' . $e->getMessage() ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
			}
			return;
		}

		foreach ( $sync as $id ) {
			$row = $this->repo->get( $id );
			if ( $row ) {
				$this->deliver_row( $row, time() );
			}
		}
		if ( $queued && count( $sync ) === 0 ) {
			$this->dispatcher->nudge( self::HOOK, self::AJAX_ACTION );
		}
	}

	/**
	 * Several identical events in one request (for example one per file)
	 * become one notification.
	 *
	 * @param list<array<string, mixed>> $pending Pending.
	 * @return list<array<string, mixed>>
	 */
	private function merge_request_duplicates( array $pending ): array {
		$out = array();
		foreach ( $pending as $n ) {
			$key = $n['dedupe'];
			if ( isset( $out[ $key ] ) ) {
				$out[ $key ]['repeats'] = (int) ( $out[ $key ]['repeats'] ?? 1 ) + 1;
				if ( $n['severity'] > $out[ $key ]['severity'] ) {
					$n['repeats'] = $out[ $key ]['repeats'];
					$out[ $key ]  = $n;
				}
				continue;
			}
			$out[ $key ] = $n;
		}
		return array_values( $out );
	}

	// ----- Delivery -----

	/**
	 * Loopback entry point, authenticated by the job token.
	 */
	public function ajax_deliver(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Authenticated by the job token, not a user session.
		$token = isset( $_POST['token'] ) && is_string( $_POST['token'] ) ? sanitize_text_field( wp_unslash( $_POST['token'] ) ) : '';
		if ( ! Dispatcher::verify( $token ) ) {
			wp_die( '', '', array( 'response' => 403 ) );
		}
		ignore_user_abort( true );
		if ( function_exists( 'fastcgi_finish_request' ) ) {
			fastcgi_finish_request();
		}
		$this->run();
		wp_die( '', '', array( 'response' => 200 ) );
	}

	/**
	 * Cron and loopback entry point.
	 */
	public function run(): void {
		$this->deliver_due();
	}

	/**
	 * Deliver every notification whose channels are due. One runner at a time.
	 *
	 * @return int Channel deliveries attempted.
	 */
	public function deliver_due(): int {
		if ( get_transient( self::LOCK ) ) {
			return 0;
		}
		set_transient( self::LOCK, 1, 120 );
		$attempted = 0;
		$started   = microtime( true );
		try {
			do {
				$rows = $this->repo->due( time() );
				$more = array() !== $rows;
				foreach ( $rows as $row ) {
					$attempted += $this->deliver_row( $row, time() );
				}
			} while ( $more && microtime( true ) - $started < 20 && $this->has_due_now() );
		} finally {
			delete_transient( self::LOCK );
		}
		$this->schedule_next();
		return $attempted;
	}

	private function has_due_now(): bool {
		$next = $this->repo->next_due();
		return $next > 0 && $next <= time();
	}

	private function schedule_next(): void {
		$next = $this->repo->next_due();
		if ( $next <= 0 ) {
			return;
		}
		$scheduled = wp_next_scheduled( self::HOOK );
		if ( false === $scheduled || $scheduled > $next ) {
			if ( false !== $scheduled ) {
				wp_clear_scheduled_hook( self::HOOK );
			}
			wp_schedule_single_event( max( time() + 30, $next ), self::HOOK );
		}
	}

	/**
	 * Attempt every due channel of one notification and save the outcome.
	 *
	 * @param array<string, mixed> $row Notification.
	 * @return int Channels attempted.
	 */
	public function deliver_row( array $row, int $now ): int {
		$channels  = (array) $row['channels'];
		$attempted = 0;
		$next      = 0;
		foreach ( $channels as $channel => $state ) {
			$state  = is_array( $state ) ? $state : array();
			$status = (string) ( $state['status'] ?? '' );
			if ( ! in_array( $status, array( 'pending', 'retry' ), true ) ) {
				continue;
			}
			if ( 'retry' === $status && (int) ( $state['retry_at'] ?? 0 ) > $now ) {
				$next = 0 === $next ? (int) $state['retry_at'] : min( $next, (int) $state['retry_at'] );
				continue;
			}
			if ( 'email' === $channel && ! $this->email_allowance() ) {
				$state['status']      = 'skipped';
				$state['last_error']  = __( 'Not sent: the hourly email limit was reached. It is listed here and on the dashboard.', 'nsol-security-monitor' );
				$channels[ $channel ] = $state;
				continue;
			}
			++$attempted;
			$result            = $this->send( (string) $channel, $row );
			$state['attempts'] = (int) ( $state['attempts'] ?? 0 ) + 1;
			if ( true === $result ) {
				$state['status']  = 'sent';
				$state['sent_at'] = $now;
				unset( $state['last_error'], $state['retry_at'] );
			} else {
				$state['last_error'] = $result->get_error_message();
				if ( $state['attempts'] >= self::MAX_ATTEMPTS || 'nsolsm_not_configured' === $result->get_error_code() || 'nsolsm_no_recipients' === $result->get_error_code() ) {
					$state['status'] = 'failed';
					unset( $state['retry_at'] );
				} else {
					$state['status']   = 'retry';
					$state['retry_at'] = $now + self::BACKOFF[ min( count( self::BACKOFF ) - 1, $state['attempts'] - 1 ) ];
					$next              = 0 === $next ? $state['retry_at'] : min( $next, $state['retry_at'] );
				}
			}
			$channels[ $channel ] = $state;
		}
		$this->repo->save_channels( (int) $row['id'], $channels, $next );
		return $attempted;
	}

	/**
	 * @param array<string, mixed> $row Notification.
	 */
	private function send( string $channel, array $row ): bool|\WP_Error {
		$s        = $this->settings->section( 'notifications' );
		$external = 'details' === ( $s['external_details'] ?? 'summary' );
		try {
			switch ( $channel ) {
				case 'email':
					return $this->delivery->email( $row, $this->recipients(), ! empty( $s['email_details'] ) );
				case 'slack':
					return $this->delivery->slack( $row, $external );
				case 'webhook':
					return $this->delivery->webhook( $row, $external );
			}
		} catch ( \Throwable $e ) {
			return new \WP_Error( 'nsolsm_send_exception', Delivery::short( $e->getMessage() ) );
		}
		return new \WP_Error( 'nsolsm_not_configured', __( 'Unknown channel.', 'nsol-security-monitor' ) );
	}

	/**
	 * Count an email against the hourly limit; false when the limit is reached.
	 */
	private function email_allowance(): bool {
		$limit = (int) $this->settings->get( 'notifications', 'email_hourly_limit', 20 );
		$key   = 'nsolsm_notify_mail_' . intdiv( time(), HOUR_IN_SECONDS );
		$count = (int) get_site_transient( $key );
		if ( $count >= $limit ) {
			return false;
		}
		set_site_transient( $key, $count + 1, HOUR_IN_SECONDS + 60 );
		return true;
	}

	/**
	 * Configured recipients, or the site administration email address.
	 *
	 * @return list<string>
	 */
	public function recipients(): array {
		$to = array_values( array_filter( array_map( 'strval', (array) $this->settings->get( 'notifications', 'email_recipients', array() ) ), 'is_email' ) );
		if ( array() === $to ) {
			$admin = (string) ( is_multisite() ? get_site_option( 'admin_email' ) : get_option( 'admin_email' ) );
			$to    = is_email( $admin ) ? array( $admin ) : array();
		}
		return $to;
	}

	/**
	 * Send a test notification over one channel right away.
	 */
	public function send_test( string $channel ): bool|\WP_Error {
		if ( ! in_array( $channel, self::CHANNELS, true ) ) {
			return new \WP_Error( 'nsolsm_bad_channel', __( 'Unknown channel.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		$now    = time();
		$row    = array(
			'id'         => 0,
			'type'       => NotificationTypes::TEST,
			'severity'   => EventTypes::SEVERITY_INFO,
			'title'      => __( 'Test notification', 'nsol-security-monitor' ),
			'body'       => __( 'This is a test from NSOL Security Monitor. If you can read it, this channel works. No action is needed.', 'nsol-security-monitor' ),
			'link'       => self::admin_link( 'notifications' ),
			'repeats'    => 1,
			'created_at' => $now,
		);
		$result = $this->send( $channel, $row );
		$state  = true === $result
			? array(
				'status'   => 'sent',
				'attempts' => 1,
				'sent_at'  => $now,
			)
			: array(
				'status'     => 'failed',
				'attempts'   => 1,
				'last_error' => $result->get_error_message(),
			);
		$this->repo->insert(
			array(
				'blog_id'       => get_current_blog_id(),
				'type'          => $row['type'],
				'severity'      => $row['severity'],
				'title'         => $row['title'],
				'body'          => $row['body'],
				'link'          => $row['link'],
				'dedupe_key'    => md5( 'test|' . $channel . '|' . $now ),
				'repeats'       => 1,
				'status'        => 'read',
				'on_dashboard'  => 0,
				'channels'      => array( $channel => $state ),
				'next_retry_at' => 0,
				'created_at'    => $now,
				'last_seen_at'  => $now,
			)
		);
		if ( true !== $result ) {
			return new \WP_Error( $result->get_error_code(), $result->get_error_message(), array( 'status' => 502 ) );
		}
		return true;
	}

	/**
	 * Try a failed channel again now.
	 */
	public function retry( int $id ): bool {
		$row = $this->repo->get( $id );
		if ( null === $row ) {
			return false;
		}
		$channels = (array) $row['channels'];
		$changed  = false;
		foreach ( $channels as $c => $state ) {
			if ( is_array( $state ) && in_array( $state['status'] ?? '', array( 'failed', 'retry', 'skipped' ), true ) ) {
				$channels[ $c ]['status']   = 'pending';
				$channels[ $c ]['attempts'] = 0;
				unset( $channels[ $c ]['retry_at'] );
				$changed = true;
			}
		}
		if ( ! $changed ) {
			return false;
		}
		$row['channels'] = $channels;
		$this->deliver_row( $row, time() );
		return true;
	}

	// ----- Dashboard -----

	/**
	 * Notice on other admin screens while serious alerts are unread.
	 */
	public function admin_notice(): void {
		if ( ! current_user_can( Capabilities::VIEW ) ) {
			return;
		}
		// Only on the main Dashboard screen; elsewhere the menu badge shows the count.
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen || ! in_array( $screen->id, array( 'dashboard', 'dashboard-network' ), true ) ) {
			return;
		}
		$n = $this->repo->count_unread( EventTypes::SEVERITY_HIGH );
		if ( $n < 1 ) {
			return;
		}
		printf(
			'<div class="notice notice-warning is-dismissible"><p><strong>%1$s</strong> %2$s <a href="%3$s">%4$s</a></p></div>',
			esc_html__( 'NSOL Security Monitor:', 'nsol-security-monitor' ),
			/* translators: %d: number of alerts. */
			esc_html( sprintf( _n( '%d serious security alert needs your attention.', '%d serious security alerts need your attention.', $n, 'nsol-security-monitor' ), $n ) ),
			esc_url( self::admin_link( 'notifications' ) ),
			esc_html__( 'Review alerts', 'nsol-security-monitor' )
		);
	}

	/**
	 * @param mixed $count Previous count.
	 */
	public function menu_badge( $count ): int {
		try {
			$min = NotificationTypes::threshold( (string) $this->settings->get( 'notifications', 'dashboard_min_severity', 'warning' ) );
			return (int) $count + ( null === $min ? 0 : $this->repo->count_unread( $min ) );
		} catch ( \Throwable $e ) {
			return (int) $count;
		}
	}

	public function purge(): int {
		return $this->repo->purge( time() - self::HISTORY_DAYS * DAY_IN_SECONDS );
	}

	// ----- Links -----

	/**
	 * @param array<string, string> $query Query arguments.
	 */
	public static function admin_link( string $route, array $query = array() ): string {
		$path = 'admin.php?page=' . Menu::page_slug( $route );
		$url  = Capabilities::is_network_mode() ? network_admin_url( $path ) : admin_url( $path );
		return $query ? add_query_arg( array_map( 'rawurlencode', $query ), $url ) : $url;
	}

	/**
	 * Where an administrator reviews a notification.
	 *
	 * @param array<string, mixed> $row Event row.
	 */
	private static function link_for( string $ntype, array $row ): string {
		$route = array(
			NotificationTypes::MALWARE           => 'findings',
			NotificationTypes::FILE_CHANGE       => 'integrity',
			NotificationTypes::BASELINE          => 'integrity',
			NotificationTypes::VULNERABILITY     => 'vulnerabilities',
			NotificationTypes::MONITORING        => 'vulnerabilities',
			NotificationTypes::FAILED_LOGINS     => 'login',
			NotificationTypes::QUARANTINE        => 'quarantine',
			NotificationTypes::QUARANTINE_FAILED => 'quarantine',
			NotificationTypes::RECOVERY          => 'quarantine',
			NotificationTypes::RECOVERY_FAILED   => 'quarantine',
			NotificationTypes::SCAN_COMPLETED    => 'scans',
			NotificationTypes::SCAN_FAILED       => 'scans',
			NotificationTypes::HARDENING         => 'hardening',
			NotificationTypes::NSOLSM            => 'settings',
		)[ $ntype ] ?? '';
		if ( '' !== $route ) {
			return self::admin_link( $route );
		}
		$query = array( 'type' => (string) ( $row['event_type'] ?? '' ) );
		if ( '' !== (string) ( $row['object_type'] ?? '' ) && '' !== (string) ( $row['object_id'] ?? '' ) ) {
			$query = array(
				'object_type' => (string) $row['object_type'],
				'object_id'   => (string) $row['object_id'],
			);
		}
		return self::admin_link( 'activity', $query );
	}
}
