<?php
/**
 * Buffered security event logger.
 *
 * Events are collected in memory and written with a single multi-row INSERT
 * at shutdown, so a request that logs several events costs one query. Buffers
 * are flushed early if they grow large. Metadata is redacted before storage.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Events;

use NsolSecurityMonitor\Security\Cidr;
use NsolSecurityMonitor\Security\IpResolver;
use NsolSecurityMonitor\Security\Redactor;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class EventLogger {

	private const FLUSH_AT = 50;

	private const RESULTS = array( 'success', 'failure', 'blocked', 'info' );

	/** @var list<array<string, mixed>> */
	private array $buffer = array();

	private bool $registered = false;

	public function __construct(
		private EventRepository $repository,
		private IpResolver $ip_resolver,
		private Settings $settings
	) {}

	public function register(): void {
		if ( $this->registered ) {
			return;
		}
		$this->registered = true;
		add_action( 'shutdown', array( $this, 'flush' ), 1 );
	}

	/**
	 * Record an event.
	 *
	 * @param string               $type    Event type, e.g. "plugin.activated".
	 * @param array<string, mixed> $context {
	 *     @type int    $severity    EventTypes::SEVERITY_* (default info).
	 *     @type string $message     Human-readable description (plain text).
	 *     @type string $result      success|failure|blocked|info.
	 *     @type int    $user_id     Acting user (default current user).
	 *     @type string $object_type Affected object type (plugin, user, theme, file...).
	 *     @type string $object_id   Affected object identifier.
	 *     @type array  $meta        Extra structured data (redacted).
	 * }
	 */
	public function log( string $type, array $context = array() ): void {
		if ( ! EventTypes::is_valid_type( $type ) ) {
			return;
		}

		$severity = (int) ( $context['severity'] ?? EventTypes::SEVERITY_INFO );
		if ( ! isset( EventTypes::severities()[ $severity ] ) ) {
			$severity = EventTypes::SEVERITY_INFO;
		}
		$result = (string) ( $context['result'] ?? 'success' );
		if ( ! in_array( $result, self::RESULTS, true ) ) {
			$result = 'info';
		}
		$meta = isset( $context['meta'] ) && is_array( $context['meta'] ) ? Redactor::clean( $context['meta'] ) : array();

		$row = array(
			'blog_id'     => get_current_blog_id(),
			'event_type'  => $type,
			'severity'    => $severity,
			'user_id'     => (int) ( $context['user_id'] ?? get_current_user_id() ),
			'ip'          => $this->stored_ip(),
			'user_agent'  => $this->stored_user_agent(),
			'object_type' => substr( sanitize_key( (string) ( $context['object_type'] ?? '' ) ), 0, 32 ),
			'object_id'   => mb_substr( (string) ( $context['object_id'] ?? '' ), 0, 191 ),
			'message'     => mb_substr( self::plain( (string) ( $context['message'] ?? '' ) ), 0, 1000 ),
			'result'      => $result,
			'meta'        => $meta ? wp_json_encode( $meta ) : null,
			'created_at'  => current_time( 'mysql', true ),
		);

		/**
		 * Filters an event before it is buffered. Return false to drop it.
		 *
		 * @param array<string, mixed>|false $row  Event row.
		 * @param string                     $type Event type.
		 */
		$row = apply_filters( 'nsolsm_log_event', $row, $type );
		if ( ! is_array( $row ) ) {
			return;
		}

		$this->buffer[] = $row;

		/**
		 * Fires when an event is logged (before it is persisted). Notification
		 * modules subscribe here.
		 *
		 * @param string               $type Event type.
		 * @param array<string, mixed> $row  Event row.
		 */
		do_action( 'nsolsm_event_logged', $type, $row );

		if ( count( $this->buffer ) >= self::FLUSH_AT ) {
			$this->flush();
		}
	}

	/**
	 * Remove markup while keeping a bare "<" that belongs to the text (for
	 * example "Plugin <= 1.2" in a vulnerability title); strip_tags would cut
	 * the message off there. Output is escaped wherever messages are shown.
	 */
	public static function plain( string $message ): string {
		$message = (string) preg_replace( '#<(script|style)\b[^>]*>.*?</\1\s*>#is', '', $message );
		$message = (string) preg_replace( '#</?[a-zA-Z!][^<>]*>#', '', $message );
		return trim( (string) preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $message ) );
	}

	public function flush(): void {
		if ( ! $this->buffer ) {
			return;
		}
		$rows         = $this->buffer;
		$this->buffer = array();
		try {
			$this->repository->insert_many( $rows );
		} catch ( \Throwable $e ) {
			// Logging must never break the request it observes.
			if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
				error_log( 'NSOL Security Monitor: failed to write events: ' . $e->getMessage() ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
			}
		}
	}

	private function stored_ip(): ?string {
		$mode = $this->settings->get( 'logging', 'ip_storage', 'full' );
		if ( 'none' === $mode ) {
			return null;
		}
		$ip = $this->ip_resolver->client_ip();
		if ( '' === $ip ) {
			return null;
		}
		if ( 'anonymized' === $mode ) {
			$ip = Cidr::anonymize( $ip );
		}
		$bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		return false === $bin ? null : $bin;
	}

	private function stored_user_agent(): string {
		if ( ! $this->settings->get( 'logging', 'store_user_agent', true ) ) {
			return '';
		}
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( (string) $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		return mb_substr( $ua, 0, 255 );
	}
}
