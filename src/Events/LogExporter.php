<?php
/**
 * Activity log export as CSV or JSON.
 *
 * Exports are streamed in batches (constant memory), limited to users with
 * the export capability, protected by a nonce and rate limit, and recorded
 * in the log themselves. CSV cells that a spreadsheet would run as a formula
 * are neutralized, because log fields contain attacker-controlled text
 * (usernames, user agents, request paths).
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Events;

use NsolSecurityMonitor\Core\Capabilities;
use NsolSecurityMonitor\Security\RateLimiter;

defined( 'ABSPATH' ) || exit;

final class LogExporter {

	public const ACTION   = 'nsolsm_events_export';
	public const MAX_ROWS = 100000;

	public function __construct( private EventRepository $events, private EventLogger $logger, private RateLimiter $limiter ) {}

	public function register(): void {
		add_action( 'admin_post_' . self::ACTION, array( $this, 'handle' ) );
	}

	/**
	 * Column keys in export order.
	 *
	 * @return list<string>
	 */
	public static function columns(): array {
		$cols = array( 'id', 'time_utc', 'category', 'type', 'event', 'severity', 'result', 'user_id', 'user_login', 'ip', 'user_agent', 'object_type', 'object_id', 'message', 'details' );
		if ( is_multisite() ) {
			array_splice( $cols, 2, 0, array( 'site_id' ) );
		}
		return $cols;
	}

	public function handle(): void {
		if ( ! current_user_can( Capabilities::EXPORT ) ) {
			wp_die( esc_html__( 'You are not allowed to export the activity log.', 'nsol-security-monitor' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( self::ACTION );
		if ( ! $this->limiter->hit( 'events_export:' . get_current_user_id(), 5, 60 ) ) {
			wp_die( esc_html__( 'Too many exports. Please wait a minute and try again.', 'nsol-security-monitor' ), '', array( 'response' => 429 ) );
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Verified above with check_admin_referer().
		$input   = map_deep( wp_unslash( $_GET ), 'sanitize_text_field' );
		$format  = isset( $input['format'] ) && 'json' === $input['format'] ? 'json' : 'csv';
		$filters = EventFilters::from_array( is_array( $input ) ? $input : array() );

		nocache_headers();
		header( 'Content-Type: ' . ( 'json' === $format ? 'application/json' : 'text/csv' ) . '; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="nsolsm-activity-' . gmdate( 'Ymd-His' ) . '.' . $format . '"' );
		header( 'X-Content-Type-Options: nosniff' );

		$out = fopen( 'php://output', 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Streaming the download.
		if ( false === $out ) {
			exit;
		}
		$count = $this->write( $out, $filters, $format );
		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose

		$this->log_export( $filters, $format, $count, 'admin' );
		$this->logger->flush();
		exit;
	}

	/**
	 * Write matching events to a stream.
	 *
	 * @param resource             $out     Writable stream.
	 * @param array<string, mixed> $filters Validated filters.
	 * @return int Rows written.
	 */
	public function write( $out, array $filters, string $format ): int {
		$labels = EventTypes::labels();
		$cols   = self::columns();
		$users  = array();
		$count  = 0;

		if ( 'json' === $format ) {
			fwrite( $out, "[\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
		} else {
			fwrite( $out, "\xEF\xBB\xBF" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- UTF-8 BOM so spreadsheets detect the encoding.
			fputcsv( $out, $cols, ',', '"', '' );
		}

		foreach ( $this->events->iterate( $filters, 500 ) as $e ) {
			if ( $count >= self::MAX_ROWS ) {
				break;
			}
			$uid = (int) $e['user_id'];
			if ( $uid > 0 && ! isset( $users[ $uid ] ) ) {
				$u             = get_userdata( $uid );
				$users[ $uid ] = $u ? (string) $u->user_login : '';
			}
			$row = array(
				'id'          => (int) $e['id'],
				'time_utc'    => str_replace( ' ', 'T', (string) $e['created_at'] ) . 'Z',
				'site_id'     => (int) $e['blog_id'],
				'category'    => EventTypes::category_of( (string) $e['type'] ),
				'type'        => (string) $e['type'],
				'event'       => $labels[ $e['type'] ] ?? (string) $e['type'],
				'severity'    => (string) $e['severity'],
				'result'      => (string) $e['result'],
				'user_id'     => $uid,
				'user_login'  => $uid > 0 ? $users[ $uid ] : '',
				'ip'          => (string) $e['ip'],
				'user_agent'  => (string) $e['user_agent'],
				'object_type' => (string) $e['object_type'],
				'object_id'   => (string) $e['object_id'],
				'message'     => (string) $e['message'],
				'details'     => $e['meta'] ? (string) wp_json_encode( $e['meta'] ) : '',
			);
			if ( 'json' === $format ) {
				$row['details'] = $e['meta'] ? $e['meta'] : new \stdClass();
				$item           = array();
				foreach ( $cols as $c ) {
					$item[ $c ] = $row[ $c ];
				}
				fwrite( $out, ( $count > 0 ? ",\n" : '' ) . wp_json_encode( $item, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
			} else {
				$line = array();
				foreach ( $cols as $c ) {
					$line[] = self::csv_cell( $row[ $c ] );
				}
				fputcsv( $out, $line, ',', '"', '' );
			}
			++$count;
		}

		if ( 'json' === $format ) {
			fwrite( $out, "\n]\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
		}
		return $count;
	}

	/**
	 * Neutralize values a spreadsheet would interpret as a formula
	 * (CSV injection): prefix them with an apostrophe.
	 *
	 * @param mixed $value Cell value.
	 */
	public static function csv_cell( $value ): string {
		if ( is_int( $value ) ) {
			return (string) $value;
		}
		$value = (string) $value;
		if ( '' !== $value && false !== strpbrk( $value[0], "=+-@\t\r|" ) ) {
			return "'" . $value;
		}
		return $value;
	}

	/**
	 * @param array<string, mixed> $filters Filters.
	 */
	public function log_export( array $filters, string $format, int $count, string $via ): void {
		$this->logger->log(
			EventTypes::LOG_EXPORTED,
			array(
				'severity'    => EventTypes::SEVERITY_WARNING,
				'object_type' => 'log',
				'object_id'   => $format,
				/* translators: 1: number of events, 2: format (CSV or JSON). */
				'message'     => sprintf( __( '%1$d events exported as %2$s.', 'nsol-security-monitor' ), $count, strtoupper( $format ) ),
				'meta'        => array(
					'filters'   => EventFilters::summary( $filters ),
					'count'     => $count,
					'truncated' => $count >= self::MAX_ROWS,
					'via'       => $via,
				),
			)
		);
	}
}
