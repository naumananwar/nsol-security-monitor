<?php
/**
 * Storage for notification history and delivery state.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Notifications;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class NotificationRepository {

	public const STATUSES = array( 'unread', 'read', 'dismissed' );

	public function __construct( private Tables $tables ) {}

	public function table(): string {
		return $this->tables->name( Tables::NOTIFICATIONS );
	}

	/**
	 * The latest notification with this key raised after $since.
	 *
	 * @return array<string, mixed>|null
	 */
	public function recent_by_key( string $key, int $since ): ?array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE dedupe_key = %s AND created_at >= %d ORDER BY id DESC LIMIT 1', $this->table(), $key, $since ), ARRAY_A );
		return is_array( $row ) ? self::hydrate( $row ) : null;
	}

	/**
	 * @param array<string, mixed> $data Columns (channels as an array).
	 */
	public function insert( array $data ): int {
		global $wpdb;
		$data['channels'] = (string) wp_json_encode( $data['channels'] ?? new \stdClass() );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->insert( $this->table(), $data );
		return (int) $wpdb->insert_id;
	}

	public function add_repeat( int $id, int $now ): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( "UPDATE %i SET repeats = repeats + 1, last_seen_at = %d, status = IF(status = 'dismissed', status, 'unread') WHERE id = %d", $this->table(), $now, $id ) );
	}

	/**
	 * @param array<string, array<string, mixed>> $channels Channel states.
	 */
	public function save_channels( int $id, array $channels, int $next_retry_at ): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update(
			$this->table(),
			array(
				'channels'      => (string) wp_json_encode( $channels ),
				'next_retry_at' => $next_retry_at,
			),
			array( 'id' => $id )
		);
	}

	/**
	 * @return array<string, mixed>|null
	 */
	public function get( int $id ): ?array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d', $this->table(), $id ), ARRAY_A );
		return is_array( $row ) ? self::hydrate( $row ) : null;
	}

	/**
	 * Notifications with a channel waiting for (re)delivery.
	 *
	 * @return list<array<string, mixed>>
	 */
	public function due( int $now, int $limit = 20 ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE next_retry_at > 0 AND next_retry_at <= %d ORDER BY next_retry_at ASC, id ASC LIMIT %d', $this->table(), $now, $limit ), ARRAY_A ) ?: array();
		return array_map( array( self::class, 'hydrate' ), $rows );
	}

	public function next_due(): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT MIN(next_retry_at) FROM %i WHERE next_retry_at > 0', $this->table() ) );
	}

	/**
	 * @param array<string, mixed> $filters status, type, severity_min, dashboard.
	 * @return array{items: list<array<string, mixed>>, total: int}
	 */
	public function query( array $filters, int $limit = 50, int $offset = 0 ): array {
		global $wpdb;
		[ $where, $args ] = self::where( $filters );
		$table            = $this->table();
		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $where is built from fixed fragments with placeholders.
		$total = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE {$where}", array_merge( array( $table ), $args ) ) );
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE {$where} ORDER BY id DESC LIMIT %d OFFSET %d", array_merge( array( $table ), $args, array( $limit, $offset ) ) ), ARRAY_A ) ?: array();
		// phpcs:enable
		return array(
			'items' => array_map( array( self::class, 'hydrate' ), $rows ),
			'total' => $total,
		);
	}

	/**
	 * @param array<string, mixed> $filters Filters.
	 * @return array{0: string, 1: list<mixed>}
	 */
	private static function where( array $filters ): array {
		$where = array( '1=1' );
		$args  = array();
		if ( ! empty( $filters['status'] ) && in_array( $filters['status'], self::STATUSES, true ) ) {
			$where[] = 'status = %s';
			$args[]  = $filters['status'];
		} elseif ( ! empty( $filters['active'] ) ) {
			$where[] = "status <> 'dismissed'";
		}
		if ( ! empty( $filters['type'] ) ) {
			$where[] = 'type = %s';
			$args[]  = (string) $filters['type'];
		}
		if ( ! empty( $filters['severity_min'] ) ) {
			$where[] = 'severity >= %d';
			$args[]  = (int) $filters['severity_min'];
		}
		if ( ! empty( $filters['dashboard'] ) ) {
			$where[] = 'on_dashboard = 1';
		}
		return array( implode( ' AND ', $where ), $args );
	}

	/**
	 * Unread dashboard notifications at or above a severity.
	 */
	public function count_unread( int $severity_min = 1 ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE on_dashboard = 1 AND status = 'unread' AND severity >= %d", $this->table(), $severity_min ) );
	}

	/**
	 * @return array<int, int> Unread dashboard notifications per severity.
	 */
	public function unread_by_severity(): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT severity, COUNT(*) AS n FROM %i WHERE on_dashboard = 1 AND status = 'unread' GROUP BY severity", $this->table() ), ARRAY_A ) ?: array();
		$out  = array();
		foreach ( $rows as $r ) {
			$out[ (int) $r['severity'] ] = (int) $r['n'];
		}
		return $out;
	}

	/**
	 * @param list<int> $ids IDs; empty means every notification.
	 */
	public function set_status( array $ids, string $status ): int {
		global $wpdb;
		if ( ! in_array( $status, self::STATUSES, true ) ) {
			return 0;
		}
		$table = $this->table();
		if ( array() === $ids ) {
			if ( 'read' === $status ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery
				return (int) $wpdb->query( $wpdb->prepare( "UPDATE %i SET status = 'read' WHERE status = 'unread'", $table ) );
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			return (int) $wpdb->query( $wpdb->prepare( "UPDATE %i SET status = %s WHERE status <> 'dismissed'", $table, $status ) );
		}
		$ids          = array_values( array_unique( array_map( 'intval', $ids ) ) );
		$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Placeholders generated above.
		return (int) $wpdb->query( $wpdb->prepare( "UPDATE %i SET status = %s WHERE id IN ({$placeholders})", array_merge( array( $table, $status ), $ids ) ) );
	}

	public function purge( int $before ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created_at < %d AND next_retry_at = 0', $this->table(), $before ) );
	}

	public function delete_all(): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', $this->table() ) );
	}

	/**
	 * @param array<string, mixed> $row Raw row.
	 * @return array<string, mixed>
	 */
	public static function hydrate( array $row ): array {
		$channels = json_decode( (string) ( $row['channels'] ?? '' ), true );
		return array(
			'id'            => (int) $row['id'],
			'blog_id'       => (int) $row['blog_id'],
			'type'          => (string) $row['type'],
			'severity'      => (int) $row['severity'],
			'title'         => (string) $row['title'],
			'body'          => (string) ( $row['body'] ?? '' ),
			'link'          => (string) $row['link'],
			'dedupe_key'    => (string) $row['dedupe_key'],
			'repeats'       => (int) $row['repeats'],
			'status'        => (string) $row['status'],
			'on_dashboard'  => (bool) (int) $row['on_dashboard'],
			'channels'      => is_array( $channels ) ? $channels : array(),
			'next_retry_at' => (int) $row['next_retry_at'],
			'created_at'    => (int) $row['created_at'],
			'last_seen_at'  => (int) $row['last_seen_at'],
		);
	}
}
