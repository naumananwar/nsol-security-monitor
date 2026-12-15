<?php
/**
 * Persistence for detected file changes (the change history).
 *
 * Status meanings:
 *  - open: needs review.
 *  - investigating: an administrator is looking into it (still unresolved).
 *  - trusted: accepted, manually or because it was verified; the baseline
 *    now holds the new state.
 *  - reverted: the file returned to its baseline state by itself.
 *  - superseded: the file changed again; a newer record replaces this one.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Integrity;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class ChangeRepository {

	public const OPEN          = 'open';
	public const INVESTIGATING = 'investigating';
	public const TRUSTED       = 'trusted';
	public const REVERTED      = 'reverted';
	public const SUPERSEDED    = 'superseded';

	public const STATUSES   = array( self::OPEN, self::INVESTIGATING, self::TRUSTED, self::REVERTED, self::SUPERSEDED );
	public const UNRESOLVED = array( self::OPEN, self::INVESTIGATING );

	public const TYPES = array( 'added', 'modified', 'deleted', 'perms' );

	private const INT_FIELDS = array( 'id', 'risk', 'auto', 'check_id', 'status_by' );

	public function __construct( private Tables $tables ) {}

	public function table(): string {
		return $this->tables->name( Tables::FILE_CHANGES );
	}

	/**
	 * @param array<string, mixed> $data Columns.
	 */
	public function insert( array $data ): int {
		global $wpdb;
		if ( isset( $data['reasons'] ) && is_array( $data['reasons'] ) ) {
			$data['reasons'] = wp_json_encode( array_values( $data['reasons'] ) );
		}
		$now                  = current_time( 'mysql', true );
		$data['detected_at']  = $data['detected_at'] ?? $now;
		$data['last_seen_at'] = $data['last_seen_at'] ?? $now;
		$formats              = array();
		foreach ( $data as $v ) {
			$formats[] = is_int( $v ) ? '%d' : '%s';
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->insert( $this->table(), $data, $formats );
		return (int) $wpdb->insert_id;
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
	 * @param array<string, mixed> $fields Columns.
	 */
	public function update( int $id, array $fields ): void {
		global $wpdb;
		$formats = array();
		foreach ( $fields as $v ) {
			$formats[] = is_int( $v ) ? '%d' : '%s';
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update( $this->table(), $fields, array( 'id' => $id ), $formats, array( '%d' ) );
	}

	/**
	 * Close a change if it is still unresolved.
	 */
	public function close( int $id, string $status, int $user_id = 0, string $note = '', bool $auto = true ): bool {
		global $wpdb;
		$sql = $wpdb->prepare(
			"UPDATE %i SET status = %s, status_by = %d, status_at = %s, note = %s, auto = %d WHERE id = %d AND status IN ('open','investigating')",
			$this->table(),
			$status,
			$user_id,
			current_time( 'mysql', true ),
			mb_substr( $note, 0, 255 ),
			$auto ? 1 : 0,
			$id
		);
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared -- Prepared above.
		return 1 === (int) $wpdb->query( $sql );
	}

	public function touch( int $id ): void {
		$this->update( $id, array( 'last_seen_at' => current_time( 'mysql', true ) ) );
	}

	/**
	 * Number of changes recorded for a path within the repeat window.
	 */
	public function recent_count( string $path_hash ): int {
		global $wpdb;
		$since = gmdate( 'Y-m-d H:i:s', time() - RiskAssessor::REPEAT_WINDOW_DAYS * DAY_IN_SECONDS );
		// Every recorded change counts, including superseded ones; verified updates accepted automatically do not.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE path_hash = %s AND detected_at >= %s AND NOT (status = 'trusted' AND auto = 1)", $this->table(), $path_hash, $since ) );
	}

	/**
	 * Filtered list, newest first, keyset-paginated by id.
	 *
	 * @param array<string, mixed> $f Filters: status (string or 'unresolved'), risk_min, area, change_type, search, event_id, check_id, path_hash, before_id.
	 * @return array{items: list<array<string, mixed>>, has_more: bool}
	 */
	public function query( array $f, int $per_page = 50 ): array {
		global $wpdb;
		$where = array( '1=1' );
		$args  = array( $this->table() );

		$status = (string) ( $f['status'] ?? '' );
		if ( 'unresolved' === $status ) {
			$where[] = "status IN ('open','investigating')";
		} elseif ( in_array( $status, self::STATUSES, true ) ) {
			$where[] = 'status = %s';
			$args[]  = $status;
		}
		if ( ! empty( $f['risk_min'] ) ) {
			$where[] = 'risk >= %d';
			$args[]  = (int) $f['risk_min'];
		}
		foreach ( array( 'area', 'change_type', 'event_id', 'path_hash' ) as $col ) {
			if ( ! empty( $f[ $col ] ) ) {
				$where[] = "{$col} = %s";
				$args[]  = (string) $f[ $col ];
			}
		}
		if ( ! empty( $f['check_id'] ) ) {
			$where[] = 'check_id = %d';
			$args[]  = (int) $f['check_id'];
		}
		if ( ! empty( $f['search'] ) ) {
			$where[] = 'path LIKE %s';
			$args[]  = '%' . $wpdb->esc_like( (string) $f['search'] ) . '%';
		}
		if ( ! empty( $f['before_id'] ) ) {
			$where[] = 'id < %d';
			$args[]  = (int) $f['before_id'];
		}
		$args[] = $per_page + 1;
		$sql    = 'SELECT * FROM %i WHERE ' . implode( ' AND ', $where ) . ' ORDER BY id DESC LIMIT %d';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Built from fixed fragments with placeholders.
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, ...$args ), ARRAY_A ) ?: array();
		$more = count( $rows ) > $per_page;
		return array(
			'items'    => array_map( array( self::class, 'hydrate' ), array_slice( $rows, 0, $per_page ) ),
			'has_more' => $more,
		);
	}

	/**
	 * Ids of unresolved changes, optionally limited to one update event.
	 *
	 * @return list<int>
	 */
	public function unresolved_ids( string $event_id = '', int $limit = 1000 ): array {
		global $wpdb;
		if ( '' !== $event_id ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$ids = $wpdb->get_col( $wpdb->prepare( "SELECT id FROM %i WHERE status IN ('open','investigating') AND event_id = %s ORDER BY id LIMIT %d", $this->table(), $event_id, $limit ) );
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$ids = $wpdb->get_col( $wpdb->prepare( "SELECT id FROM %i WHERE status IN ('open','investigating') ORDER BY id LIMIT %d", $this->table(), $limit ) );
		}
		return array_map( 'intval', $ids ?: array() );
	}

	/**
	 * Unresolved changes by risk level.
	 *
	 * @return array{total: int, by_risk: array<string, int>}
	 */
	public function unresolved_summary(): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT risk, COUNT(*) AS n FROM %i WHERE status IN ('open','investigating') GROUP BY risk", $this->table() ), ARRAY_A ) ?: array();
		$by   = array_fill_keys( array_values( RiskAssessor::levels() ), 0 );
		$sum  = 0;
		foreach ( $rows as $r ) {
			$by[ RiskAssessor::level_name( (int) $r['risk'] ) ] = (int) $r['n'];
			$sum += (int) $r['n'];
		}
		return array(
			'total'   => $sum,
			'by_risk' => $by,
		);
	}

	/**
	 * Unresolved changes grouped by update event.
	 *
	 * @return list<array{event_id: string, event_label: string, count: int, max_risk: int}>
	 */
	public function unresolved_by_event( int $limit = 20 ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT event_id, MAX(event_label) AS event_label, COUNT(*) AS n, MAX(risk) AS max_risk FROM %i WHERE status IN ('open','investigating') AND event_id <> '' GROUP BY event_id ORDER BY MAX(id) DESC LIMIT %d", $this->table(), $limit ), ARRAY_A ) ?: array();
		return array_map(
			static fn( $r ) => array(
				'event_id'    => (string) $r['event_id'],
				'event_label' => (string) $r['event_label'],
				'count'       => (int) $r['n'],
				'max_risk'    => (int) $r['max_risk'],
			),
			$rows
		);
	}

	/**
	 * Count of changes found by one check, by status group.
	 *
	 * @return array{unresolved: int, trusted: int}
	 */
	public function count_for_check( int $check_id ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT status, COUNT(*) AS n FROM %i WHERE check_id = %d GROUP BY status', $this->table(), $check_id ), ARRAY_A ) ?: array();
		$out  = array(
			'unresolved' => 0,
			'trusted'    => 0,
		);
		foreach ( $rows as $r ) {
			if ( in_array( $r['status'], self::UNRESOLVED, true ) ) {
				$out['unresolved'] += (int) $r['n'];
			} elseif ( self::TRUSTED === $r['status'] ) {
				$out['trusted'] += (int) $r['n'];
			}
		}
		return $out;
	}

	/**
	 * Delete closed changes older than the cutoff.
	 */
	public function prune( string $before_mysql ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE status IN ('trusted','reverted','superseded') AND detected_at < %s", $this->table(), $before_mysql ) );
	}

	/**
	 * @param array<string, mixed> $row Raw row.
	 * @return array<string, mixed>
	 */
	public static function hydrate( array $row ): array {
		foreach ( self::INT_FIELDS as $f ) {
			if ( isset( $row[ $f ] ) ) {
				$row[ $f ] = (int) $row[ $f ];
			}
		}
		foreach ( array( 'old_size', 'new_size', 'old_perms', 'new_perms', 'old_mtime', 'new_mtime' ) as $f ) {
			if ( array_key_exists( $f, $row ) ) {
				$row[ $f ] = null === $row[ $f ] ? null : (int) $row[ $f ];
			}
		}
		$reasons        = isset( $row['reasons'] ) && is_string( $row['reasons'] ) ? json_decode( $row['reasons'], true ) : array();
		$row['reasons'] = is_array( $reasons ) ? array_values( array_map( 'strval', $reasons ) ) : array();
		return $row;
	}
}
