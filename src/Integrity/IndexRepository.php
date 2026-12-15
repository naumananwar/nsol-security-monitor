<?php
/**
 * Persistence for the file baseline index.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Integrity;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class IndexRepository {

	public const STATE_OK       = 'ok';
	public const STATE_ADDED    = 'added';
	public const STATE_MODIFIED = 'modified';
	public const STATE_DELETED  = 'deleted';

	private const INT_FIELDS = array( 'base_size', 'base_perms', 'base_mtime', 'trusted_by', 'cur_size', 'cur_perms', 'cur_mtime', 'cur_ctime', 'cur_inode', 'hashed_at', 'seen_check', 'open_change', 'change_count' );

	public function __construct( private Tables $tables ) {}

	public function table(): string {
		return $this->tables->name( Tables::FILE_INDEX );
	}

	public static function hash_path( string $path ): string {
		return sha1( $path );
	}

	/**
	 * @param list<string> $path_hashes Path hashes.
	 * @return array<string, array<string, mixed>> path_hash => row
	 */
	public function get_many( array $path_hashes ): array {
		global $wpdb;
		if ( ! $path_hashes ) {
			return array();
		}
		$placeholders = implode( ',', array_fill( 0, count( $path_hashes ), '%s' ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Placeholders built above.
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE path_hash IN ({$placeholders})", $this->table(), ...$path_hashes ), ARRAY_A ) ?: array();
		$out  = array();
		foreach ( $rows as $row ) {
			$out[ (string) $row['path_hash'] ] = self::hydrate( $row );
		}
		return $out;
	}

	/**
	 * @return array<string, mixed>|null
	 */
	public function get( string $path_hash ): ?array {
		return $this->get_many( array( $path_hash ) )[ $path_hash ] ?? null;
	}

	/**
	 * Insert several rows at once.
	 *
	 * @param list<array<string, mixed>> $rows Rows (all with the same keys).
	 */
	public function insert_many( array $rows ): void {
		global $wpdb;
		if ( ! $rows ) {
			return;
		}
		$columns = array_keys( $rows[0] );
		$values  = array();
		$args    = array_merge( array( $this->table() ), $columns );
		foreach ( $rows as $row ) {
			$ph = array();
			foreach ( $columns as $col ) {
				$v = $row[ $col ];
				if ( null === $v ) {
					$ph[] = 'NULL';
					continue;
				}
				$ph[]   = is_int( $v ) ? '%d' : '%s';
				$args[] = $v;
			}
			$values[] = '(' . implode( ',', $ph ) . ')';
		}
		$query = 'REPLACE INTO %i (' . implode( ',', array_fill( 0, count( $columns ), '%i' ) ) . ') VALUES ' . implode( ',', $values );
		// REPLACE: a row may exist from an interrupted earlier pass. Table and column names use %i, values use %d/%s.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Placeholders built above.
		$wpdb->query( $wpdb->prepare( $query, ...$args ) );
	}

	/**
	 * @param array<string, mixed> $fields Columns.
	 */
	public function update( string $path_hash, array $fields ): void {
		global $wpdb;
		if ( ! $fields ) {
			return;
		}
		$formats = array();
		foreach ( $fields as $k => $v ) {
			$formats[] = is_int( $v ) ? '%d' : '%s';
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update( $this->table(), $fields, array( 'path_hash' => $path_hash ), $formats, array( '%s' ) );
	}

	/**
	 * Mark rows as seen by a check.
	 *
	 * @param list<string> $path_hashes Path hashes.
	 */
	public function mark_seen( array $path_hashes, int $check_id ): void {
		global $wpdb;
		foreach ( array_chunk( $path_hashes, 500 ) as $chunk ) {
			$placeholders = implode( ',', array_fill( 0, count( $chunk ), '%s' ) );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Placeholders built above.
			$wpdb->query( $wpdb->prepare( "UPDATE %i SET seen_check = %d WHERE path_hash IN ({$placeholders})", $this->table(), $check_id, ...$chunk ) );
		}
	}

	/**
	 * Rows a check has not seen (candidates for deletion), excluding rows
	 * already known as deleted.
	 *
	 * @return list<array<string, mixed>>
	 */
	public function unseen( int $check_id, int $limit = 500, string $after = '' ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE seen_check <> %d AND state <> 'deleted' AND path_hash > %s ORDER BY path_hash LIMIT %d", $this->table(), $check_id, $after, $limit ), ARRAY_A ) ?: array();
		return array_map( array( self::class, 'hydrate' ), $rows );
	}

	public function delete( string $path_hash ): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->delete( $this->table(), array( 'path_hash' => $path_hash ), array( '%s' ) );
	}

	public function count(): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $this->table() ) );
	}

	/**
	 * @return array<string, int> area => files
	 */
	public function count_by_area(): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT area, COUNT(*) AS n FROM %i WHERE state <> 'deleted' GROUP BY area", $this->table() ), ARRAY_A ) ?: array();
		$out  = array();
		foreach ( $rows as $r ) {
			$out[ (string) $r['area'] ] = (int) $r['n'];
		}
		return $out;
	}

	/**
	 * Baseline files that differ from their official reference.
	 *
	 * @return array{count: int, sample: list<string>}
	 */
	public function reference_mismatches( int $sample = 20 ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$count = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE ref_state IN ('mismatch','unlisted') AND state = 'ok'", $this->table() ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$paths = $wpdb->get_col( $wpdb->prepare( "SELECT path FROM %i WHERE ref_state IN ('mismatch','unlisted') AND state = 'ok' ORDER BY path LIMIT %d", $this->table(), $sample ) ) ?: array();
		return array(
			'count'  => $count,
			'sample' => array_map( 'strval', $paths ),
		);
	}

	/**
	 * Files changed most often recently.
	 *
	 * @return list<array{path: string, changes: int, last: string}>
	 */
	public function hotspots( int $limit = 10 ): array {
		global $wpdb;
		$since = gmdate( 'Y-m-d H:i:s', time() - RiskAssessor::REPEAT_WINDOW_DAYS * DAY_IN_SECONDS );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT path, change_count, last_change_at FROM %i WHERE change_count >= 2 AND last_change_at >= %s ORDER BY change_count DESC, last_change_at DESC LIMIT %d', $this->table(), $since, $limit ), ARRAY_A ) ?: array();
		return array_map(
			static fn( $r ) => array(
				'path'    => (string) $r['path'],
				'changes' => (int) $r['change_count'],
				'last'    => (string) $r['last_change_at'],
			),
			$rows
		);
	}

	public function truncate(): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', $this->table() ) );
	}

	/**
	 * @param array<string, mixed> $row Raw row.
	 * @return array<string, mixed>
	 */
	private static function hydrate( array $row ): array {
		foreach ( self::INT_FIELDS as $f ) {
			if ( isset( $row[ $f ] ) ) {
				$row[ $f ] = (int) $row[ $f ];
			}
		}
		return $row;
	}
}
