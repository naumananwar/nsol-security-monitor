<?php
/**
 * Persistence for scan jobs and their work queue.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Scanner;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class ScanRepository {

	public const ITEM_PENDING    = 0;
	public const ITEM_PROCESSING = 1;
	public const ITEM_DONE       = 2;
	public const ITEM_SKIPPED    = 3;
	public const ITEM_ERROR      = 4;

	public const ACTIVE_STATUSES = array( 'queued', 'running', 'cancelling' );

	public function __construct( private Tables $tables ) {}

	private function scans(): string {
		return $this->tables->name( Tables::SCANS );
	}

	private function items(): string {
		return $this->tables->name( Tables::SCAN_ITEMS );
	}

	public function items_table(): string {
		return $this->items();
	}

	/**
	 * @param array<string, mixed> $options Options.
	 */
	public function create( string $type, array $options, string $triggered_by, int $user_id ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->insert(
			$this->scans(),
			array(
				'scan_type'    => $type,
				'status'       => 'queued',
				'phase'        => 'prepare',
				'options'      => wp_json_encode( $options ),
				'cursor_state' => null,
				'stats'        => wp_json_encode( array() ),
				'triggered_by' => $triggered_by,
				'user_id'      => $user_id,
				'created_at'   => current_time( 'mysql', true ),
			),
			array( '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%s' )
		);
		return (int) $wpdb->insert_id;
	}

	/**
	 * @return array<string, mixed>|null
	 */
	public function get( int $id ): ?array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d', $this->scans(), $id ), ARRAY_A );
		return is_array( $row ) ? self::hydrate( $row ) : null;
	}

	/**
	 * The currently active scan, if any.
	 *
	 * @return array<string, mixed>|null
	 */
	public function active(): ?array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM %i WHERE status IN ('queued','running','cancelling') ORDER BY id DESC LIMIT 1", $this->scans() ), ARRAY_A );
		return is_array( $row ) ? self::hydrate( $row ) : null;
	}

	/**
	 * @return array<string, mixed>|null Most recent finished (completed) scan.
	 */
	public function last_completed( ?string $type = null ): ?array {
		global $wpdb;
		if ( null === $type ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM %i WHERE status = 'completed' AND scan_type <> 'integrity' ORDER BY id DESC LIMIT 1", $this->scans() ), ARRAY_A );
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM %i WHERE status = 'completed' AND scan_type = %s ORDER BY id DESC LIMIT 1", $this->scans(), $type ), ARRAY_A );
		}
		return is_array( $row ) ? self::hydrate( $row ) : null;
	}

	/**
	 * @return list<array<string, mixed>>
	 */
	public function history( int $limit = 20, bool $integrity = false ): array {
		global $wpdb;
		$limit = max( 1, min( 100, $limit ) );
		if ( $integrity ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE scan_type = 'integrity' ORDER BY id DESC LIMIT %d", $this->scans(), $limit ), ARRAY_A ) ?: array();
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE scan_type <> 'integrity' ORDER BY id DESC LIMIT %d", $this->scans(), $limit ), ARRAY_A ) ?: array();
		}
		return array_map( array( self::class, 'hydrate' ), $rows );
	}

	/**
	 * @param array<string, mixed> $fields Columns to update (JSON columns accept arrays).
	 */
	public function update( int $id, array $fields ): void {
		global $wpdb;
		foreach ( array( 'options', 'cursor_state', 'stats' ) as $json ) {
			if ( array_key_exists( $json, $fields ) && is_array( $fields[ $json ] ) ) {
				$fields[ $json ] = wp_json_encode( $fields[ $json ] );
			}
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->update( $this->scans(), $fields, array( 'id' => $id ) );
	}

	/**
	 * Only update status when the row is still in an expected state (used for
	 * cancellation races between the UI and a running worker).
	 *
	 * @param list<string> $from Allowed current statuses.
	 */
	public function transition( int $id, array $from, string $to ): bool {
		global $wpdb;
		$placeholders = implode( ',', array_fill( 0, count( $from ), '%s' ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Placeholder list built from count().
		$updated = $wpdb->query( $wpdb->prepare( "UPDATE %i SET status = %s WHERE id = %d AND status IN ({$placeholders})", array_merge( array( $this->scans(), $to, $id ), $from ) ) );
		return 1 === $updated;
	}

	/**
	 * Bulk-insert discovered files.
	 *
	 * @param list<array{path: string, root: string, size: int, mtime: int, status?: int, note?: string}> $files Files.
	 */
	public function add_items( int $scan_id, array $files ): void {
		global $wpdb;
		if ( ! $files ) {
			return;
		}
		$groups = array();
		$values = array( $this->items() );
		foreach ( $files as $f ) {
			$groups[] = '(%d,%s,%s,%s,%d,%d,%d,%s)';
			array_push( $values, $scan_id, $f['path'], sha1( $f['path'] ), $f['root'], $f['size'], $f['mtime'], $f['status'] ?? self::ITEM_PENDING, $f['note'] ?? '' );
		}
		$sql = 'INSERT INTO %i (scan_id,path,path_hash,root,file_size,file_mtime,status,note) VALUES ' . implode( ',', $groups );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Fixed placeholder groups.
		$wpdb->query( $wpdb->prepare( $sql, $values ) );
	}

	/**
	 * Next batch of pending items, marked as processing.
	 *
	 * @return list<array<string, mixed>>
	 */
	public function claim_items( int $scan_id, int $limit ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results(
			$wpdb->prepare( 'SELECT id, path, root, file_size, file_mtime, attempts FROM %i WHERE scan_id = %d AND status IN (%d,%d) ORDER BY id LIMIT %d', $this->items(), $scan_id, self::ITEM_PENDING, self::ITEM_PROCESSING, $limit ),
			ARRAY_A
		) ?: array();
		return $rows;
	}

	public function mark_processing( int $item_id ): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( 'UPDATE %i SET status = %d, attempts = attempts + 1 WHERE id = %d', $this->items(), self::ITEM_PROCESSING, $item_id ) );
	}

	public function finish_item( int $item_id, int $status, string $note = '' ): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( 'UPDATE %i SET status = %d, note = %s WHERE id = %d', $this->items(), $status, substr( $note, 0, 64 ), $item_id ) );
	}

	/**
	 * @return array<int, int> status => count
	 */
	public function item_counts( int $scan_id ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT status, COUNT(*) AS c FROM %i WHERE scan_id = %d GROUP BY status', $this->items(), $scan_id ), ARRAY_A ) ?: array();
		$out  = array_fill_keys( array( self::ITEM_PENDING, self::ITEM_PROCESSING, self::ITEM_DONE, self::ITEM_SKIPPED, self::ITEM_ERROR ), 0 );
		foreach ( $rows as $r ) {
			$out[ (int) $r['status'] ] = (int) $r['c'];
		}
		return $out;
	}

	/**
	 * Skipped / errored items grouped by reason, plus a sample of paths.
	 *
	 * @return array{reasons: array<string, int>, sample: list<array{path: string, note: string}>}
	 */
	public function skipped_summary( int $scan_id, int $sample = 50 ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$reasons = $wpdb->get_results( $wpdb->prepare( 'SELECT note, COUNT(*) AS c FROM %i WHERE scan_id = %d AND status IN (%d,%d) GROUP BY note', $this->items(), $scan_id, self::ITEM_SKIPPED, self::ITEM_ERROR ), ARRAY_A ) ?: array();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT path, note FROM %i WHERE scan_id = %d AND status IN (%d,%d) ORDER BY id LIMIT %d', $this->items(), $scan_id, self::ITEM_SKIPPED, self::ITEM_ERROR, $sample ), ARRAY_A ) ?: array();
		$out  = array();
		foreach ( $reasons as $r ) {
			$out[ (string) $r['note'] ] = (int) $r['c'];
		}
		return array(
			'reasons' => $out,
			'sample'  => array_map(
				static fn( array $r ) => array(
					'path' => (string) $r['path'],
					'note' => (string) $r['note'],
				),
				$rows
			),
		);
	}

	public function delete_items( int $scan_id ): void {
		global $wpdb;
		do {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$deleted = (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE scan_id = %d LIMIT 5000', $this->items(), $scan_id ) );
		} while ( 5000 === $deleted );
	}

	/**
	 * Delete scan history older than a cutoff, keeping at least $keep rows.
	 */
	public function prune( string $cutoff, int $keep = 20 ): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$min_keep = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i ORDER BY id DESC LIMIT 1 OFFSET %d', $this->scans(), max( 0, $keep - 1 ) ) );
		if ( $min_keep > 0 ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE id < %d AND created_at < %s AND status NOT IN ('queued','running','cancelling')", $this->scans(), $min_keep, $cutoff ) );
		}
	}

	/**
	 * @param array<string, mixed> $row Raw row.
	 * @return array<string, mixed>
	 */
	private static function hydrate( array $row ): array {
		foreach ( array( 'options', 'cursor_state', 'stats' ) as $json ) {
			$decoded      = is_string( $row[ $json ] ) && '' !== $row[ $json ] ? json_decode( $row[ $json ], true ) : array();
			$row[ $json ] = is_array( $decoded ) ? $decoded : array();
		}
		foreach ( array( 'id', 'files_total', 'files_scanned', 'files_skipped', 'findings_count', 'attempts', 'user_id' ) as $int ) {
			$row[ $int ] = (int) $row[ $int ];
		}
		return $row;
	}
}
