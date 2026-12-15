<?php
/**
 * Persistence for findings.
 *
 * One row per (file, rule). Re-detection updates the row. User decisions
 * (ignored / false positive) are tied to the file's SHA-256, so if the file
 * changes afterwards the finding reopens automatically.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Scanner;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class FindingRepository {

	public const STATUSES = array( 'open', 'ignored', 'false_positive', 'resolved', 'quarantined' );

	public function __construct( private Tables $tables ) {}

	private function table(): string {
		return $this->tables->name( Tables::FINDINGS );
	}

	/**
	 * Insert or refresh a finding.
	 *
	 * @param array{path: string, hash: string, size: int, mtime: int} $file File facts.
	 * @return string new|reopened|existing|suppressed
	 */
	public function upsert( Finding $f, array $file, int $scan_id ): string {
		global $wpdb;
		$now       = current_time( 'mysql', true );
		$path_hash = sha1( $file['path'] );
		$table     = $this->table();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$existing = $wpdb->get_row( $wpdb->prepare( 'SELECT id, status, file_hash FROM %i WHERE path_hash = %s AND rule_id = %s', $table, $path_hash, $f->rule_id ), ARRAY_A );

		$data = array(
			'path'           => $file['path'],
			'path_hash'      => $path_hash,
			'rule_id'        => $f->rule_id,
			'method'         => $f->method,
			'classification' => $f->classification,
			'severity'       => $f->severity,
			'confidence'     => $f->confidence,
			'title'          => mb_substr( $f->title, 0, 191 ),
			'description'    => $f->description,
			'recommendation' => $f->recommendation,
			'evidence'       => wp_json_encode( $f->evidence ),
			'file_hash'      => $file['hash'],
			'file_size'      => $file['size'],
			'file_mtime'     => $file['mtime'],
			'last_seen'      => $now,
			'last_scan_id'   => $scan_id,
		);

		if ( ! is_array( $existing ) ) {
			$data['status']     = 'open';
			$data['first_seen'] = $now;
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->insert( $table, $data );
			return 'new';
		}

		$result = 'existing';
		if ( in_array( $existing['status'], array( 'ignored', 'false_positive' ), true ) ) {
			if ( hash_equals( (string) $existing['file_hash'], $file['hash'] ) ) {
				$result = 'suppressed';
			} else {
				$data['status']            = 'open';
				$data['status_changed_by'] = 0;
				$data['status_changed_at'] = $now;
				$result                    = 'reopened';
			}
		} elseif ( in_array( $existing['status'], array( 'resolved', 'quarantined' ), true ) ) {
			$data['status']            = 'open';
			$data['status_changed_by'] = 0;
			$data['status_changed_at'] = $now;
			$result                    = 'reopened';
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->update( $table, $data, array( 'id' => (int) $existing['id'] ) );
		return $result;
	}

	/**
	 * Resolve open findings for files this scan analyzed but no longer flagged.
	 *
	 * @return int Rows resolved.
	 */
	public function resolve_not_seen( int $scan_id, string $items_table ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->query(
			$wpdb->prepare(
				"UPDATE %i f INNER JOIN %i i ON i.path_hash = f.path_hash AND i.scan_id = %d AND i.status = %d
				SET f.status = 'resolved', f.status_changed_by = 0, f.status_changed_at = %s
				WHERE f.status = 'open' AND f.last_scan_id <> %d AND f.method <> 'integrity'",
				$this->table(),
				$items_table,
				$scan_id,
				ScanRepository::ITEM_DONE,
				current_time( 'mysql', true ),
				$scan_id
			)
		);
	}

	/**
	 * Resolve open integrity findings for core paths the scan verified.
	 *
	 * @param list<string> $rule_ids Rules to consider.
	 * @param list<string> $still_present_hashes path_hashes that are still flagged.
	 */
	public function resolve_rules_except( array $rule_ids, array $still_present_hashes, int $scan_id ): int {
		global $wpdb;
		$open = $this->open_by_rules( $rule_ids );
		$keep = array_flip( $still_present_hashes );
		$n    = 0;
		foreach ( $open as $row ) {
			if ( isset( $keep[ $row['path_hash'] ] ) || (int) $row['last_scan_id'] === $scan_id ) {
				continue;
			}
			$this->set_status( (int) $row['id'], 'resolved', 0 );
			++$n;
		}
		return $n;
	}

	/**
	 * Resolve open findings whose file has disappeared (deleted or cleaned).
	 */
	public function resolve_missing_files(): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, path, rule_id FROM %i WHERE status IN ('open','ignored','false_positive') AND rule_id <> 'NSM-CORE-MISSING' LIMIT 2000", $this->table() ), ARRAY_A ) ?: array();
		$n    = 0;
		foreach ( $rows as $row ) {
			if ( ! file_exists( (string) $row['path'] ) ) {
				$this->set_status( (int) $row['id'], 'resolved', 0 );
				++$n;
			}
		}
		return $n;
	}

	/**
	 * @param list<string> $rule_ids Rules.
	 * @return list<array<string, mixed>>
	 */
	private function open_by_rules( array $rule_ids ): array {
		global $wpdb;
		if ( ! $rule_ids ) {
			return array();
		}
		$ph = implode( ',', array_fill( 0, count( $rule_ids ), '%s' ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Placeholder list from count().
		return $wpdb->get_results( $wpdb->prepare( "SELECT id, path_hash, last_scan_id FROM %i WHERE status = 'open' AND rule_id IN ({$ph})", array_merge( array( $this->table() ), $rule_ids ) ), ARRAY_A ) ?: array();
	}

	public function set_status( int $id, string $status, int $user_id ): bool {
		global $wpdb;
		if ( ! in_array( $status, self::STATUSES, true ) ) {
			return false;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$updated = $wpdb->update(
			$this->table(),
			array(
				'status'            => $status,
				'status_changed_by' => $user_id,
				'status_changed_at' => current_time( 'mysql', true ),
			),
			array( 'id' => $id )
		);
		return false !== $updated;
	}

	/**
	 * Set the status of every finding for a path that is in one of $from.
	 *
	 * @param list<string> $from Current statuses to change.
	 */
	public function set_status_for_path( string $path, array $from, string $status, int $user_id ): int {
		global $wpdb;
		if ( ! in_array( $status, self::STATUSES, true ) || ! $from ) {
			return 0;
		}
		$ph = implode( ',', array_fill( 0, count( $from ), '%s' ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Placeholder list from count().
		return (int) $wpdb->query( $wpdb->prepare( "UPDATE %i SET status = %s, status_changed_by = %d, status_changed_at = %s WHERE path_hash = %s AND status IN ({$ph})", array_merge( array( $this->table(), $status, $user_id, current_time( 'mysql', true ), sha1( $path ) ), $from ) ) );
	}

	/**
	 * Refresh the stored file hash (used when a user accepts the current file).
	 */
	public function set_file_hash( int $id, string $hash ): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->update( $this->table(), array( 'file_hash' => $hash ), array( 'id' => $id ) );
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
	 * @param array{status?: string, severity_min?: int, classification?: string, search?: string, before_id?: int, scan_id?: int} $filters Filters.
	 * @return array{items: list<array<string, mixed>>, has_more: bool}
	 */
	public function query( array $filters, int $limit = 50 ): array {
		global $wpdb;
		$limit   = max( 1, min( 200, $limit ) );
		$clauses = array();
		$args    = array( $this->table() );
		if ( ! empty( $filters['status'] ) ) {
			$clauses[] = 'status = %s';
			$args[]    = $filters['status'];
		}
		if ( ! empty( $filters['severity_min'] ) ) {
			$clauses[] = 'severity >= %d';
			$args[]    = (int) $filters['severity_min'];
		}
		if ( ! empty( $filters['classification'] ) ) {
			$clauses[] = 'classification = %s';
			$args[]    = $filters['classification'];
		}
		if ( ! empty( $filters['search'] ) ) {
			$like      = '%' . $wpdb->esc_like( $filters['search'] ) . '%';
			$clauses[] = '(path LIKE %s OR title LIKE %s OR rule_id LIKE %s)';
			array_push( $args, $like, $like, $like );
		}
		if ( ! empty( $filters['scan_id'] ) ) {
			$clauses[] = 'last_scan_id = %d';
			$args[]    = (int) $filters['scan_id'];
		}
		if ( ! empty( $filters['before_id'] ) ) {
			$clauses[] = 'id < %d';
			$args[]    = (int) $filters['before_id'];
		}
		$where  = $clauses ? 'WHERE ' . implode( ' AND ', $clauses ) : '';
		$args[] = $limit + 1;
		$sql    = 'SELECT id, path, rule_id, method, classification, severity, confidence, title, status, first_seen, last_seen, file_mtime FROM %i ' . $where . ' ORDER BY id DESC LIMIT %d';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Clauses are fixed strings; values are placeholders.
		$rows     = $wpdb->get_results( $wpdb->prepare( $sql, $args ), ARRAY_A ) ?: array();
		$has_more = count( $rows ) > $limit;
		return array(
			'items'    => array_map( array( self::class, 'hydrate' ), array_slice( $rows, 0, $limit ) ),
			'has_more' => $has_more,
		);
	}

	/**
	 * Counts of open findings by classification and severity.
	 *
	 * @return array{by_classification: array<string, int>, by_severity: array<string, int>, total: int}
	 */
	public function open_summary(): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT classification, severity, COUNT(*) AS c FROM %i WHERE status = 'open' GROUP BY classification, severity", $this->table() ), ARRAY_A ) ?: array();
		$cls  = array_fill_keys( Classification::all(), 0 );
		$sev  = array_fill_keys( array_values( Classification::severities() ), 0 );
		$tot  = 0;
		foreach ( $rows as $r ) {
			$c = (int) $r['c'];
			if ( isset( $cls[ $r['classification'] ] ) ) {
				$cls[ $r['classification'] ] += $c;
			}
			$sev[ Classification::severity_name( (int) $r['severity'] ) ] += $c;
			$tot += $c;
		}
		return array(
			'by_classification' => $cls,
			'by_severity'       => $sev,
			'total'             => $tot,
		);
	}

	public function count_for_scan( int $scan_id ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE last_scan_id = %d AND status = 'open'", $this->table(), $scan_id ) );
	}

	/**
	 * @param array<string, mixed> $row Row.
	 * @return array<string, mixed>
	 */
	private static function hydrate( array $row ): array {
		if ( array_key_exists( 'evidence', $row ) ) {
			$decoded         = is_string( $row['evidence'] ) ? json_decode( $row['evidence'], true ) : array();
			$row['evidence'] = is_array( $decoded ) ? $decoded : array();
		}
		foreach ( array( 'id', 'severity', 'confidence', 'file_mtime', 'file_size', 'last_scan_id', 'status_changed_by' ) as $int ) {
			if ( isset( $row[ $int ] ) ) {
				$row[ $int ] = (int) $row[ $int ];
			}
		}
		return $row;
	}
}
