<?php
/**
 * Persistence for quarantine records and the recovery history.
 *
 * Statuses:
 *   pending     - the vault copy exists, the original was not removed yet;
 *   quarantined - the original was removed and the vault copy verified;
 *   restoring   - a restore was started and not yet confirmed;
 *   restored    - the file was put back (the vault copy is kept until deleted);
 *   deleted     - the vault copy was permanently deleted (metadata kept);
 *   cancelled   - an interrupted quarantine was rolled back (original kept).
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Quarantine;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class QuarantineRepository {

	public const STATUSES = array( 'pending', 'quarantined', 'restoring', 'restored', 'deleted', 'cancelled' );

	public function __construct( private Tables $tables ) {}

	private function table(): string {
		return $this->tables->name( Tables::QUARANTINE );
	}

	private function log_table(): string {
		return $this->tables->name( Tables::RECOVERY_LOG );
	}

	/**
	 * @param array<string, mixed> $data Columns.
	 */
	public function insert( array $data ): int {
		global $wpdb;
		$now                = time();
		$data['created_at'] = $data['created_at'] ?? $now;
		$data['updated_at'] = $now;
		if ( isset( $data['evidence'] ) && is_array( $data['evidence'] ) ) {
			$data['evidence'] = (string) wp_json_encode( $data['evidence'] );
		}
		$data['evidence'] = $data['evidence'] ?? '{}';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$ok = $wpdb->insert( $this->table(), $data );
		return false === $ok ? 0 : (int) $wpdb->insert_id;
	}

	/**
	 * @param array<string, mixed> $data Columns.
	 */
	public function update( int $id, array $data ): bool {
		global $wpdb;
		$data['updated_at'] = time();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		return false !== $wpdb->update( $this->table(), $data, array( 'id' => $id ) );
	}

	/**
	 * Change status only if the row still has the expected status, so two
	 * concurrent requests cannot both restore or delete the same item.
	 *
	 * @param array<string, mixed> $extra Extra columns.
	 */
	public function transition( int $id, string $from, string $to, array $extra = array() ): bool {
		global $wpdb;
		$data               = $extra;
		$data['status']     = $to;
		$data['updated_at'] = time();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$n = $wpdb->update(
			$this->table(),
			$data,
			array(
				'id'     => $id,
				'status' => $from,
			)
		);
		return 1 === $n;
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
	 * Find by the short code shown to users (first 8 hex characters of the UUID).
	 *
	 * @return array<string, mixed>|null
	 */
	public function get_by_code( string $code ): ?array {
		global $wpdb;
		$code = strtolower( preg_replace( '/^Q-?/i', '', trim( $code ) ) ?? '' );
		if ( ctype_digit( $code ) ) {
			return $this->get( (int) $code );
		}
		if ( ! preg_match( '/^[0-9a-f]{8}$/', $code ) ) {
			return null;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE uuid LIKE %s LIMIT 2', $this->table(), $wpdb->esc_like( $code ) . '%' ), ARRAY_A ) ?: array();
		return 1 === count( $rows ) ? self::hydrate( $rows[0] ) : null;
	}

	/**
	 * @return array<string, mixed>|null
	 */
	public function get_by_vault_file( string $file ): ?array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE vault_file = %s', $this->table(), $file ), ARRAY_A );
		return is_array( $row ) ? self::hydrate( $row ) : null;
	}

	/**
	 * Active (quarantined) record for a path, if any.
	 *
	 * @return array<string, mixed>|null
	 */
	public function active_for_path( string $path ): ?array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM %i WHERE path_hash = %s AND status IN ('pending','quarantined','restoring') ORDER BY id DESC LIMIT 1", $this->table(), sha1( $path ) ), ARRAY_A );
		return is_array( $row ) ? self::hydrate( $row ) : null;
	}

	/**
	 * @param array{status?: string, search?: string, before_id?: int} $filters Filters.
	 * @return array{items: list<array<string, mixed>>, has_more: bool}
	 */
	public function query( array $filters, int $limit = 50 ): array {
		global $wpdb;
		$limit   = max( 1, min( 200, $limit ) );
		$clauses = array( "status NOT IN ('cancelled')" );
		$args    = array( $this->table() );
		if ( ! empty( $filters['status'] ) ) {
			if ( 'quarantined' === $filters['status'] ) {
				$clauses[] = "status IN ('pending','quarantined','restoring')";
			} else {
				$clauses[] = 'status = %s';
				$args[]    = $filters['status'];
			}
		}
		if ( ! empty( $filters['search'] ) ) {
			$clauses[] = 'original_path LIKE %s';
			$args[]    = '%' . $wpdb->esc_like( $filters['search'] ) . '%';
		}
		if ( ! empty( $filters['before_id'] ) ) {
			$clauses[] = 'id < %d';
			$args[]    = (int) $filters['before_id'];
		}
		$args[] = $limit + 1;
		$sql    = 'SELECT * FROM %i WHERE ' . implode( ' AND ', $clauses ) . ' ORDER BY id DESC LIMIT %d';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Clauses are fixed strings; values are placeholders.
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, $args ), ARRAY_A ) ?: array();
		return array(
			'items'    => array_map( array( self::class, 'hydrate' ), array_slice( $rows, 0, $limit ) ),
			'has_more' => count( $rows ) > $limit,
		);
	}

	/**
	 * Rows left in an intermediate state by an interrupted request.
	 *
	 * @return list<array<string, mixed>>
	 */
	public function interrupted( int $older_than ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE status IN ('pending','restoring') AND updated_at < %d LIMIT 100", $this->table(), $older_than ), ARRAY_A ) ?: array();
		return array_map( array( self::class, 'hydrate' ), $rows );
	}

	/**
	 * @return array{quarantined: int, restored: int, deleted: int, bytes: int, last: int}
	 */
	public function counts(): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT status, COUNT(*) AS c, SUM(original_size) AS b, MAX(created_at) AS t FROM %i GROUP BY status', $this->table() ), ARRAY_A ) ?: array();
		$out  = array(
			'quarantined' => 0,
			'restored'    => 0,
			'deleted'     => 0,
			'bytes'       => 0,
			'last'        => 0,
		);
		foreach ( $rows as $r ) {
			$status = (string) $r['status'];
			if ( in_array( $status, array( 'pending', 'quarantined', 'restoring' ), true ) ) {
				$out['quarantined'] += (int) $r['c'];
				$out['bytes']       += (int) $r['b'];
				$out['last']         = max( $out['last'], (int) $r['t'] );
			} elseif ( isset( $out[ $status ] ) ) {
				$out[ $status ] += (int) $r['c'];
			}
		}
		return $out;
	}

	/**
	 * Vault file names referenced by any row (for re-indexing).
	 *
	 * @return array<string, true>
	 */
	public function known_vault_files(): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$files = $wpdb->get_col( $wpdb->prepare( "SELECT vault_file FROM %i WHERE vault_file <> ''", $this->table() ) ) ?: array();
		return array_fill_keys( array_map( 'strval', $files ), true );
	}

	/**
	 * @param array<string, mixed> $details Extra structured details.
	 */
	public function log( int $quarantine_id, string $action, string $result, string $path, string $message, array $details = array(), int $user_id = 0, string $via = '' ): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->insert(
			$this->log_table(),
			array(
				'quarantine_id' => $quarantine_id,
				'action'        => $action,
				'result'        => $result,
				'path'          => $path,
				'message'       => $message,
				'details'       => (string) wp_json_encode( $details ),
				'user_id'       => $user_id,
				'via'           => '' !== $via ? $via : self::via(),
				'created_at'    => time(),
			)
		);
	}

	/**
	 * @param array{quarantine_id?: int, before_id?: int} $filters Filters.
	 * @return array{items: list<array<string, mixed>>, has_more: bool}
	 */
	public function history( array $filters, int $limit = 50 ): array {
		global $wpdb;
		$limit   = max( 1, min( 200, $limit ) );
		$clauses = array( '1=1' );
		$args    = array( $this->log_table() );
		if ( ! empty( $filters['quarantine_id'] ) ) {
			$clauses[] = 'quarantine_id = %d';
			$args[]    = (int) $filters['quarantine_id'];
		}
		if ( ! empty( $filters['before_id'] ) ) {
			$clauses[] = 'id < %d';
			$args[]    = (int) $filters['before_id'];
		}
		$args[] = $limit + 1;
		$sql    = 'SELECT * FROM %i WHERE ' . implode( ' AND ', $clauses ) . ' ORDER BY id DESC LIMIT %d';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Clauses are fixed strings; values are placeholders.
		$rows  = $wpdb->get_results( $wpdb->prepare( $sql, $args ), ARRAY_A ) ?: array();
		$items = array();
		foreach ( array_slice( $rows, 0, $limit ) as $row ) {
			$details        = json_decode( (string) $row['details'], true );
			$row['details'] = is_array( $details ) ? $details : array();
			foreach ( array( 'id', 'quarantine_id', 'user_id', 'created_at' ) as $int ) {
				$row[ $int ] = (int) $row[ $int ];
			}
			$items[] = $row;
		}
		return array(
			'items'    => $items,
			'has_more' => count( $rows ) > $limit,
		);
	}

	/**
	 * Delete recovery history older than the cutoff (records stay).
	 */
	public function prune_history( int $before ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created_at < %d LIMIT 1000', $this->log_table(), $before ) );
	}

	private static function via(): string {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return 'cli';
		}
		if ( wp_doing_cron() ) {
			return 'cron';
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return 'admin';
		}
		return 'system';
	}

	/**
	 * @param array<string, mixed> $row Row.
	 * @return array<string, mixed>
	 */
	public static function hydrate( array $row ): array {
		if ( array_key_exists( 'evidence', $row ) ) {
			$decoded         = is_string( $row['evidence'] ) ? json_decode( $row['evidence'], true ) : array();
			$row['evidence'] = is_array( $decoded ) ? $decoded : array();
		}
		foreach ( array( 'id', 'original_size', 'original_perms', 'original_mtime', 'finding_id', 'severity', 'created_by', 'created_at', 'updated_at', 'restored_by', 'restored_at', 'deleted_by', 'deleted_at' ) as $int ) {
			if ( isset( $row[ $int ] ) ) {
				$row[ $int ] = (int) $row[ $int ];
			}
		}
		return $row;
	}
}
