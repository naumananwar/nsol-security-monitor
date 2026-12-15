<?php
/**
 * IP lockouts: automatic (brute force) and manual blocks, with history.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Login;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class LockoutRepository {

	/** Ended lockouts are kept this long for the history. */
	public const RETENTION = 30 * DAY_IN_SECONDS;

	public function __construct( private Tables $tables ) {}

	private function table(): string {
		return $this->tables->name( Tables::LOCKOUTS );
	}

	/**
	 * @return array<string, mixed>|null
	 */
	public function active( string $ip_key, ?int $now = null ): ?array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE ip_key = %s AND released_at = 0 AND expires_at > %d ORDER BY expires_at DESC LIMIT 1', $this->table(), $ip_key, $now ?? time() ), ARRAY_A );
		return is_array( $row ) ? self::hydrate( $row ) : null;
	}

	/**
	 * When the latest lockout of an address ended (or 0). Failures before
	 * that moment do not count again, so one failure after a lockout expires
	 * does not immediately lock the address again.
	 */
	public function last_end( string $ip_key ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(CASE WHEN released_at > 0 AND released_at < expires_at THEN released_at ELSE expires_at END) FROM %i WHERE ip_key = %s', $this->table(), $ip_key ) );
	}

	public function count_recent( string $ip_key, int $since ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE ip_key = %s AND created_at >= %d AND reason = 'brute_force'", $this->table(), $ip_key, $since ) );
	}

	/**
	 * @param array<string, mixed> $data Columns.
	 */
	public function insert( array $data ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->insert( $this->table(), $data );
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

	public function add_blocked( int $id ): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( 'UPDATE %i SET blocked = blocked + 1 WHERE id = %d', $this->table(), $id ) );
	}

	public function release( int $id, int $user_id, ?int $now = null ): bool {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (bool) $wpdb->query( $wpdb->prepare( 'UPDATE %i SET released_at = %d, released_by = %d WHERE id = %d AND released_at = 0 AND expires_at > %d', $this->table(), $now ?? time(), $user_id, $id, $now ?? time() ) );
	}

	/**
	 * Release every active lockout.
	 */
	public function release_all( int $user_id ): int {
		global $wpdb;
		$now = time();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->query( $wpdb->prepare( 'UPDATE %i SET released_at = %d, released_by = %d WHERE released_at = 0 AND expires_at > %d', $this->table(), $now, $user_id, $now ) );
	}

	/**
	 * @return list<array<string, mixed>>
	 */
	public function list_active( int $limit = 200 ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE released_at = 0 AND expires_at > %d ORDER BY expires_at DESC LIMIT %d', $this->table(), time(), $limit ), ARRAY_A ) ?: array();
		return array_map( array( self::class, 'hydrate' ), $rows );
	}

	/**
	 * @return list<array<string, mixed>>
	 */
	public function history( int $limit = 50, int $before_id = 0 ): array {
		global $wpdb;
		$before_id = $before_id > 0 ? $before_id : PHP_INT_MAX;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE id < %d ORDER BY id DESC LIMIT %d', $this->table(), $before_id, $limit ), ARRAY_A ) ?: array();
		return array_map( array( self::class, 'hydrate' ), $rows );
	}

	public function count_active(): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE released_at = 0 AND expires_at > %d', $this->table(), time() ) );
	}

	/**
	 * @return array{lockouts: int, blocked: int}
	 */
	public function summary( int $since ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT COUNT(*) AS n, COALESCE(SUM(blocked), 0) AS b FROM %i WHERE created_at >= %d', $this->table(), $since ), ARRAY_A );
		return array(
			'lockouts' => (int) ( $row['n'] ?? 0 ),
			'blocked'  => (int) ( $row['b'] ?? 0 ),
		);
	}

	public function purge(): int {
		global $wpdb;
		$cutoff = time() - self::RETENTION;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE expires_at < %d OR (released_at > 0 AND released_at < %d)', $this->table(), $cutoff, $cutoff ) );
	}

	public function truncate(): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( 'TRUNCATE TABLE %i', $this->table() ) );
	}

	/**
	 * @param array<string, mixed> $row Raw row.
	 * @return array<string, mixed>
	 */
	public static function hydrate( array $row ): array {
		foreach ( array( 'id', 'level', 'attempts', 'usernames', 'blocked', 'created_by', 'created_at', 'expires_at', 'released_at', 'released_by' ) as $k ) {
			$row[ $k ] = (int) ( $row[ $k ] ?? 0 );
		}
		return $row;
	}
}
