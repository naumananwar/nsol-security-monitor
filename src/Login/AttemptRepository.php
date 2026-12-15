<?php
/**
 * Failed authentication attempts, kept for 48 hours.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Login;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class AttemptRepository {

	public const RETENTION = 2 * DAY_IN_SECONDS;

	public function __construct( private Tables $tables ) {}

	private function table(): string {
		return $this->tables->name( Tables::LOGIN_ATTEMPTS );
	}

	/**
	 * Keyed fingerprint of a username. Raw usernames are not stored: people
	 * sometimes type their password into the username field.
	 */
	public static function user_hash( string $login ): string {
		$login = strtolower( trim( $login ) );
		if ( '' === $login ) {
			return '';
		}
		$key = function_exists( 'wp_salt' ) ? wp_salt( 'auth' ) : 'nsolsm';
		return substr( hash_hmac( 'sha256', 'login|' . $login, $key ), 0, 16 );
	}

	public function add( string $ip_key, string $user_hash, int $user_id, string $kind, ?int $time = null ): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->insert(
			$this->table(),
			array(
				'ip_key'     => substr( $ip_key, 0, 64 ),
				'user_hash'  => $user_hash,
				'user_id'    => $user_id,
				'kind'       => substr( $kind, 0, 16 ),
				'created_at' => $time ?? time(),
			),
			array( '%s', '%s', '%d', '%s', '%d' )
		);
	}

	public function count_ip( string $ip_key, int $since ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE ip_key = %s AND created_at >= %d', $this->table(), $ip_key, $since ) );
	}

	public function distinct_users_ip( string $ip_key, int $since ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT user_hash) FROM %i WHERE ip_key = %s AND created_at >= %d AND user_hash <> ''", $this->table(), $ip_key, $since ) );
	}

	/**
	 * @return array{count: int, last: int}
	 */
	public function user_failures( string $user_hash, int $since ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT COUNT(*) AS n, MAX(created_at) AS last FROM %i WHERE user_hash = %s AND created_at >= %d AND kind <> '2fa'", $this->table(), $user_hash, $since ), ARRAY_A );
		return array(
			'count' => (int) ( $row['n'] ?? 0 ),
			'last'  => (int) ( $row['last'] ?? 0 ),
		);
	}

	/**
	 * Forget password failures of an address after it logged in successfully.
	 */
	public function clear_ip( string $ip_key ): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE ip_key = %s', $this->table(), $ip_key ) );
	}

	/**
	 * Summary of failures since a time, for the dashboard.
	 *
	 * @return array{failures: int, addresses: int, usernames: int}
	 */
	public function summary( int $since ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT COUNT(*) AS n, COUNT(DISTINCT ip_key) AS ips, COUNT(DISTINCT NULLIF(user_hash, '')) AS users FROM %i WHERE created_at >= %d", $this->table(), $since ), ARRAY_A );
		return array(
			'failures'  => (int) ( $row['n'] ?? 0 ),
			'addresses' => (int) ( $row['ips'] ?? 0 ),
			'usernames' => (int) ( $row['users'] ?? 0 ),
		);
	}

	/**
	 * Failures grouped by address.
	 *
	 * @return list<array{ip_key: string, failures: int, usernames: int, known_users: list<int>, kinds: list<string>, first: int, last: int}>
	 */
	public function by_address( int $since, int $limit = 50 ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT ip_key, COUNT(*) AS n, COUNT(DISTINCT NULLIF(user_hash, '')) AS users, GROUP_CONCAT(DISTINCT NULLIF(user_id, 0)) AS known, GROUP_CONCAT(DISTINCT kind) AS kinds, MIN(created_at) AS first, MAX(created_at) AS last FROM %i WHERE created_at >= %d GROUP BY ip_key ORDER BY n DESC, last DESC LIMIT %d", $this->table(), $since, $limit ), ARRAY_A ) ?: array();
		$out  = array();
		foreach ( $rows as $r ) {
			$out[] = array(
				'ip_key'      => (string) $r['ip_key'],
				'failures'    => (int) $r['n'],
				'usernames'   => (int) $r['users'],
				'known_users' => array_values( array_filter( array_map( 'intval', explode( ',', (string) $r['known'] ) ) ) ),
				'kinds'       => array_values( array_filter( explode( ',', (string) $r['kinds'] ) ) ),
				'first'       => (int) $r['first'],
				'last'        => (int) $r['last'],
			);
		}
		return $out;
	}

	/**
	 * Accounts that received the most failures (known users only).
	 *
	 * @return list<array{user_id: int, failures: int, addresses: int, last: int}>
	 */
	public function targeted_users( int $since, int $limit = 10 ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT user_id, COUNT(*) AS n, COUNT(DISTINCT ip_key) AS ips, MAX(created_at) AS last FROM %i WHERE created_at >= %d AND user_id > 0 GROUP BY user_id ORDER BY n DESC LIMIT %d', $this->table(), $since, $limit ), ARRAY_A ) ?: array();
		return array_map(
			static fn( $r ) => array(
				'user_id'   => (int) $r['user_id'],
				'failures'  => (int) $r['n'],
				'addresses' => (int) $r['ips'],
				'last'      => (int) $r['last'],
			),
			$rows
		);
	}

	public function purge( ?int $before = null ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created_at < %d', $this->table(), $before ?? time() - self::RETENTION ) );
	}

	public function truncate(): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( 'TRUNCATE TABLE %i', $this->table() ) );
	}
}
