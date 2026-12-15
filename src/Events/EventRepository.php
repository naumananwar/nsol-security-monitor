<?php
/**
 * Data access for the events table. All queries are prepared; column names
 * come from fixed allow-lists only.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Events;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class EventRepository {

	private const COLUMNS = array( 'blog_id', 'event_type', 'severity', 'user_id', 'ip', 'user_agent', 'object_type', 'object_id', 'message', 'result', 'meta', 'created_at' );

	private const FORMATS = array( '%d', '%s', '%d', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s' );

	public function __construct( private Tables $tables ) {}

	private function table(): string {
		return $this->tables->name( Tables::EVENTS );
	}

	/**
	 * Insert many rows in one statement.
	 *
	 * @param list<array<string, mixed>> $rows Rows keyed by column.
	 */
	public function insert_many( array $rows ): int {
		global $wpdb;
		if ( ! $rows ) {
			return 0;
		}
		$placeholders = '(' . implode( ',', self::FORMATS ) . ')';
		$values       = array();
		$groups       = array();
		foreach ( $rows as $row ) {
			$groups[] = $placeholders;
			foreach ( self::COLUMNS as $col ) {
				$values[] = $row[ $col ] ?? null;
			}
		}
		$columns = implode( ',', self::COLUMNS );
		$sql     = 'INSERT INTO %i (' . $columns . ') VALUES ' . implode( ',', $groups );
		array_unshift( $values, $this->table() );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Table via %i; placeholders built from fixed lists.
		$result = $wpdb->query( $wpdb->prepare( $sql, $values ) );
		return false === $result ? 0 : (int) $result;
	}

	/**
	 * Keyset-paginated query.
	 *
	 * @param array{type?: string, severity_min?: int, user_id?: int, ip?: string, result?: string, from?: string, to?: string, before_id?: int, blog_id?: int, search?: string} $filters Validated filters.
	 * @return array{items: list<array<string, mixed>>, has_more: bool}
	 */
	public function query( array $filters, int $limit = 50 ): array {
		global $wpdb;
		$limit            = max( 1, min( 200, $limit ) );
		[ $where, $args ] = $this->build_where( $filters );

		$sql = 'SELECT id, blog_id, event_type, severity, user_id, ip, user_agent, object_type, object_id, message, result, meta, created_at FROM %i ' . $where . ' ORDER BY id DESC LIMIT %d';
		array_unshift( $args, $this->table() );
		$args[] = $limit + 1;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Table via %i; placeholders built from fixed lists.
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, $args ), ARRAY_A ) ?: array();

		$has_more = count( $rows ) > $limit;
		$rows     = array_slice( $rows, 0, $limit );
		return array(
			'items'    => array_map( array( $this, 'hydrate' ), $rows ),
			'has_more' => $has_more,
		);
	}

	/**
	 * Iterate all rows matching filters in batches (for export).
	 *
	 * @param array<string, mixed> $filters Filters.
	 * @return \Generator<array<string, mixed>>
	 */
	public function iterate( array $filters, int $batch = 500 ): \Generator {
		$cursor = null;
		do {
			$f = $filters;
			if ( null !== $cursor ) {
				$f['before_id'] = $cursor;
			}
			$page = $this->query( $f, $batch );
			foreach ( $page['items'] as $item ) {
				$cursor = (int) $item['id'];
				yield $item;
			}
		} while ( $page['has_more'] );
	}

	/**
	 * @return array<string, int> severity name => count since $since (UTC MySQL datetime).
	 */
	public function count_by_severity( string $since, ?int $blog_id = null ): array {
		global $wpdb;
		[ $sql, $args ] = $this->with_blog( 'SELECT severity, COUNT(*) AS c FROM %i WHERE created_at >= %s', array( $this->table(), $since ), $blog_id );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Table via %i; placeholders built from fixed lists.
		$rows = $wpdb->get_results( $wpdb->prepare( $sql . ' GROUP BY severity', $args ), ARRAY_A ) ?: array();
		$out  = array_fill_keys( array_values( EventTypes::severities() ), 0 );
		foreach ( $rows as $row ) {
			$out[ EventTypes::severity_name( (int) $row['severity'] ) ] = (int) $row['c'];
		}
		return $out;
	}

	public function count_type_since( string $type, string $since, ?int $blog_id = null ): int {
		global $wpdb;
		[ $sql, $args ] = $this->with_blog( 'SELECT COUNT(*) FROM %i WHERE event_type = %s AND created_at >= %s', array( $this->table(), $type, $since ), $blog_id );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Table via %i; placeholders built from fixed lists.
		return (int) $wpdb->get_var( $wpdb->prepare( $sql, $args ) );
	}

	/**
	 * Daily event counts (UTC days) for the last $days days, zero-filled.
	 *
	 * @return list<array{date: string, total: int, elevated: int}>
	 */
	public function daily_counts( int $days, ?int $blog_id = null ): array {
		global $wpdb;
		$days           = max( 1, min( 90, $days ) );
		$start          = gmdate( 'Y-m-d 00:00:00', time() - ( $days - 1 ) * DAY_IN_SECONDS );
		[ $sql, $args ] = $this->with_blog(
			'SELECT DATE(created_at) AS d, COUNT(*) AS total, SUM(severity >= %d) AS elevated FROM %i WHERE created_at >= %s',
			array( EventTypes::SEVERITY_WARNING, $this->table(), $start ),
			$blog_id
		);
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Table via %i; placeholders built from fixed lists.
		$rows   = $wpdb->get_results( $wpdb->prepare( $sql . ' GROUP BY DATE(created_at)', $args ), ARRAY_A ) ?: array();
		$by_day = array();
		foreach ( $rows as $row ) {
			$by_day[ $row['d'] ] = $row;
		}
		$out = array();
		for ( $i = $days - 1; $i >= 0; $i-- ) {
			$d     = gmdate( 'Y-m-d', time() - $i * DAY_IN_SECONDS );
			$out[] = array(
				'date'     => $d,
				'total'    => isset( $by_day[ $d ] ) ? (int) $by_day[ $d ]['total'] : 0,
				'elevated' => isset( $by_day[ $d ] ) ? (int) $by_day[ $d ]['elevated'] : 0,
			);
		}
		return $out;
	}

	/**
	 * Distinct event types present (for filter dropdowns).
	 *
	 * @return list<string>
	 */
	public function distinct_types(): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$types = $wpdb->get_col( $wpdb->prepare( 'SELECT DISTINCT event_type FROM %i ORDER BY event_type', $this->table() ) ) ?: array();
		return array_values( array_map( 'strval', $types ) );
	}

	/**
	 * Delete events older than a cutoff in bounded batches.
	 *
	 * @param int|null $below_severity Only events with a lower severity (null: all).
	 * @return int Rows deleted.
	 */
	public function delete_older_than( string $cutoff, int $batch = 1000, int $max_batches = 50, ?int $below_severity = null ): int {
		global $wpdb;
		$table = $this->table();
		$total = 0;
		for ( $i = 0; $i < $max_batches; $i++ ) {
			if ( null === $below_severity ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$deleted = (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created_at < %s ORDER BY id LIMIT %d', $table, $cutoff, $batch ) );
			} else {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$deleted = (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created_at < %s AND severity < %d ORDER BY id LIMIT %d', $table, $cutoff, $below_severity, $batch ) );
			}
			$total += $deleted;
			if ( $deleted < $batch ) {
				break;
			}
		}
		return $total;
	}

	/**
	 * Aggregates for the filtered events: totals, by severity and result,
	 * top types, addresses and users, and a daily series (UTC days).
	 *
	 * @param array<string, mixed> $filters Validated filters.
	 * @return array<string, mixed>
	 */
	public function summary( array $filters, int $days = 30 ): array {
		global $wpdb;
		$table = $this->table();
		unset( $filters['before_id'] );
		[ $where, $args ] = $this->build_where( $filters );

		$run = function ( string $select, string $tail, array $extra_before = array() ) use ( $wpdb, $table, $where, $args ): array {
			$sql = 'SELECT ' . $select . ' FROM %i ' . $where . ' ' . $tail;
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Table via %i; clauses from build_where with placeholders.
			return $wpdb->get_results( $wpdb->prepare( $sql, array_merge( $extra_before, array( $table ), $args ) ), ARRAY_A ) ?: array();
		};

		$totals = $run( 'COUNT(*) AS total, SUM(severity >= %d) AS elevated, SUM(result IN (\'failure\', \'blocked\')) AS failed, COUNT(DISTINCT ip) AS ips, COUNT(DISTINCT NULLIF(user_id, 0)) AS users, MIN(created_at) AS first, MAX(created_at) AS last', '', array( EventTypes::SEVERITY_WARNING ) );
		$sev    = array_fill_keys( array_values( EventTypes::severities() ), 0 );
		foreach ( $run( 'severity, COUNT(*) AS c', 'GROUP BY severity' ) as $row ) {
			$sev[ EventTypes::severity_name( (int) $row['severity'] ) ] = (int) $row['c'];
		}
		$res = array_fill_keys( EventFilters::RESULTS, 0 );
		foreach ( $run( 'result, COUNT(*) AS c', 'GROUP BY result' ) as $row ) {
			$res[ (string) $row['result'] ] = (int) $row['c'];
		}
		$types = array();
		foreach ( $run( 'event_type, COUNT(*) AS c', 'GROUP BY event_type ORDER BY c DESC LIMIT 6' ) as $row ) {
			$types[] = array(
				'type'  => (string) $row['event_type'],
				'count' => (int) $row['c'],
			);
		}
		$ips = array();
		foreach ( $run( 'ip, COUNT(*) AS c, SUM(result IN (\'failure\', \'blocked\')) AS f', ( '' === $where ? 'WHERE' : 'AND' ) . ' ip IS NOT NULL GROUP BY ip ORDER BY c DESC LIMIT 6' ) as $row ) {
			$ips[] = array(
				'ip'     => is_string( $row['ip'] ) ? (string) @inet_ntop( $row['ip'] ) : '', // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				'count'  => (int) $row['c'],
				'failed' => (int) $row['f'],
			);
		}
		$users = array();
		foreach ( $run( 'user_id, COUNT(*) AS c', ( '' === $where ? 'WHERE' : 'AND' ) . ' user_id > 0 GROUP BY user_id ORDER BY c DESC LIMIT 6' ) as $row ) {
			$users[] = array(
				'user_id' => (int) $row['user_id'],
				'count'   => (int) $row['c'],
			);
		}

		// Daily series ending today (or at the "to" filter), at most 90 days.
		$days  = max( 1, min( 90, $days ) );
		$end   = isset( $filters['to'] ) ? (int) strtotime( (string) $filters['to'] . ' UTC' ) : time();
		$start = gmdate( 'Y-m-d 00:00:00', $end - ( $days - 1 ) * DAY_IN_SECONDS );
		if ( ! isset( $filters['from'] ) || (string) $filters['from'] < $start ) {
			$filters['from'] = $start;
		}
		[ $w2, $a2 ] = $this->build_where( $filters );
		$sql         = 'SELECT DATE(created_at) AS d, COUNT(*) AS total, SUM(severity >= %d) AS elevated FROM %i ' . $w2 . ' GROUP BY DATE(created_at)';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Table via %i; clauses from build_where.
		$rows   = $wpdb->get_results( $wpdb->prepare( $sql, array_merge( array( EventTypes::SEVERITY_WARNING, $table ), $a2 ) ), ARRAY_A ) ?: array();
		$by_day = array();
		foreach ( $rows as $row ) {
			$by_day[ (string) $row['d'] ] = $row;
		}
		$series = array();
		for ( $i = $days - 1; $i >= 0; $i-- ) {
			$d        = gmdate( 'Y-m-d', $end - $i * DAY_IN_SECONDS );
			$series[] = array(
				'date'     => $d,
				'total'    => isset( $by_day[ $d ] ) ? (int) $by_day[ $d ]['total'] : 0,
				'elevated' => isset( $by_day[ $d ] ) ? (int) $by_day[ $d ]['elevated'] : 0,
			);
		}

		$t = $totals[0] ?? array();
		return array(
			'total'       => (int) ( $t['total'] ?? 0 ),
			'elevated'    => (int) ( $t['elevated'] ?? 0 ),
			'failed'      => (int) ( $t['failed'] ?? 0 ),
			'ips'         => (int) ( $t['ips'] ?? 0 ),
			'users'       => (int) ( $t['users'] ?? 0 ),
			'first'       => (string) ( $t['first'] ?? '' ),
			'last'        => (string) ( $t['last'] ?? '' ),
			'by_severity' => $sev,
			'by_result'   => $res,
			'top_types'   => $types,
			'top_ips'     => $ips,
			'top_users'   => $users,
			'daily'       => $series,
		);
	}

	/**
	 * Number of events matching validated filters.
	 *
	 * @param array<string, mixed> $filters Validated filters.
	 */
	public function count( array $filters ): int {
		global $wpdb;
		unset( $filters['before_id'] );
		[ $where, $args ] = $this->build_where( $filters );
		array_unshift( $args, $this->table() );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Table via %i; clauses from build_where with placeholders.
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i ' . $where, $args ) );
	}

	public function oldest(): string {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (string) $wpdb->get_var( $wpdb->prepare( 'SELECT MIN(created_at) FROM %i', $this->table() ) );
	}

	/**
	 * Raw rows by the user who acted or the user they concern (privacy tools).
	 *
	 * @return list<array<string, mixed>>
	 */
	public function for_subject( int $user_id, int $limit, int $offset ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id, blog_id, event_type, severity, user_id, ip, user_agent, object_type, object_id, message, result, meta, created_at FROM %i WHERE user_id = %d OR (object_type = %s AND object_id = %s) ORDER BY id LIMIT %d OFFSET %d', $this->table(), $user_id, 'user', (string) $user_id, $limit, $offset ), ARRAY_A ) ?: array();
		return array_map( array( $this, 'hydrate' ), $rows );
	}

	/**
	 * Remove personal details from one event (privacy eraser).
	 */
	public function anonymize( int $id, string $message, ?string $meta ): bool {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return false !== $wpdb->update(
			$this->table(),
			array(
				'ip'         => null,
				'user_agent' => '',
				'message'    => $message,
				'meta'       => $meta,
			),
			array( 'id' => $id ),
			array( '%s', '%s', '%s', '%s' ),
			array( '%d' )
		);
	}

	public function total(): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $this->table() ) );
	}

	/**
	 * Append an optional blog_id condition as a placeholder.
	 *
	 * @param list<mixed> $args Arguments.
	 * @return array{0: string, 1: list<mixed>}
	 */
	private function with_blog( string $sql, array $args, ?int $blog_id ): array {
		if ( null !== $blog_id ) {
			$sql   .= ' AND blog_id = %d';
			$args[] = $blog_id;
		}
		return array( $sql, $args );
	}

	/**
	 * @param array<string, mixed> $filters Filters.
	 * @return array{0: string, 1: list<mixed>}
	 */
	private function build_where( array $filters ): array {
		global $wpdb;
		$clauses = array();
		$args    = array();

		if ( ! empty( $filters['type'] ) ) {
			$clauses[] = 'event_type = %s';
			$args[]    = (string) $filters['type'];
		}
		if ( ! empty( $filters['types'] ) && is_array( $filters['types'] ) ) {
			$types = array_values( array_filter( $filters['types'], static fn( $t ) => is_string( $t ) && EventTypes::is_valid_type( $t ) ) );
			if ( $types ) {
				$clauses[] = 'event_type IN (' . implode( ',', array_fill( 0, count( $types ), '%s' ) ) . ')';
				$args      = array_merge( $args, $types );
			}
		}
		if ( ! empty( $filters['severity_min'] ) ) {
			$clauses[] = 'severity >= %d';
			$args[]    = (int) $filters['severity_min'];
		}
		if ( ! empty( $filters['prefixes'] ) && is_array( $filters['prefixes'] ) ) {
			$likes = array();
			foreach ( $filters['prefixes'] as $prefix ) {
				if ( is_string( $prefix ) && 1 === preg_match( '/^[a-z0-9_]+$/', $prefix ) ) {
					$likes[] = 'event_type LIKE %s';
					$args[]  = $wpdb->esc_like( $prefix . '.' ) . '%';
				}
			}
			$clauses[] = $likes ? '(' . implode( ' OR ', $likes ) . ')' : '1 = 0';
		}
		if ( isset( $filters['user_id'] ) && 0 !== (int) $filters['user_id'] ) {
			if ( (int) $filters['user_id'] > 0 ) {
				$clauses[] = 'user_id = %d';
				$args[]    = (int) $filters['user_id'];
			} else {
				// A user filter that names no existing user matches nothing.
				$clauses[] = '1 = 0';
			}
		}
		if ( ! empty( $filters['object_type'] ) ) {
			$clauses[] = 'object_type = %s';
			$args[]    = (string) $filters['object_type'];
			if ( isset( $filters['object_id'] ) && '' !== (string) $filters['object_id'] ) {
				$clauses[] = 'object_id = %s';
				$args[]    = (string) $filters['object_id'];
			}
		}
		if ( ! empty( $filters['ip'] ) ) {
			$bin = @inet_pton( (string) $filters['ip'] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false !== $bin ) {
				$clauses[] = 'ip = %s';
				$args[]    = $bin;
			} else {
				$clauses[] = '1 = 0';
			}
		}
		if ( ! empty( $filters['result'] ) ) {
			$clauses[] = 'result = %s';
			$args[]    = (string) $filters['result'];
		}
		if ( ! empty( $filters['from'] ) ) {
			$clauses[] = 'created_at >= %s';
			$args[]    = (string) $filters['from'];
		}
		if ( ! empty( $filters['to'] ) ) {
			$clauses[] = 'created_at <= %s';
			$args[]    = (string) $filters['to'];
		}
		if ( ! empty( $filters['before_id'] ) ) {
			$clauses[] = 'id < %d';
			$args[]    = (int) $filters['before_id'];
		}
		if ( isset( $filters['blog_id'] ) ) {
			$clauses[] = 'blog_id = %d';
			$args[]    = (int) $filters['blog_id'];
		}
		if ( ! empty( $filters['search'] ) ) {
			$like      = '%' . $wpdb->esc_like( (string) $filters['search'] ) . '%';
			$clauses[] = '(message LIKE %s OR object_id LIKE %s)';
			$args[]    = $like;
			$args[]    = $like;
		}

		return array( $clauses ? 'WHERE ' . implode( ' AND ', $clauses ) : '', $args );
	}

	/**
	 * @param array<string, mixed> $row Raw row.
	 * @return array<string, mixed>
	 */
	private function hydrate( array $row ): array {
		$ip = '';
		if ( is_string( $row['ip'] ) && '' !== $row['ip'] ) {
			$ip = (string) @inet_ntop( $row['ip'] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		}
		$meta = is_string( $row['meta'] ) && '' !== $row['meta'] ? json_decode( $row['meta'], true ) : array();
		return array(
			'id'          => (int) $row['id'],
			'blog_id'     => (int) $row['blog_id'],
			'type'        => (string) $row['event_type'],
			'severity'    => EventTypes::severity_name( (int) $row['severity'] ),
			'user_id'     => (int) $row['user_id'],
			'ip'          => $ip,
			'user_agent'  => (string) $row['user_agent'],
			'object_type' => (string) $row['object_type'],
			'object_id'   => (string) $row['object_id'],
			'message'     => (string) $row['message'],
			'result'      => (string) $row['result'],
			'meta'        => is_array( $meta ) ? $meta : array(),
			'created_at'  => (string) $row['created_at'],
		);
	}
}
