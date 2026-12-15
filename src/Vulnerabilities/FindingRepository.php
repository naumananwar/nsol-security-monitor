<?php
/**
 * Vulnerability findings: a record that applies to an installed product.
 *
 * One row per record and product (a unique key prevents duplicates). A
 * finding that stops applying is resolved, with the reason, and kept as
 * history; if it applies again it is reopened.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Vulnerabilities;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class FindingRepository {

	public const OPEN     = 'open';
	public const IGNORED  = 'ignored';
	public const RESOLVED = 'resolved';

	public const STATUSES = array( self::OPEN, self::IGNORED, self::RESOLVED );

	public function __construct( private Tables $tables ) {}

	public function table(): string {
		return $this->tables->name( Tables::VULN_FINDINGS );
	}

	/**
	 * Bring stored findings in line with the current matches.
	 *
	 * @param array<string, array{record_id: int, software_type: string, slug: string, software_name: string, installed_version: string, match_type: string}> $matches   From Matcher::match().
	 * @param array<string, array<string, mixed>>                                                                                                             $inventory Inventory keyed by "type:slug".
	 * @param array<int, true>                                                                                                                                $current   Ids of current records.
	 * @return array{new: list<int>, reopened: list<int>, resolved: list<array{id: int, reason: string}>, changed: list<int>}
	 */
	public function sync( array $matches, array $inventory, array $current, int $now ): array {
		global $wpdb;
		$result = array(
			'new'      => array(),
			'reopened' => array(),
			'resolved' => array(),
			'changed'  => array(),
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows     = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i', $this->table() ), ARRAY_A ) ?: array();
		$existing = array();
		foreach ( $rows as $row ) {
			$existing[ (int) $row['record_id'] . '|' . $row['software_type'] . ':' . $row['slug'] ] = $row;
		}

		foreach ( $matches as $key => $m ) {
			$row = $existing[ $key ] ?? null;
			if ( null === $row ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$wpdb->insert(
					$this->table(),
					array(
						'record_id'         => $m['record_id'],
						'software_type'     => $m['software_type'],
						'slug'              => $m['slug'],
						'software_name'     => mb_substr( $m['software_name'], 0, 255 ),
						'installed_version' => substr( $m['installed_version'], 0, 64 ),
						'status'            => self::OPEN,
						'match_type'        => $m['match_type'],
						'first_seen'        => $now,
						'last_seen'         => $now,
					),
					array( '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%d' )
				);
				if ( $wpdb->insert_id ) {
					$result['new'][] = (int) $wpdb->insert_id;
				}
				continue;
			}
			$id     = (int) $row['id'];
			$fields = array(
				'software_name'     => mb_substr( $m['software_name'], 0, 255 ),
				'installed_version' => substr( $m['installed_version'], 0, 64 ),
				'match_type'        => $m['match_type'],
				'last_seen'         => $now,
			);
			if ( self::RESOLVED === $row['status'] ) {
				$fields              += array(
					'status'           => self::OPEN,
					'first_seen'       => $now,
					'resolved_at'      => 0,
					'resolved_reason'  => '',
					'resolved_version' => '',
					'notified_at'      => 0,
					'ignored_by'       => 0,
					'ignored_at'       => 0,
					'ignore_note'      => '',
				);
				$result['reopened'][] = $id;
			} elseif ( $row['match_type'] !== $m['match_type'] || $row['installed_version'] !== $m['installed_version'] ) {
				$result['changed'][] = $id;
			}
			$this->update( $id, $fields );
		}

		foreach ( $existing as $key => $row ) {
			if ( isset( $matches[ $key ] ) || self::RESOLVED === $row['status'] ) {
				continue;
			}
			$why = Matcher::resolution( $row, $inventory, $current );
			$this->update(
				(int) $row['id'],
				array(
					'status'           => self::RESOLVED,
					'resolved_at'      => $now,
					'resolved_reason'  => $why['reason'],
					'resolved_version' => substr( $why['version'], 0, 64 ),
				)
			);
			$result['resolved'][] = array(
				'id'     => (int) $row['id'],
				'reason' => $why['reason'],
			);
		}
		return $result;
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
	 * Ignore an open finding, or reopen an ignored one.
	 */
	public function set_status( int $id, string $status, int $user_id, string $note ): bool {
		$row = $this->get( $id );
		if ( null === $row || self::RESOLVED === $row['status'] ) {
			return false;
		}
		if ( self::IGNORED === $status ) {
			$this->update(
				$id,
				array(
					'status'      => self::IGNORED,
					'ignored_by'  => $user_id,
					'ignored_at'  => time(),
					'ignore_note' => mb_substr( $note, 0, 191 ),
				)
			);
			return true;
		}
		if ( self::OPEN === $status ) {
			$this->update(
				$id,
				array(
					'status'      => self::OPEN,
					'ignored_by'  => 0,
					'ignored_at'  => 0,
					'ignore_note' => '',
				)
			);
			return true;
		}
		return false;
	}

	/**
	 * @param list<int> $ids Finding ids.
	 */
	public function mark_notified( array $ids, int $now ): void {
		global $wpdb;
		$ids = array_values( array_filter( array_map( 'intval', $ids ) ) );
		if ( array() === $ids ) {
			return;
		}
		$sql = 'UPDATE %i SET notified_at = %d WHERE id IN (' . implode( ',', array_fill( 0, count( $ids ), '%d' ) ) . ')';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Built from fixed fragments with placeholders.
		$wpdb->query( $wpdb->prepare( $sql, $this->table(), $now, ...$ids ) );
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
	 * Findings joined with their records, filtered.
	 *
	 * @param array<string, mixed> $f Filters: status (open|ignored|resolved|active), severity_min (int), software (type:slug), ids (list<int>).
	 * @return list<array<string, mixed>>
	 */
	public function query( array $f, string $records_table, int $limit = 500 ): array {
		global $wpdb;
		$where = array( '1=1' );
		$args  = array( $this->table(), $records_table );

		$status = (string) ( $f['status'] ?? '' );
		if ( 'active' === $status ) {
			$where[] = "f.status IN ('open','ignored')";
		} elseif ( in_array( $status, self::STATUSES, true ) ) {
			$where[] = 'f.status = %s';
			$args[]  = $status;
		}
		if ( isset( $f['severity_min'] ) && (int) $f['severity_min'] > 0 ) {
			$where[] = 'r.severity >= %d';
			$args[]  = (int) $f['severity_min'];
		}
		if ( ! empty( $f['software'] ) && str_contains( (string) $f['software'], ':' ) ) {
			[ $type, $slug ] = explode( ':', (string) $f['software'], 2 );
			$where[]         = 'f.software_type = %s AND f.slug = %s';
			$args[]          = $type;
			$args[]          = $slug;
		}
		if ( ! empty( $f['ids'] ) && is_array( $f['ids'] ) ) {
			$ids     = array_values( array_filter( array_map( 'intval', $f['ids'] ) ) );
			$where[] = 'f.id IN (' . implode( ',', array_fill( 0, max( 1, count( $ids ) ), '%d' ) ) . ')';
			$args    = array_merge( $args, array() === $ids ? array( 0 ) : $ids );
		}
		$order  = self::RESOLVED === $status ? 'f.resolved_at DESC, f.id DESC' : 'r.severity DESC, f.software_type ASC, f.slug ASC, r.published DESC';
		$args[] = $limit;
		$sql    = 'SELECT f.*, r.source, r.source_id, r.title, r.description, r.affected, r.patched, r.patched_versions, r.remediation, r.severity, r.cvss_score, r.cvss_rating, r.cvss_vector, r.cve, r.cwe, r.reference_url, r.refs, r.informational, r.published, r.updated, r.copyrights, r.fetched_at'
			. ' FROM %i f LEFT JOIN %i r ON r.id = f.record_id WHERE ' . implode( ' AND ', $where ) . " ORDER BY {$order} LIMIT %d";
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Built from fixed fragments with placeholders.
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, ...$args ), ARRAY_A ) ?: array();
		return array_map( array( self::class, 'hydrate_joined' ), $rows );
	}

	/**
	 * Counts of active (open) findings by severity, plus ignored and resolved totals.
	 *
	 * @return array{open: int, ignored: int, resolved: int, by_severity: array<string, int>, unknown_version: int}
	 */
	public function counts( string $records_table ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results(
			$wpdb->prepare( 'SELECT f.status, f.match_type, COALESCE(r.severity, 0) AS severity, COUNT(*) AS n FROM %i f LEFT JOIN %i r ON r.id = f.record_id GROUP BY f.status, f.match_type, COALESCE(r.severity, 0)', $this->table(), $records_table ),
			ARRAY_A
		) ?: array();
		$out  = array(
			'open'            => 0,
			'ignored'         => 0,
			'resolved'        => 0,
			'by_severity'     => array(
				'critical' => 0,
				'high'     => 0,
				'medium'   => 0,
				'low'      => 0,
				'unrated'  => 0,
			),
			'unknown_version' => 0,
		);
		foreach ( $rows as $row ) {
			$n      = (int) $row['n'];
			$status = (string) $row['status'];
			if ( isset( $out[ $status ] ) && is_int( $out[ $status ] ) ) {
				$out[ $status ] += $n;
			}
			if ( self::OPEN === $status ) {
				$out['by_severity'][ Severity::name( (int) $row['severity'] ) ] += $n;
				if ( Matcher::MATCH_UNKNOWN === $row['match_type'] ) {
					$out['unknown_version'] += $n;
				}
			}
		}
		return $out;
	}

	/**
	 * Open finding counts per product, for the inventory view.
	 *
	 * @return array<string, array{open: int, max_severity: int}>
	 */
	public function open_by_software( string $records_table ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results(
			$wpdb->prepare( "SELECT f.software_type, f.slug, COUNT(*) AS n, MAX(COALESCE(r.severity, 0)) AS max_sev FROM %i f LEFT JOIN %i r ON r.id = f.record_id WHERE f.status = 'open' GROUP BY f.software_type, f.slug", $this->table(), $records_table ),
			ARRAY_A
		) ?: array();
		$out  = array();
		foreach ( $rows as $row ) {
			$out[ $row['software_type'] . ':' . $row['slug'] ] = array(
				'open'         => (int) $row['n'],
				'max_severity' => (int) $row['max_sev'],
			);
		}
		return $out;
	}

	/**
	 * Remove resolved findings older than the cutoff (history retention).
	 */
	public function prune_resolved( int $before ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE status = 'resolved' AND resolved_at > 0 AND resolved_at < %d", $this->table(), $before ) );
	}

	/**
	 * @param array<string, mixed> $row Row.
	 * @return array<string, mixed>
	 */
	public static function hydrate( array $row ): array {
		foreach ( array( 'id', 'record_id', 'first_seen', 'last_seen', 'resolved_at', 'ignored_by', 'ignored_at', 'notified_at' ) as $f ) {
			$row[ $f ] = (int) ( $row[ $f ] ?? 0 );
		}
		return $row;
	}

	/**
	 * @param array<string, mixed> $row Joined row.
	 * @return array<string, mixed>
	 */
	public static function hydrate_joined( array $row ): array {
		$row = self::hydrate( $row );
		foreach ( array( 'affected', 'patched_versions', 'refs', 'copyrights' ) as $f ) {
			$decoded   = json_decode( (string) ( $row[ $f ] ?? '' ), true );
			$row[ $f ] = is_array( $decoded ) ? $decoded : array();
		}
		foreach ( array( 'severity', 'published', 'updated', 'fetched_at' ) as $f ) {
			$row[ $f ] = (int) ( $row[ $f ] ?? 0 );
		}
		$row['patched']       = ! empty( $row['patched'] );
		$row['informational'] = ! empty( $row['informational'] );
		$row['cvss_score']    = isset( $row['cvss_score'] ) && is_numeric( $row['cvss_score'] ) ? (float) $row['cvss_score'] : null;
		return $row;
	}
}
