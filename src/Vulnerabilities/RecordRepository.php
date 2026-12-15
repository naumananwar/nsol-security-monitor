<?php
/**
 * Stored vulnerability records (only for software installed on this site).
 *
 * A record that disappears from its source is withdrawn (fetched_at = 0)
 * when a finding still refers to it, so the history keeps its details, and
 * deleted otherwise.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Vulnerabilities;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class RecordRepository {

	private const JSON_FIELDS = array( 'affected', 'patched_versions', 'refs', 'copyrights' );

	public function __construct( private Tables $tables ) {}

	public function table(): string {
		return $this->tables->name( Tables::VULN_RECORDS );
	}

	/**
	 * Insert or update a normalized record.
	 *
	 * @param array<string, mixed> $r Normalized record from a provider.
	 * @return array{id: int, changed: bool}
	 */
	public function upsert( array $r, int $fetched_at ): array {
		global $wpdb;
		$row   = array(
			'source'           => substr( (string) ( $r['source'] ?? '' ), 0, 32 ),
			'source_id'        => substr( (string) ( $r['source_id'] ?? '' ), 0, 100 ),
			'software_type'    => substr( (string) ( $r['software_type'] ?? '' ), 0, 10 ),
			'slug'             => substr( (string) ( $r['slug'] ?? '' ), 0, 191 ),
			'software_name'    => mb_substr( (string) ( $r['software_name'] ?? '' ), 0, 255 ),
			'title'            => mb_substr( (string) ( $r['title'] ?? '' ), 0, 1000 ),
			'description'      => mb_substr( (string) ( $r['description'] ?? '' ), 0, 20000 ),
			'affected'         => (string) wp_json_encode( array_values( (array) ( $r['affected'] ?? array() ) ) ),
			'patched'          => empty( $r['patched'] ) ? 0 : 1,
			'patched_versions' => (string) wp_json_encode( array_values( (array) ( $r['patched_versions'] ?? array() ) ) ),
			'remediation'      => mb_substr( (string) ( $r['remediation'] ?? '' ), 0, 5000 ),
			'severity'         => (int) ( $r['severity'] ?? 0 ),
			'cvss_rating'      => substr( (string) ( $r['cvss_rating'] ?? '' ), 0, 16 ),
			'cvss_vector'      => substr( (string) ( $r['cvss_vector'] ?? '' ), 0, 191 ),
			'cve'              => substr( (string) ( $r['cve'] ?? '' ), 0, 32 ),
			'cwe'              => mb_substr( (string) ( $r['cwe'] ?? '' ), 0, 255 ),
			'reference_url'    => substr( (string) ( $r['reference_url'] ?? '' ), 0, 255 ),
			'refs'             => (string) wp_json_encode( array_slice( array_values( (array) ( $r['refs'] ?? array() ) ), 0, 30 ) ),
			'informational'    => empty( $r['informational'] ) ? 0 : 1,
			'published'        => (int) ( $r['published'] ?? 0 ),
			'updated'          => (int) ( $r['updated'] ?? 0 ),
			'copyrights'       => (string) wp_json_encode( array_values( (array) ( $r['copyrights'] ?? array() ) ) ),
		);
		$score = $r['cvss_score'] ?? null;
		$hash  = sha1( (string) wp_json_encode( $row ) . '|' . ( null === $score ? '' : (string) $score ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$existing = $wpdb->get_row(
			$wpdb->prepare(
				'SELECT id, hash FROM %i WHERE source = %s AND source_id = %s AND software_type = %s AND slug = %s',
				$this->table(),
				$row['source'],
				$row['source_id'],
				$row['software_type'],
				$row['slug']
			),
			ARRAY_A
		);

		if ( is_array( $existing ) ) {
			$id      = (int) $existing['id'];
			$changed = $existing['hash'] !== $hash;
			if ( $changed ) {
				$this->write(
					$row + array(
						'hash'       => $hash,
						'fetched_at' => $fetched_at,
					),
					$score,
					$id
				);
			} else {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$wpdb->update( $this->table(), array( 'fetched_at' => $fetched_at ), array( 'id' => $id ), array( '%d' ), array( '%d' ) );
			}
			return array(
				'id'      => $id,
				'changed' => $changed,
			);
		}
		$id = $this->write(
			$row + array(
				'hash'       => $hash,
				'fetched_at' => $fetched_at,
			),
			$score,
			0
		);
		return array(
			'id'      => $id,
			'changed' => true,
		);
	}

	/**
	 * @param array<string, mixed> $row   Columns.
	 * @param mixed                $score CVSS score or null.
	 */
	private function write( array $row, mixed $score, int $id ): int {
		global $wpdb;
		$formats = array();
		foreach ( $row as $v ) {
			$formats[] = is_int( $v ) ? '%d' : '%s';
		}
		if ( $id > 0 ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->update( $this->table(), $row, array( 'id' => $id ), $formats, array( '%d' ) );
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->insert( $this->table(), $row, $formats );
			$id = (int) $wpdb->insert_id;
		}
		// wpdb cannot write NULL through a format list; set the score separately.
		if ( null === $score || ! is_numeric( $score ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->query( $wpdb->prepare( 'UPDATE %i SET cvss_score = NULL WHERE id = %d', $this->table(), $id ) );
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->query( $wpdb->prepare( 'UPDATE %i SET cvss_score = %f WHERE id = %d', $this->table(), (float) $score, $id ) );
		}
		return $id;
	}

	/**
	 * After a complete download of a source: records not seen in it are
	 * withdrawn when a finding refers to them, deleted otherwise.
	 *
	 * @return int Number of records removed or withdrawn.
	 */
	public function sweep( string $source, int $fetched_at, string $findings_table ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$deleted = (int) $wpdb->query(
			$wpdb->prepare(
				'DELETE r FROM %i r LEFT JOIN %i f ON f.record_id = r.id WHERE r.source = %s AND r.fetched_at < %d AND f.id IS NULL',
				$this->table(),
				$findings_table,
				$source,
				$fetched_at
			)
		);
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$withdrawn = (int) $wpdb->query(
			$wpdb->prepare( 'UPDATE %i SET fetched_at = 0 WHERE source = %s AND fetched_at > 0 AND fetched_at < %d', $this->table(), $source, $fetched_at )
		);
		return $deleted + $withdrawn;
	}

	/**
	 * Delete withdrawn records that no finding refers to any more.
	 */
	public function delete_orphans( string $findings_table ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->query(
			$wpdb->prepare( 'DELETE r FROM %i r LEFT JOIN %i f ON f.record_id = r.id WHERE r.fetched_at = 0 AND f.id IS NULL', $this->table(), $findings_table )
		);
	}

	/**
	 * Delete everything from a source (for example when its key is removed),
	 * keeping records that findings refer to as withdrawn.
	 */
	public function withdraw_source( string $source, string $findings_table ): void {
		$this->sweep( $source, 4294967295, $findings_table );
	}

	/**
	 * Current (not withdrawn) records for the given software keys.
	 *
	 * @param list<string> $keys "type:slug" keys.
	 * @return list<array<string, mixed>>
	 */
	public function current_for( array $keys ): array {
		global $wpdb;
		if ( array() === $keys ) {
			return array();
		}
		$out = array();
		foreach ( array_chunk( $keys, 200 ) as $chunk ) {
			$conds = array();
			$args  = array( $this->table() );
			foreach ( $chunk as $key ) {
				[ $type, $slug ] = array_pad( explode( ':', $key, 2 ), 2, '' );
				$conds[]         = '(software_type = %s AND slug = %s)';
				$args[]          = $type;
				$args[]          = $slug;
			}
			$sql = 'SELECT * FROM %i WHERE fetched_at > 0 AND (' . implode( ' OR ', $conds ) . ')';
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Built from fixed fragments with placeholders.
			$rows = $wpdb->get_results( $wpdb->prepare( $sql, ...$args ), ARRAY_A ) ?: array();
			foreach ( $rows as $row ) {
				$out[] = self::hydrate( $row );
			}
		}
		return $out;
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
	 * @param list<int> $ids Record ids.
	 * @return array<int, array<string, mixed>>
	 */
	public function get_many( array $ids ): array {
		global $wpdb;
		$ids = array_values( array_unique( array_filter( array_map( 'intval', $ids ) ) ) );
		if ( array() === $ids ) {
			return array();
		}
		$out = array();
		foreach ( array_chunk( $ids, 500 ) as $chunk ) {
			$sql = 'SELECT * FROM %i WHERE id IN (' . implode( ',', array_fill( 0, count( $chunk ), '%d' ) ) . ')';
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Built from fixed fragments with placeholders.
			$rows = $wpdb->get_results( $wpdb->prepare( $sql, $this->table(), ...$chunk ), ARRAY_A ) ?: array();
			foreach ( $rows as $row ) {
				$out[ (int) $row['id'] ] = self::hydrate( $row );
			}
		}
		return $out;
	}

	public function count_source( string $source ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE source = %s AND fetched_at > 0', $this->table(), $source ) );
	}

	/**
	 * @param array<string, mixed> $row Database row.
	 * @return array<string, mixed>
	 */
	public static function hydrate( array $row ): array {
		foreach ( self::JSON_FIELDS as $f ) {
			$decoded   = json_decode( (string) ( $row[ $f ] ?? '' ), true );
			$row[ $f ] = is_array( $decoded ) ? $decoded : array();
		}
		foreach ( array( 'id', 'severity', 'published', 'updated', 'fetched_at' ) as $f ) {
			$row[ $f ] = (int) ( $row[ $f ] ?? 0 );
		}
		$row['patched']       = ! empty( $row['patched'] );
		$row['informational'] = ! empty( $row['informational'] );
		$row['cvss_score']    = isset( $row['cvss_score'] ) && is_numeric( $row['cvss_score'] ) ? (float) $row['cvss_score'] : null;
		unset( $row['hash'] );
		return $row;
	}
}
