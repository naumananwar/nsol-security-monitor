<?php
/**
 * Compressed copies of small text files, keyed by SHA-256, used to show what
 * changed in files that have no public original.
 *
 * Copies are redacted (see SecretRedactor) before they are stored, are
 * shared between files with identical content, and stop being written once
 * the configured storage limit is reached. Copies no longer referenced by
 * the baseline or the change history are deleted.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Integrity;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class SnapshotStore {

	public const MAX_FILE_BYTES = 262144;

	/** Text file types eligible for copies. */
	private const TEXT_EXTENSIONS = array( 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'inc', 'js', 'mjs', 'css', 'html', 'htm', 'xhtml', 'twig', 'tpl', 'json', 'xml', 'svg', 'txt', 'ini', 'htaccess', 'conf', 'config', 'env', 'yml', 'yaml', 'sh', 'pl', 'py', 'md' );

	private ?int $used = null;

	public function __construct( private Tables $tables ) {}

	public function table(): string {
		return $this->tables->name( Tables::FILE_SNAPSHOTS );
	}

	public static function eligible( string $path, int $size ): bool {
		if ( $size <= 0 || $size > self::MAX_FILE_BYTES ) {
			return false;
		}
		$name = strtolower( basename( $path ) );
		if ( in_array( $name, array( '.htaccess', '.user.ini', 'web.config' ), true ) || str_starts_with( $name, '.env' ) ) {
			return true;
		}
		return in_array( Scope::extension( $path ), self::TEXT_EXTENSIONS, true );
	}

	public function has( string $sha256 ): bool {
		global $wpdb;
		if ( '' === $sha256 ) {
			return false;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (bool) $wpdb->get_var( $wpdb->prepare( 'SELECT 1 FROM %i WHERE sha256 = %s', $this->table(), $sha256 ) );
	}

	/**
	 * Store a copy of a file if it qualifies and fits within the limit.
	 *
	 * @return bool True when a copy exists afterwards.
	 */
	public function store( string $path, string $sha256, int $limit_bytes ): bool {
		global $wpdb;
		if ( '' === $sha256 || ! self::eligible( $path, (int) @filesize( $path ) ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Vanished file.
			return false;
		}
		if ( $this->has( $sha256 ) ) {
			return true;
		}
		if ( $this->used() >= $limit_bytes ) {
			return false;
		}
		$raw = @file_get_contents( $path, false, null, 0, self::MAX_FILE_BYTES + 1 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file read, unreadable files are skipped.
		if ( ! is_string( $raw ) || strlen( $raw ) > self::MAX_FILE_BYTES || str_contains( substr( $raw, 0, 8192 ), "\0" ) ) {
			return false;
		}
		// The copy must belong to the hash it is stored under.
		if ( ! hash_equals( $sha256, hash( 'sha256', $raw ) ) ) {
			return false;
		}
		$redacted   = SecretRedactor::redact( $raw, $path );
		$compressed = gzcompress( $redacted['content'], 6 );
		if ( false === $compressed ) {
			return false;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$ok = $wpdb->query(
			$wpdb->prepare(
				'INSERT IGNORE INTO %i (sha256, size, stored_size, redacted, content, created_at) VALUES (%s, %d, %d, %d, %s, %s)',
				$this->table(),
				$sha256,
				strlen( $raw ),
				strlen( $compressed ),
				$redacted['count'] > 0 ? 1 : 0,
				$compressed,
				current_time( 'mysql', true )
			)
		);
		if ( $ok ) {
			$this->used = $this->used() + strlen( $compressed );
		}
		return (bool) $ok;
	}

	/**
	 * @return array{content: string, redacted: bool}|null
	 */
	public function load( string $sha256 ): ?array {
		global $wpdb;
		if ( '' === $sha256 ) {
			return null;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT content, redacted FROM %i WHERE sha256 = %s', $this->table(), $sha256 ), ARRAY_A );
		if ( ! is_array( $row ) ) {
			return null;
		}
		$content = @gzuncompress( (string) $row['content'] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Corrupt rows are treated as missing.
		if ( false === $content ) {
			return null;
		}
		return array(
			'content'  => $content,
			'redacted' => (bool) $row['redacted'],
		);
	}

	public function used(): int {
		global $wpdb;
		if ( null === $this->used ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$this->used = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COALESCE(SUM(stored_size), 0) FROM %i', $this->table() ) );
		}
		return $this->used;
	}

	public function count(): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $this->table() ) );
	}

	/**
	 * Delete copies nothing refers to any more.
	 */
	public function prune( string $index_table, string $changes_table ): int {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$deleted    = (int) $wpdb->query(
			$wpdb->prepare(
				"DELETE s FROM %i s WHERE NOT EXISTS (SELECT 1 FROM %i i WHERE i.base_sha256 = s.sha256) AND NOT EXISTS (SELECT 1 FROM %i c WHERE c.status IN ('open','investigating') AND (c.old_sha256 = s.sha256 OR c.new_sha256 = s.sha256)) AND NOT EXISTS (SELECT 1 FROM %i i2 WHERE i2.cur_sha256 = s.sha256)",
				$this->table(),
				$index_table,
				$changes_table,
				$index_table
			)
		);
		$this->used = null;
		return $deleted;
	}

	public function truncate(): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', $this->table() ) );
		$this->used = null;
	}
}
