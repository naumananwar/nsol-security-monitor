<?php
/**
 * Verifies WordPress core files against the official checksums.
 *
 * Checksums come from api.wordpress.org through core's own
 * get_core_checksums() and are cached for a week. When they cannot be
 * fetched (offline site, blocked outbound requests, unreleased version),
 * core verification is reported as unavailable; nothing is guessed.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Scanner;

use NsolSecurityMonitor\Core\Paths;

defined( 'ABSPATH' ) || exit;

final class CoreIntegrity {

	public const RULE_MODIFIED = 'NSM-CORE-MODIFIED';
	public const RULE_MISSING  = 'NSM-CORE-MISSING';
	public const RULE_UNKNOWN  = 'NSM-CORE-UNKNOWN';

	public const STATE_MATCH    = 'match';
	public const STATE_MODIFIED = 'modified';
	public const STATE_UNKNOWN  = 'unknown';
	public const STATE_NOT_CORE = 'not_core';

	private const CACHE_TTL   = WEEK_IN_SECONDS;
	private const FAILURE_TTL = 15 * MINUTE_IN_SECONDS;

	/** Files people commonly delete on purpose; their absence is not reported. */
	private const MISSING_IGNORED = array( 'wp-config-sample.php' );

	/** @var array<string, string>|null relative path => md5 */
	private ?array $sums = null;

	private string $error = '';

	/** Name of the content folder inside the official WordPress download. */
	private const PACKAGE_CONTENT_DIR = 'wp-content/';

	private string $root;

	public function __construct( private string $version = '', private string $locale = '' ) {
		$this->root = trailingslashit( Paths::core_root() );
		if ( '' === $this->version ) {
			$this->version = (string) get_bloginfo( 'version' );
		}
		if ( '' === $this->locale ) {
			global $wp_local_package;
			$this->locale = is_string( $wp_local_package ) && '' !== $wp_local_package ? $wp_local_package : 'en_US';
		}
	}

	/**
	 * Load checksums from cache, fetching them when needed.
	 */
	public function load( bool $allow_remote = true ): bool {
		if ( null !== $this->sums ) {
			return true;
		}
		$key    = 'nsolsm_core_sums_' . md5( $this->version . '|' . $this->locale );
		$cached = get_site_transient( $key );
		if ( is_array( $cached ) && isset( $cached['sums'] ) && is_array( $cached['sums'] ) ) {
			$this->sums = $cached['sums'];
			return true;
		}
		if ( is_array( $cached ) && isset( $cached['error'] ) ) {
			$this->error = (string) $cached['error'];
			return false;
		}
		if ( ! $allow_remote ) {
			$this->error = 'not_cached';
			return false;
		}

		if ( ! function_exists( 'get_core_checksums' ) ) {
			\NsolSecurityMonitor\Core\Paths::admin_include( 'update.php' );
		}
		$sums = get_core_checksums( $this->version, $this->locale );
		if ( ! is_array( $sums ) && 'en_US' !== $this->locale ) {
			$sums = get_core_checksums( $this->version, 'en_US' );
		}
		if ( ! is_array( $sums ) || ! $sums ) {
			$this->error = 'unavailable';
			set_site_transient( $key, array( 'error' => $this->error ), self::FAILURE_TTL );
			return false;
		}

		$clean = array();
		foreach ( $sums as $file => $md5 ) {
			$file = (string) $file;
			// Checksum keys are paths inside the official WordPress download, not
			// on this server. Its bundled default themes and plugins (under the
			// package's content folder) are updated or deleted freely by sites.
			if ( str_starts_with( $file, self::PACKAGE_CONTENT_DIR ) || ! is_string( $md5 ) || 32 !== strlen( $md5 ) ) {
				continue;
			}
			$clean[ $file ] = strtolower( $md5 );
		}
		$this->sums = $clean;
		set_site_transient( $key, array( 'sums' => $clean ), self::CACHE_TTL );
		return true;
	}

	public function available(): bool {
		return null !== $this->sums;
	}

	public function error(): string {
		return $this->error;
	}

	public function version(): string {
		return $this->version;
	}

	public function locale(): string {
		return $this->locale;
	}

	public function count(): int {
		return null === $this->sums ? 0 : count( $this->sums );
	}

	/**
	 * Path relative to the WordPress root, or null when outside it.
	 */
	public function relative( string $abs ): ?string {
		$abs = wp_normalize_path( $abs );
		return str_starts_with( $abs, $this->root ) ? substr( $abs, strlen( $this->root ) ) : null;
	}

	/**
	 * Compare one file with the reference.
	 *
	 * @return array{state: string, expected?: string, actual?: string}
	 */
	public function check( string $abs ): array {
		$rel = $this->relative( $abs );
		if ( null === $this->sums || null === $rel ) {
			return array( 'state' => self::STATE_NOT_CORE );
		}
		if ( isset( $this->sums[ $rel ] ) ) {
			$actual = (string) @md5_file( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable files are reported as modified with an empty hash.
			if ( '' !== $actual && hash_equals( $this->sums[ $rel ], $actual ) ) {
				return array( 'state' => self::STATE_MATCH );
			}
			return array(
				'state'    => self::STATE_MODIFIED,
				'expected' => $this->sums[ $rel ],
				'actual'   => $actual,
			);
		}
		$abs = $this->root . $rel;
		if ( Paths::within( $abs, Paths::admin_dir() ) || Paths::within( $abs, Paths::includes_dir() ) ) {
			return array( 'state' => self::STATE_UNKNOWN );
		}
		return array( 'state' => self::STATE_NOT_CORE );
	}

	/**
	 * Official MD5 of a core file, or null when it is not part of the release.
	 */
	public function expected( string $abs ): ?string {
		$rel = $this->relative( $abs );
		return null === $this->sums || null === $rel ? null : ( $this->sums[ $rel ] ?? null );
	}

	/**
	 * Whether a file is part of the official release.
	 *
	 * @return bool|null Null when checksums are not loaded or the path is outside WordPress.
	 */
	public function has( string $abs ): ?bool {
		$rel = $this->relative( $abs );
		if ( null === $this->sums || null === $rel ) {
			return null;
		}
		return isset( $this->sums[ $rel ] );
	}

	/**
	 * Official core PHP files that are not on disk.
	 *
	 * @return list<string> Absolute paths.
	 */
	public function missing(): array {
		if ( null === $this->sums ) {
			return array();
		}
		$out = array();
		foreach ( array_keys( $this->sums ) as $rel ) {
			if ( ! str_ends_with( $rel, '.php' ) || in_array( $rel, self::MISSING_IGNORED, true ) ) {
				continue;
			}
			if ( ! file_exists( $this->root . $rel ) ) {
				$out[] = $this->root . $rel;
			}
		}
		return $out;
	}

	/**
	 * @param array{expected?: string, actual?: string} $check Result of check().
	 */
	public function modified_finding( string $abs, array $check ): Finding {
		$is_php = str_ends_with( strtolower( $abs ), '.php' );
		return new Finding(
			self::RULE_MODIFIED,
			'integrity',
			Classification::INTEGRITY_MISMATCH,
			$is_php ? Classification::SEVERITY_HIGH : Classification::SEVERITY_MEDIUM,
			100,
			__( 'Modified WordPress core file', 'nsol-security-monitor' ),
			/* translators: %s: WordPress version. */
			sprintf( __( 'This file differs from the official WordPress %s release. Core files should never be edited; changes are lost on update and are a common place to hide malicious code. Any other findings for this file show what the change contains.', 'nsol-security-monitor' ), $this->version ),
			__( 'Restore the original file: reinstall WordPress from Dashboard > Updates ("Re-install version"), or replace this file with the copy from the official release. Check other findings for this file first if you want to know what was changed.', 'nsol-security-monitor' ),
			array(
				array(
					'type'     => 'checksum',
					'detail'   => 'md5',
					'expected' => $check['expected'] ?? '',
					'actual'   => $check['actual'] ?? '',
					'version'  => $this->version,
					'locale'   => $this->locale,
				),
			)
		);
	}

	public function missing_finding( string $abs ): Finding {
		return new Finding(
			self::RULE_MISSING,
			'integrity',
			Classification::INTEGRITY_MISMATCH,
			Classification::SEVERITY_LOW,
			100,
			__( 'Missing WordPress core file', 'nsol-security-monitor' ),
			/* translators: %s: WordPress version. */
			sprintf( __( 'This file is part of the official WordPress %s release but is not on disk. It may have been removed on purpose (some hardening guides suggest it), lost in a failed update, or deleted by someone else.', 'nsol-security-monitor' ), $this->version ),
			__( 'If you did not remove it deliberately, reinstall WordPress from Dashboard > Updates ("Re-install version"). If you removed it on purpose, mark this finding as ignored.', 'nsol-security-monitor' ),
			array(
				array(
					'type'    => 'checksum',
					'detail'  => 'missing',
					'version' => $this->version,
				),
			)
		);
	}

	public function unknown_finding( string $abs ): Finding {
		$is_php = (bool) preg_match( '/\.(php\d?|phtml|phar|inc)$/i', $abs );
		return new Finding(
			self::RULE_UNKNOWN,
			'integrity',
			Classification::UNKNOWN_FILE,
			$is_php ? Classification::SEVERITY_MEDIUM : Classification::SEVERITY_LOW,
			90,
			__( 'Unexpected file in a WordPress core folder', 'nsol-security-monitor' ),
			/* translators: %s: WordPress version. */
			sprintf( __( 'This file is not part of WordPress %s, yet it sits in wp-admin or wp-includes. Those folders are replaced on every update, so nothing legitimate should add files there. Leftovers from an old version are possible; attackers also hide files here.', 'nsol-security-monitor' ), $this->version ),
			__( 'Check whether you or a developer put this file here. If not, review its contents (see other findings for this file) and remove it, or reinstall WordPress to get clean core folders.', 'nsol-security-monitor' ),
			array(
				array(
					'type'    => 'checksum',
					'detail'  => 'not_in_release',
					'version' => $this->version,
				),
			)
		);
	}
}
