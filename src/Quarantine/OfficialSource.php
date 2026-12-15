<?php
/**
 * Official, verified copies of WordPress core files and WordPress.org plugin
 * files ("restore from a trusted source").
 *
 * The file is downloaded from the WordPress.org source repository for the
 * exact version installed and accepted only if it matches the official
 * checksum (MD5 for core, published by api.wordpress.org; SHA-256 for
 * plugins, published by downloads.wordpress.org). Themes, premium plugins
 * and must-use plugins have no public checksums, so no official copy is
 * offered for them.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Quarantine;

use NsolSecurityMonitor\Core\Paths;

use NsolSecurityMonitor\Integrity\OfficialChecksums;
use NsolSecurityMonitor\Scanner\CoreIntegrity;

defined( 'ABSPATH' ) || exit;

final class OfficialSource {

	private const MAX_BYTES = 16 * 1048576;
	private const VERSION   = '/^[0-9A-Za-z.\-+_]{1,40}$/';

	private ?CoreIntegrity $core = null;

	/**
	 * Where an official copy of this file would come from.
	 *
	 * @return array{kind: string, label: string, version: string, rel: string, slug: string, urls: list<string>, md5: string, sha256: list<string>}|null
	 */
	public function locate( string $abs ): ?array {
		$abs  = wp_normalize_path( $abs );
		$root = trailingslashit( Paths::core_root() );

		$plugins = trailingslashit( Paths::plugins_dir() );
		if ( str_starts_with( $abs, $plugins ) ) {
			return $this->locate_plugin( $abs, $plugins );
		}
		$content = trailingslashit( Paths::content_dir() );
		if ( ! str_starts_with( $abs, $root ) || str_starts_with( $abs, $content ) ) {
			return null;
		}
		$core = $this->core();
		$md5  = null === $core ? null : $core->expected( $abs );
		$rel  = substr( $abs, strlen( $root ) );
		if ( null === $core || null === $md5 || ! preg_match( self::VERSION, $core->version() ) || ! self::safe_rel( $rel ) ) {
			return null;
		}
		return array(
			'kind'    => 'core',
			/* translators: %s: WordPress version. */
			'label'   => sprintf( __( 'WordPress %s', 'nsol-security-monitor' ), $core->version() ),
			'version' => $core->version(),
			'rel'     => $rel,
			'slug'    => '',
			'urls'    => array( 'https://core.svn.wordpress.org/tags/' . rawurlencode( $core->version() ) . '/' . self::encode( $rel ) ),
			'md5'     => $md5,
			'sha256'  => array(),
		);
	}

	/**
	 * Download the official copy and verify it.
	 *
	 * @param array{kind: string, label: string, version: string, rel: string, slug: string, urls: list<string>, md5: string, sha256: list<string>} $loc Result of locate().
	 */
	public function fetch( array $loc ): string|\WP_Error {
		$last = new \WP_Error( 'nsolsm_official_unavailable', __( 'The official copy could not be downloaded from WordPress.org.', 'nsol-security-monitor' ) );
		foreach ( $loc['urls'] as $url ) {
			$response = wp_safe_remote_get(
				$url,
				array(
					'timeout'             => 20,
					'limit_response_size' => self::MAX_BYTES,
				)
			);
			if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
				continue;
			}
			$body = (string) wp_remote_retrieve_body( $response );
			if ( self::matches( $body, $loc ) ) {
				return $body;
			}
			$last = new \WP_Error( 'nsolsm_official_mismatch', __( 'The downloaded file did not match the official checksum, so it was not used.', 'nsol-security-monitor' ) );
		}
		return $last;
	}

	/**
	 * Whether content matches the official checksum.
	 *
	 * @param array{md5: string, sha256: list<string>} $loc Location.
	 */
	public static function matches( string $body, array $loc ): bool {
		if ( '' !== $loc['md5'] ) {
			return hash_equals( strtolower( $loc['md5'] ), md5( $body ) );
		}
		return $loc['sha256'] && in_array( hash( 'sha256', $body ), array_map( 'strtolower', $loc['sha256'] ), true );
	}

	/**
	 * Whether the file on disk already matches the official copy.
	 *
	 * @param array{md5: string, sha256: list<string>} $loc Location.
	 */
	public static function file_matches( string $abs, array $loc ): bool {
		if ( ! is_file( $abs ) ) {
			return false;
		}
		if ( '' !== $loc['md5'] ) {
			return hash_equals( strtolower( $loc['md5'] ), (string) @md5_file( $abs ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file does not match.
		}
		return in_array( (string) @hash_file( 'sha256', $abs ), array_map( 'strtolower', $loc['sha256'] ), true ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file does not match.
	}

	/**
	 * @return array{kind: string, label: string, version: string, rel: string, slug: string, urls: list<string>, md5: string, sha256: list<string>}|null
	 */
	private function locate_plugin( string $abs, string $plugins ): ?array {
		$rel_all = substr( $abs, strlen( $plugins ) );
		if ( ! str_contains( $rel_all, '/' ) ) {
			return null;
		}
		$folder = strstr( $rel_all, '/', true );
		$rel    = substr( $rel_all, strlen( $folder ) + 1 );
		$slug   = OfficialChecksums::wporg_plugins()[ $folder ] ?? '';
		if ( '' === $slug || ! self::safe_rel( $rel ) ) {
			return null;
		}
		if ( ! function_exists( 'get_plugins' ) ) {
			\NsolSecurityMonitor\Core\Paths::admin_include( 'plugin.php' );
		}
		$version = '';
		foreach ( get_plugins() as $file => $data ) {
			if ( str_starts_with( (string) $file, $folder . '/' ) ) {
				$version = (string) ( $data['Version'] ?? '' );
				break;
			}
		}
		if ( ! preg_match( self::VERSION, $version ) ) {
			return null;
		}
		$checksums = new OfficialChecksums( null, array(), true, untrailingslashit( $plugins ) );
		$sums      = $checksums->plugin_sums( $slug, $version );
		if ( null === $sums || empty( $sums[ $rel ] ) ) {
			return null;
		}
		$base = 'https://plugins.svn.wordpress.org/' . rawurlencode( $slug ) . '/';
		return array(
			'kind'    => 'plugin',
			/* translators: 1: plugin slug, 2: version. */
			'label'   => sprintf( __( '%1$s %2$s from WordPress.org', 'nsol-security-monitor' ), $slug, $version ),
			'version' => $version,
			'rel'     => $rel,
			'slug'    => $slug,
			'urls'    => array( $base . 'tags/' . rawurlencode( $version ) . '/' . self::encode( $rel ), $base . 'trunk/' . self::encode( $rel ) ),
			'md5'     => '',
			'sha256'  => array_values( array_map( 'strval', $sums[ $rel ] ) ),
		);
	}

	private function core(): ?CoreIntegrity {
		if ( null === $this->core ) {
			$core = new CoreIntegrity();
			if ( ! $core->load() ) {
				return null;
			}
			$this->core = $core;
		}
		return $this->core;
	}

	private static function safe_rel( string $rel ): bool {
		return '' !== $rel && ! str_contains( $rel, '..' ) && ! str_contains( $rel, "\0" ) && ! str_starts_with( $rel, '/' );
	}

	private static function encode( string $rel ): string {
		return implode( '/', array_map( 'rawurlencode', explode( '/', $rel ) ) );
	}
}
