<?php
/**
 * Reference hashes published by WordPress.org.
 *
 * - WordPress core: md5 checksums from api.wordpress.org (CoreIntegrity).
 * - Plugins from the WordPress.org directory: md5/sha256 checksums from
 *   downloads.wordpress.org/plugin-checksums/{slug}/{version}.json. Only
 *   plugins that WordPress's own update check identified as WordPress.org
 *   plugins are looked up, so names of premium or custom plugins are never
 *   sent anywhere.
 * - Themes, must-use plugins, drop-ins and uploads have no public checksums;
 *   they are compared with the local baseline only and never reported as
 *   "verified".
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Integrity;

use NsolSecurityMonitor\Scanner\CoreIntegrity;

defined( 'ABSPATH' ) || exit;

final class OfficialChecksums {

	public const MATCH       = 'match';
	public const MISMATCH    = 'mismatch';
	public const UNLISTED    = 'unlisted';
	public const NONE        = 'none';
	public const UNAVAILABLE = 'unavailable';

	private const ENDPOINT    = 'https://downloads.wordpress.org/plugin-checksums/%s/%s.json';
	private const CACHE_TTL   = WEEK_IN_SECONDS;
	private const MISSING_TTL = DAY_IN_SECONDS;
	private const ERROR_TTL   = HOUR_IN_SECONDS;
	private const MAX_BYTES   = 16 * 1048576;

	/** @var array<string, array<string, list<string>>|false> "slug|version" => relative path => sha256 list */
	private array $plugins = array();

	/** @var array<string, string> "slug|version" => status (ok, missing, error) */
	private array $status = array();

	/**
	 * @param CoreIntegrity|null    $core         Loaded core checksums, or null when unavailable.
	 * @param array<string, string> $wporg        Plugin folder => WordPress.org slug.
	 * @param bool                  $allow_remote Whether plugin checksums may be downloaded.
	 * @param string                $plugins_dir  Normalized plugins directory.
	 */
	public function __construct(
		private ?CoreIntegrity $core,
		private array $wporg,
		private bool $allow_remote,
		private string $plugins_dir
	) {}

	/**
	 * Plugin folders that WordPress's update check knows as WordPress.org plugins.
	 *
	 * @return array<string, string> Folder => slug.
	 */
	public static function wporg_plugins(): array {
		$transient = get_site_transient( 'update_plugins' );
		if ( ! is_object( $transient ) ) {
			return array();
		}
		$out = array();
		foreach ( array( 'response', 'no_update' ) as $key ) {
			$list = isset( $transient->$key ) && is_array( $transient->$key ) ? $transient->$key : array();
			foreach ( $list as $file => $info ) {
				$info = (array) $info;
				$id   = isset( $info['id'] ) ? (string) $info['id'] : '';
				$slug = isset( $info['slug'] ) ? (string) $info['slug'] : '';
				if ( ! str_starts_with( $id, 'w.org/plugins/' ) || '' === $slug || ! str_contains( (string) $file, '/' ) ) {
					continue;
				}
				if ( preg_match( '/^[a-z0-9][a-z0-9\-]*$/', $slug ) ) {
					$out[ strstr( (string) $file, '/', true ) ] = $slug;
				}
			}
		}
		return $out;
	}

	/**
	 * Compare a file with its official reference.
	 *
	 * @param array{area: string, source: string, version: string, slug: string} $info Classification.
	 * @return array{state: string, ref: string}
	 */
	public function verify( string $abs, string $sha256, array $info ): array {
		if ( in_array( $info['area'], array( Scope::AREA_CORE, Scope::AREA_ROOT ), true ) ) {
			if ( null === $this->core ) {
				return array(
					'state' => self::UNAVAILABLE,
					'ref'   => 'core',
				);
			}
			$check = $this->core->check( $abs );
			$map   = array(
				CoreIntegrity::STATE_MATCH    => self::MATCH,
				CoreIntegrity::STATE_MODIFIED => self::MISMATCH,
				CoreIntegrity::STATE_UNKNOWN  => self::UNLISTED,
				CoreIntegrity::STATE_NOT_CORE => self::NONE,
			);
			$state = $map[ $check['state'] ] ?? self::NONE;
			return array(
				'state' => $state,
				'ref'   => self::NONE === $state ? '' : 'core',
			);
		}
		if ( Scope::AREA_PLUGIN === $info['area'] ) {
			$sums = $this->plugin_sums_for( $info );
			if ( null === $sums ) {
				return array(
					'state' => isset( $this->wporg[ $info['slug'] ] ) ? self::UNAVAILABLE : self::NONE,
					'ref'   => isset( $this->wporg[ $info['slug'] ] ) ? 'wporg' : '',
				);
			}
			$rel = $this->plugin_relative( $abs, $info['slug'] );
			if ( ! isset( $sums[ $rel ] ) ) {
				return array(
					'state' => self::UNLISTED,
					'ref'   => 'wporg',
				);
			}
			return array(
				'state' => '' !== $sha256 && in_array( strtolower( $sha256 ), $sums[ $rel ], true ) ? self::MATCH : self::MISMATCH,
				'ref'   => 'wporg',
			);
		}
		return array(
			'state' => self::NONE,
			'ref'   => '',
		);
	}

	/**
	 * Whether a (deleted) file is part of the official release of the version
	 * now installed.
	 *
	 * @param array{area: string, source: string, version: string, slug: string} $info Classification.
	 * @return bool|null Null when there is no reference.
	 */
	public function listed( string $abs, array $info ): ?bool {
		if ( in_array( $info['area'], array( Scope::AREA_CORE, Scope::AREA_ROOT ), true ) ) {
			return null === $this->core ? null : $this->core->has( $abs );
		}
		if ( Scope::AREA_PLUGIN === $info['area'] ) {
			$sums = $this->plugin_sums_for( $info );
			return null === $sums ? null : isset( $sums[ $this->plugin_relative( $abs, $info['slug'] ) ] );
		}
		return null;
	}

	/**
	 * Whether a plugin folder has a WordPress.org reference.
	 */
	public function is_wporg_plugin( string $folder ): bool {
		return isset( $this->wporg[ $folder ] );
	}

	public function wporg_slug( string $folder ): string {
		return $this->wporg[ $folder ] ?? '';
	}

	/**
	 * Lookup results for the scan report.
	 *
	 * @return array<string, string> "slug version" => ok|missing|error
	 */
	public function status(): array {
		$out = array();
		foreach ( $this->status as $key => $status ) {
			$out[ str_replace( '|', ' ', $key ) ] = $status;
		}
		return $out;
	}

	/**
	 * @param array{area: string, source: string, version: string, slug: string} $info Classification.
	 * @return array<string, list<string>>|null
	 */
	private function plugin_sums_for( array $info ): ?array {
		if ( ! isset( $this->wporg[ $info['slug'] ] ) || '' === $info['version'] ) {
			return null;
		}
		return $this->plugin_sums( $this->wporg[ $info['slug'] ], $info['version'] );
	}

	/**
	 * @return array<string, list<string>>|null Relative path => accepted sha256 values.
	 */
	public function plugin_sums( string $slug, string $version ): ?array {
		$key = $slug . '|' . $version;
		if ( array_key_exists( $key, $this->plugins ) ) {
			return false === $this->plugins[ $key ] ? null : $this->plugins[ $key ];
		}
		$cache_key = 'nsolsm_plugin_sums_' . md5( $key );
		$cached    = get_site_transient( $cache_key );
		if ( is_array( $cached ) && isset( $cached['files'] ) && is_array( $cached['files'] ) ) {
			$this->status[ $key ]  = 'ok';
			$this->plugins[ $key ] = $cached['files'];
			return $cached['files'];
		}
		if ( is_array( $cached ) && isset( $cached['status'] ) ) {
			$this->status[ $key ]  = (string) $cached['status'];
			$this->plugins[ $key ] = false;
			return null;
		}
		if ( ! $this->allow_remote || ! preg_match( '/^[a-z0-9][a-z0-9\-]*$/', $slug ) || ! preg_match( '/^[0-9A-Za-z.\-+_]{1,40}$/', $version ) ) {
			$this->plugins[ $key ] = false;
			return null;
		}

		$response = wp_safe_remote_get(
			sprintf( self::ENDPOINT, rawurlencode( $slug ), rawurlencode( $version ) ),
			array(
				'timeout'             => 10,
				'limit_response_size' => self::MAX_BYTES,
			)
		);
		$code     = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
		if ( 200 !== $code ) {
			$status = 404 === $code ? 'missing' : 'error';
			set_site_transient( $cache_key, array( 'status' => $status ), 'missing' === $status ? self::MISSING_TTL : self::ERROR_TTL );
			$this->status[ $key ]  = $status;
			$this->plugins[ $key ] = false;
			return null;
		}
		$files = self::parse( (string) wp_remote_retrieve_body( $response ) );
		if ( null === $files ) {
			set_site_transient( $cache_key, array( 'status' => 'error' ), self::ERROR_TTL );
			$this->status[ $key ]  = 'error';
			$this->plugins[ $key ] = false;
			return null;
		}
		set_site_transient( $cache_key, array( 'files' => $files ), self::CACHE_TTL );
		$this->status[ $key ]  = 'ok';
		$this->plugins[ $key ] = $files;
		return $files;
	}

	/**
	 * Parse a plugin checksum document.
	 *
	 * @return array<string, list<string>>|null
	 */
	public static function parse( string $json ): ?array {
		$data = json_decode( $json, true );
		if ( ! is_array( $data ) || ! isset( $data['files'] ) || ! is_array( $data['files'] ) ) {
			return null;
		}
		$out = array();
		foreach ( $data['files'] as $rel => $sums ) {
			if ( ! is_string( $rel ) || ! is_array( $sums ) || ! isset( $sums['sha256'] ) ) {
				continue;
			}
			$values = array();
			foreach ( (array) $sums['sha256'] as $v ) {
				if ( is_string( $v ) && preg_match( '/^[a-f0-9]{64}$/i', $v ) ) {
					$values[] = strtolower( $v );
				}
			}
			if ( $values ) {
				$out[ ltrim( str_replace( '\\', '/', $rel ), '/' ) ] = $values;
			}
		}
		return $out ? $out : null;
	}

	private function plugin_relative( string $abs, string $folder ): string {
		$prefix = $this->plugins_dir . '/' . $folder . '/';
		return str_starts_with( $abs, $prefix ) ? substr( $abs, strlen( $prefix ) ) : basename( $abs );
	}
}
