<?php
/**
 * Path containment checks for every filesystem operation.
 *
 * Never trust a path that came from a request, a database row or scan
 * metadata. Resolve it with realpath and require it to sit inside an allowed
 * root. Stream wrappers (phar://, php://, data:// ...) and NUL bytes are
 * rejected before any filesystem function sees the value, which also closes
 * phar-deserialization tricks via file_exists() and friends.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Security;

use NsolSecurityMonitor\Core\Paths;

defined( 'ABSPATH' ) || exit;

final class SafePath {

	/**
	 * Cheap syntactic rejection, safe to call before touching the filesystem.
	 */
	public static function is_syntactically_safe( string $path ): bool {
		if ( '' === $path || strlen( $path ) > 4096 ) {
			return false;
		}
		if ( str_contains( $path, "\0" ) ) {
			return false;
		}
		// Any scheme-like prefix ("phar://", "php://", "data:", "C:" is allowed on Windows only).
		if ( preg_match( '#^[a-zA-Z][a-zA-Z0-9+.\-]*://#', $path ) ) {
			return false;
		}
		if ( preg_match( '#^(data|expect|glob|zip|compress\.[a-z0-9]+):#i', $path ) ) {
			return false;
		}
		return true;
	}

	/**
	 * Resolve an existing path and ensure it is inside one of the roots.
	 *
	 * @param string   $path  Absolute or root-relative path.
	 * @param string[] $roots Allowed root directories.
	 * @return string|null Canonical path, or null when unsafe / outside roots / missing.
	 */
	public static function resolve_within( string $path, array $roots ): ?string {
		if ( ! self::is_syntactically_safe( $path ) ) {
			return null;
		}
		$real = realpath( $path );
		if ( false === $real ) {
			return null;
		}
		return self::is_within( $real, $roots ) ? $real : null;
	}

	/**
	 * Validate a path that may not exist yet (e.g. a restore destination):
	 * its parent directory must exist and be inside a root, and the file name
	 * must be a plain name.
	 *
	 * @param string[] $roots Allowed root directories.
	 */
	public static function resolve_new_within( string $path, array $roots ): ?string {
		if ( ! self::is_syntactically_safe( $path ) ) {
			return null;
		}
		$name = basename( $path );
		if ( '' === $name || '.' === $name || '..' === $name || str_contains( $name, '/' ) || str_contains( $name, '\\' ) ) {
			return null;
		}
		$parent = realpath( dirname( $path ) );
		if ( false === $parent || ! self::is_within( $parent, $roots ) ) {
			return null;
		}
		return rtrim( $parent, '/\\' ) . DIRECTORY_SEPARATOR . $name;
	}

	/**
	 * @param string[] $roots Allowed roots (resolved with realpath).
	 */
	public static function is_within( string $real_path, array $roots ): bool {
		foreach ( $roots as $root ) {
			$root_real = realpath( $root );
			if ( false === $root_real ) {
				continue;
			}
			$root_real = rtrim( $root_real, '/\\' );
			if ( $real_path === $root_real || str_starts_with( $real_path, $root_real . DIRECTORY_SEPARATOR ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Path relative to the WordPress folder for display, so absolute server paths are not
	 * exposed in the UI or notifications.
	 */
	public static function relative_to_abspath( string $path ): string {
		$path = wp_normalize_path( $path );
		$core = Paths::core_root();
		foreach ( array( $core, (string) realpath( $core ) ) as $root ) {
			$root = trailingslashit( wp_normalize_path( $root ) );
			if ( '/' !== $root && str_starts_with( $path, $root ) ) {
				return substr( $path, strlen( $root ) );
			}
		}
		return basename( $path );
	}
}
