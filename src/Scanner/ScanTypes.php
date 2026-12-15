<?php
/**
 * Scan type definitions ("profiles").
 *
 * A profile is a list of roots to walk plus flags. Every scan type is built
 * from the same pipeline; types differ only in scope.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Scanner;

use NsolSecurityMonitor\Core\Paths;

defined( 'ABSPATH' ) || exit;

final class ScanTypes {

	public const QUICK    = 'quick';
	public const FULL     = 'full';
	public const CORE     = 'core';
	public const PLUGINS  = 'plugins';
	public const THEMES   = 'themes';
	public const UPLOADS  = 'uploads';
	public const CUSTOM   = 'custom';
	public const TARGETED = 'targeted';

	/**
	 * @return list<string>
	 */
	public static function all(): array {
		return array( self::QUICK, self::FULL, self::CORE, self::PLUGINS, self::THEMES, self::UPLOADS, self::CUSTOM, self::TARGETED );
	}

	/**
	 * @return array<string, string>
	 */
	public static function labels(): array {
		return array(
			self::QUICK    => __( 'Quick scan', 'nsol-security-monitor' ),
			self::FULL     => __( 'Full website scan', 'nsol-security-monitor' ),
			self::CORE     => __( 'WordPress core scan', 'nsol-security-monitor' ),
			self::PLUGINS  => __( 'Plugin scan', 'nsol-security-monitor' ),
			self::THEMES   => __( 'Theme scan', 'nsol-security-monitor' ),
			self::UPLOADS  => __( 'Uploads scan', 'nsol-security-monitor' ),
			self::CUSTOM   => __( 'Custom directory scan', 'nsol-security-monitor' ),
			self::TARGETED => __( 'Targeted file scan', 'nsol-security-monitor' ),
		);
	}

	/**
	 * Label for any job type in the scans table, including file integrity checks.
	 */
	public static function label( string $type ): string {
		if ( 'integrity' === $type ) {
			return __( 'File integrity check', 'nsol-security-monitor' );
		}
		return self::labels()[ $type ] ?? $type;
	}

	/**
	 * Roots for a scan type.
	 *
	 * Each root: path (absolute), recursive, key (short label stored per item),
	 * mtime_filter (only files modified since a cutoff; quick scans).
	 *
	 * @param list<string> $paths Absolute, already validated paths for custom/targeted scans.
	 * @return list<array{path: string, recursive: bool, key: string, mtime_filter: bool}>
	 */
	public static function roots( string $type, array $paths = array() ): array {
		$upload = Paths::uploads_basedir();

		$core    = array(
			self::root( Paths::core_root(), false, 'core' ),
			self::root( Paths::admin_dir(), true, 'core' ),
			self::root( Paths::includes_dir(), true, 'core' ),
		);
		$plugins = array(
			self::root( Paths::plugins_dir(), true, 'plugins' ),
			self::root( Paths::mu_plugins_dir(), true, 'mu-plugins' ),
		);
		$themes  = array_map( static fn( string $dir ) => self::root( $dir, true, 'themes' ), Paths::theme_roots() );
		$upl     = '' !== $upload ? array( self::root( $upload, true, 'uploads' ) ) : array();

		switch ( $type ) {
			case self::QUICK:
				$quick = array();
				foreach ( array_merge( $plugins, $themes ) as $r ) {
					$r['mtime_filter'] = true;
					$quick[]           = $r;
				}
				$content                 = self::root( Paths::content_dir(), false, 'content' );
				$content['mtime_filter'] = true;
				return array_merge( $core, $quick, array( $content ), $upl );
			case self::CORE:
				return $core;
			case self::PLUGINS:
				return $plugins;
			case self::THEMES:
				return $themes;
			case self::UPLOADS:
				return $upl;
			case self::CUSTOM:
				return array_map( static fn( string $p ) => self::root( $p, true, 'custom' ), $paths );
			case self::TARGETED:
				return array_map( static fn( string $p ) => self::root( $p, false, 'targeted' ), $paths );
			case self::FULL:
			default:
				// The WordPress folder plus content, plugin, theme and uploads
				// folders configured elsewhere; nested folders are walked once.
				return array_map( static fn( string $dir ) => self::root( $dir, true, 'full' ), Paths::site_roots() );
		}
	}

	/**
	 * Whether a scan type verifies WordPress core against official checksums.
	 */
	public static function checks_core( string $type ): bool {
		return in_array( $type, array( self::QUICK, self::FULL, self::CORE ), true );
	}

	/**
	 * @return array{path: string, recursive: bool, key: string, mtime_filter: bool}
	 */
	private static function root( string $path, bool $recursive, string $key ): array {
		return array(
			'path'         => untrailingslashit( wp_normalize_path( $path ) ),
			'recursive'    => $recursive,
			'key'          => $key,
			'mtime_filter' => false,
		);
	}
}
