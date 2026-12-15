<?php
/**
 * Shared file system locations.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Core;

defined( 'ABSPATH' ) || exit;

final class Paths {

	/**
	 * The folder WordPress itself is installed in (where wp-settings.php,
	 * wp-admin/ and wp-includes/ live).
	 *
	 * A security scanner has to compare exactly these core files with the
	 * official WordPress.org checksums, and WordPress offers no function that
	 * returns this folder: ABSPATH is the only source. Every other class asks
	 * this method, so no location is hard-coded anywhere else.
	 */
	public static function core_root(): string {
		return untrailingslashit( wp_normalize_path( ABSPATH ) );
	}

	/**
	 * The public root of the site (differs from core_root() when WordPress
	 * is installed in a subdirectory but served from the domain root).
	 */
	public static function home_root(): string {
		if ( ! function_exists( 'get_home_path' ) ) {
			self::admin_include( 'file.php' );
		}
		$home = function_exists( 'get_home_path' ) ? untrailingslashit( wp_normalize_path( (string) get_home_path() ) ) : '';
		// get_home_path() works from the current script; accept it only when it
		// is the WordPress folder or a folder above it, as WordPress requires.
		return '' !== $home && is_dir( $home ) && self::within( self::core_root(), $home ) ? $home : self::core_root();
	}

	/**
	 * The wp-admin folder. Its name and place inside the WordPress folder
	 * are fixed by WordPress.
	 */
	public static function admin_dir(): string {
		return self::core_root() . '/wp-admin';
	}

	/**
	 * The wp-includes folder.
	 */
	public static function includes_dir(): string {
		return self::core_root() . '/' . WPINC;
	}

	/**
	 * The configured content folder (wp-content, or wherever WP_CONTENT_DIR
	 * points).
	 */
	public static function content_dir(): string {
		return untrailingslashit( wp_normalize_path( WP_CONTENT_DIR ) );
	}

	/**
	 * The configured plugins folder (may be outside the content folder).
	 */
	public static function plugins_dir(): string {
		return untrailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) );
	}

	/**
	 * The configured must-use plugins folder.
	 */
	public static function mu_plugins_dir(): string {
		return untrailingslashit( wp_normalize_path( WPMU_PLUGIN_DIR ) );
	}

	/**
	 * Every registered theme folder (themes/ plus any added with
	 * register_theme_directory()).
	 *
	 * @return list<string>
	 */
	public static function theme_roots(): array {
		$roots = array( untrailingslashit( wp_normalize_path( (string) get_theme_root() ) ) );
		global $wp_theme_directories;
		foreach ( (array) $wp_theme_directories as $dir ) {
			if ( is_string( $dir ) && '' !== $dir ) {
				$roots[] = untrailingslashit( wp_normalize_path( $dir ) );
			}
		}
		return array_values( array_unique( array_filter( $roots ) ) );
	}

	/**
	 * The absolute path of a plugin file such as "akismet/akismet.php".
	 */
	public static function plugin_file( string $plugin ): string {
		return self::plugins_dir() . '/' . ltrim( wp_normalize_path( $plugin ), '/' );
	}

	/**
	 * Load one of WordPress's admin include files (wp-admin/includes/...),
	 * for functions such as get_plugins() outside the admin.
	 *
	 * @param string $file File name inside wp-admin/includes/, e.g. "plugin.php".
	 */
	public static function admin_include( string $file ): void {
		$file = basename( $file );
		$path = self::admin_dir() . '/includes/' . $file;
		if ( is_file( $path ) ) {
			require_once $path;
		}
	}

	/**
	 * Where wp-config.php is: in the WordPress folder or, as WordPress
	 * allows, one level above it. '' when it cannot be found.
	 */
	public static function wp_config_file(): string {
		$core = self::core_root();
		if ( file_exists( $core . '/wp-config.php' ) ) {
			return $core . '/wp-config.php';
		}
		$above = dirname( $core );
		// WordPress only loads ../wp-config.php when that folder is not another WordPress install.
		if ( @is_file( $above . '/wp-config.php' ) && ! @file_exists( $above . '/wp-settings.php' ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- open_basedir may forbid the parent folder.
			return $above . '/wp-config.php';
		}
		return '';
	}

	/**
	 * The folders that together hold this site's files: the WordPress
	 * folder, and the content, plugins, must-use plugins, theme and uploads
	 * folders wherever they are configured. Folders inside another listed
	 * folder are left out.
	 *
	 * @return list<string>
	 */
	public static function site_roots(): array {
		$roots = array_merge(
			array( self::core_root(), self::content_dir(), self::plugins_dir(), self::mu_plugins_dir() ),
			self::theme_roots(),
			array( self::uploads_basedir() )
		);
		$roots = array_values( array_unique( array_filter( $roots ) ) );
		usort( $roots, static fn( string $a, string $b ): int => strlen( $a ) <=> strlen( $b ) );
		$kept = array();
		foreach ( $roots as $root ) {
			$inside = false;
			foreach ( $kept as $outer ) {
				if ( self::within( $root, $outer ) ) {
					$inside = true;
					break;
				}
			}
			if ( ! $inside ) {
				$kept[] = $root;
			}
		}
		return $kept;
	}

	/**
	 * Whether a path is the given folder or inside it.
	 */
	public static function within( string $path, string $dir ): bool {
		$path = untrailingslashit( wp_normalize_path( $path ) );
		$dir  = untrailingslashit( wp_normalize_path( $dir ) );
		return '' !== $dir && ( $path === $dir || str_starts_with( $path, $dir . '/' ) );
	}

	/**
	 * The public URL of a file or folder, using the WordPress function for
	 * the location it is in. '' when it has no known URL.
	 */
	public static function url_for( string $path ): string {
		$path = untrailingslashit( wp_normalize_path( $path ) );
		$map  = array();

		$uploads = wp_upload_dir( null, false );
		if ( is_array( $uploads ) && empty( $uploads['error'] ) && ! empty( $uploads['basedir'] ) && ! empty( $uploads['baseurl'] ) ) {
			$map[ untrailingslashit( wp_normalize_path( (string) $uploads['basedir'] ) ) ] = untrailingslashit( (string) $uploads['baseurl'] );
		}
		$map[ self::plugins_dir() ]    = untrailingslashit( plugins_url() );
		$map[ self::mu_plugins_dir() ] = untrailingslashit( plugins_url( '', WPMU_PLUGIN_DIR . '/x.php' ) );
		$map[ self::content_dir() ]    = untrailingslashit( content_url() );
		$map[ self::core_root() ]      = untrailingslashit( site_url() );
		$map[ self::home_root() ]      = untrailingslashit( home_url() );

		// The most specific folder wins.
		uksort( $map, static fn( string $a, string $b ): int => strlen( $b ) <=> strlen( $a ) );
		foreach ( $map as $dir => $url ) {
			if ( '' !== $url && self::within( $path, $dir ) ) {
				$rel = ltrim( substr( $path, strlen( $dir ) ), '/' );
				return '' === $rel ? $url . '/' : $url . '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $rel ) ) );
			}
		}
		return '';
	}

	/**
	 * A folder relative to the WordPress folder (e.g. "wp-content/cache"),
	 * or '' when it is outside it. Used for default settings that are stored
	 * as relative paths.
	 */
	public static function relative( string $path ): string {
		$path = untrailingslashit( wp_normalize_path( $path ) );
		$core = self::core_root();
		return '' !== $path && $path !== $core && self::within( $path, $core ) ? ltrim( substr( $path, strlen( $core ) ), '/' ) : '';
	}

	/**
	 * Sub-folders of a folder as paths relative to the WordPress folder,
	 * skipped when the folder is outside it.
	 *
	 * @param string       $dir   Absolute folder.
	 * @param list<string> $names Sub-folder names.
	 * @return list<string>
	 */
	public static function relative_children( string $dir, array $names ): array {
		$base = '' !== $dir ? self::relative( $dir ) : '';
		return '' === $base ? array() : array_map( static fn( string $name ): string => $base . '/' . $name, $names );
	}

	/**
	 * A path shown to administrators: relative to the WordPress folder when
	 * inside it, otherwise unchanged.
	 */
	public static function display( string $path ): string {
		$path = wp_normalize_path( $path );
		$core = self::core_root();
		return self::within( $path, $core ) ? ( ltrim( substr( $path, strlen( $core ) ), '/' ) ?: '/' ) : $path;
	}

	/**
	 * The uploads base folder from wp_upload_dir(), or '' when WordPress
	 * reports an error (the uploads checks are then skipped, not guessed).
	 */
	public static function uploads_basedir(): string {
		$uploads = wp_upload_dir( null, false );
		if ( ! is_array( $uploads ) || ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) ) {
			return '';
		}
		return untrailingslashit( wp_normalize_path( (string) $uploads['basedir'] ) );
	}

	/**
	 * The quarantine folder, or '' when none was created yet.
	 */
	public static function vault_dir(): string {
		$dir = '';
		if ( defined( 'NSOLSM_VAULT_DIR' ) && is_string( constant( 'NSOLSM_VAULT_DIR' ) ) && '' !== constant( 'NSOLSM_VAULT_DIR' ) ) {
			$dir = (string) constant( 'NSOLSM_VAULT_DIR' );
		} else {
			$opt = get_site_option( 'nsolsm_vault' );
			$dir = is_array( $opt ) ? (string) ( $opt['dir'] ?? '' ) : '';
		}
		return '' !== $dir ? untrailingslashit( wp_normalize_path( $dir ) ) : '';
	}

	/**
	 * Files this plugin writes itself (protection files and the quarantine
	 * key). Only these exact paths are skipped by scans, so nothing else can
	 * hide in the plugin's data folders.
	 *
	 * @return list<string> Absolute, normalized paths.
	 */
	public static function own_data_files(): array {
		$dirs    = array();
		$uploads = self::uploads_basedir();
		if ( '' !== $uploads ) {
			$dirs[] = $uploads . '/nsol-security-monitor';
		}
		$vault = self::vault_dir();
		if ( '' !== $vault ) {
			$dirs[] = $vault;
		}
		$files = array();
		foreach ( $dirs as $dir ) {
			foreach ( array( '.htaccess', 'web.config', 'index.php', 'key.php' ) as $name ) {
				$files[] = $dir . '/' . $name;
			}
		}
		return $files;
	}
}
