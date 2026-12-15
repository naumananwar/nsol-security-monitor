<?php
/**
 * What the integrity monitor watches.
 *
 * Builds the list of roots from the settings, applies exclusions, and tells
 * which area and source (core, plugin:slug, theme:slug, ...) a file belongs
 * to. The resolved configuration is a plain array so a running check keeps
 * the same scope across requests even if settings change meanwhile.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Integrity;

use NsolSecurityMonitor\Core\Paths;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class Scope {

	public const AREA_CORE      = 'core';
	public const AREA_ROOT      = 'root';
	public const AREA_CONFIG    = 'config';
	public const AREA_PLUGIN    = 'plugin';
	public const AREA_MU_PLUGIN = 'mu-plugin';
	public const AREA_THEME     = 'theme';
	public const AREA_DROPIN    = 'dropin';
	public const AREA_CONTENT   = 'content';
	public const AREA_UPLOAD    = 'upload';
	public const AREA_CUSTOM    = 'custom';

	/** Files in the WordPress folder that hold configuration. */
	public const CONFIG_NAMES = array( 'wp-config.php', '.htaccess', '.user.ini', 'php.ini', 'web.config', '.env' );

	/** Executable or configuration file types watched in uploads in "risky" mode. */
	public const RISKY_UPLOAD_EXTENSIONS = array( 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phps', 'phar', 'inc', 'shtml', 'cgi', 'pl', 'py', 'sh', 'asp', 'aspx', 'jsp', 'js', 'mjs', 'html', 'htm', 'xhtml', 'svg', 'swf', 'htaccess', 'ini', 'exe' );

	public const PHP_EXTENSIONS = array( 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phps', 'phar', 'inc' );

	/**
	 * @param array<string, mixed> $config Resolved configuration (see resolve()).
	 */
	public function __construct( private array $config ) {}

	/**
	 * Resolve the configuration from settings.
	 *
	 * @return array<string, mixed>
	 */
	public static function resolve( Settings $settings ): array {
		$s       = $settings->section( 'integrity' );
		$abspath = Paths::core_root();
		$upload  = Paths::uploads_basedir();

		$dirs = array(
			'abspath'     => $abspath,
			'content'     => Paths::content_dir(),
			'plugins'     => Paths::plugins_dir(),
			'mu'          => Paths::mu_plugins_dir(),
			'themes'      => Paths::theme_roots()[0],
			'theme_roots' => Paths::theme_roots(),
			'uploads'     => '' !== $upload ? self::norm( $upload ) : '',
		);

		$roots = array();
		if ( ! empty( $s['monitor_core'] ) ) {
			$roots[] = self::root( $abspath, false );
			$roots[] = self::root( Paths::admin_dir(), true );
			$roots[] = self::root( Paths::includes_dir(), true );
			// wp-config.php may live one level above the WordPress folder.
			$config = Paths::wp_config_file();
			if ( '' !== $config && dirname( $config ) !== $abspath ) {
				$roots[] = self::root( $config, false );
			}
		}
		if ( ! empty( $s['monitor_plugins'] ) ) {
			$roots[] = self::root( $dirs['plugins'], true );
			$roots[] = self::root( $dirs['mu'], true );
		}
		if ( ! empty( $s['monitor_themes'] ) ) {
			foreach ( Paths::theme_roots() as $theme_root ) {
				$roots[] = self::root( $theme_root, true );
			}
		}
		if ( ! empty( $s['monitor_content'] ) ) {
			$roots[] = self::root( $dirs['content'], false );
		}
		$uploads_mode = in_array( $s['monitor_uploads'] ?? 'risky', array( 'off', 'risky', 'all' ), true ) ? (string) $s['monitor_uploads'] : 'risky';
		if ( 'off' !== $uploads_mode && '' !== $dirs['uploads'] ) {
			$roots[] = self::root( $dirs['uploads'], true );
		}
		$custom = array();
		foreach ( (array) ( $s['custom_paths'] ?? array() ) as $rel ) {
			$rel = trim( wp_normalize_path( (string) $rel ), '/' );
			if ( '' === $rel || str_contains( $rel, '..' ) ) {
				continue;
			}
			$abs = $abspath . '/' . $rel;
			if ( is_dir( $abs ) && ! is_link( $abs ) ) {
				$custom[] = $abs;
				$roots[]  = self::root( $abs, true );
			}
		}

		// Remove roots already covered by a recursive root, so no file is visited twice.
		$roots = self::dedupe( $roots );

		// Folders that may not be excluded as a whole: excluding them would
		// hide WordPress core or a complete content area from monitoring.
		$protected = array_merge(
			array( $abspath, Paths::admin_dir(), Paths::includes_dir(), $dirs['content'], $dirs['plugins'], $dirs['mu'], $dirs['uploads'] ),
			Paths::theme_roots()
		);

		$exclusions = array(
			'prefixes' => array(),
			'names'    => array(),
			'globs'    => array(),
		);
		foreach ( (array) ( $s['excluded'] ?? array() ) as $entry ) {
			$entry = trim( (string) $entry, '/' );
			if ( '' === $entry ) {
				continue;
			}
			if ( strpbrk( $entry, '*?' ) !== false ) {
				if ( str_contains( $entry, '/' ) ) {
					$exclusions['globs'][] = $entry;
				} else {
					$exclusions['names'][] = $entry;
				}
			} elseif ( ! in_array( $abspath . '/' . $entry, $protected, true ) ) {
				$exclusions['prefixes'][] = $abspath . '/' . $entry;
				if ( ! str_contains( $entry, '/' ) ) {
					// A bare name such as "error_log" also matches that file name in any folder.
					$exclusions['names'][] = $entry;
				}
			}
		}
		// This plugin's own development folders never ship and are not watched.
		$own = self::norm( NSOLSM_DIR );
		foreach ( array( 'tests', 'signatures', 'node_modules', 'vendor', 'dist', 'bin' ) as $dev ) {
			$exclusions['prefixes'][] = $own . '/' . $dev;
		}
		// The plugin's own data: its protection files and key, and the encrypted
		// quarantine files, which change whenever a file is quarantined.
		$exclusions['prefixes'] = array_merge( $exclusions['prefixes'], \NsolSecurityMonitor\Core\Paths::own_data_files() );
		$vault                  = \NsolSecurityMonitor\Core\Paths::vault_dir();
		if ( '' !== $vault ) {
			$exclusions['prefixes'][] = $vault;
		}
		/**
		 * Filters absolute paths excluded from file integrity monitoring.
		 *
		 * @param list<string> $prefixes Absolute, normalized paths without trailing slash.
		 */
		$exclusions['prefixes'] = array_values( array_filter( (array) apply_filters( 'nsolsm_integrity_exclusions', $exclusions['prefixes'] ), 'is_string' ) );

		return array(
			'roots'      => $roots,
			'dirs'       => $dirs,
			'custom'     => $custom,
			'uploads'    => $uploads_mode,
			'exclusions' => $exclusions,
			'dropins'    => array_keys( self::dropins() ),
		);
	}

	/**
	 * @return list<array{path: string, recursive: bool}>
	 */
	public function roots(): array {
		return $this->config['roots'];
	}

	/**
	 * @return array<string, mixed>
	 */
	public function config(): array {
		return $this->config;
	}

	public function is_excluded( string $path, bool $is_dir = false ): bool {
		$ex = $this->config['exclusions'];
		foreach ( $ex['prefixes'] as $prefix ) {
			if ( $path === $prefix || str_starts_with( $path, $prefix . '/' ) ) {
				return true;
			}
		}
		$name = basename( $path );
		foreach ( $ex['names'] as $pattern ) {
			if ( $name === $pattern || fnmatch( $pattern, $name ) ) {
				return true;
			}
		}
		if ( $ex['globs'] ) {
			$rel = $this->relative( $path );
			foreach ( $ex['globs'] as $glob ) {
				if ( fnmatch( $glob, $rel ) || ( $is_dir && fnmatch( $glob, $rel . '/' ) ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Whether a file (not a directory) should be tracked, given its root.
	 */
	public function wants_file( string $path ): bool {
		if ( $this->is_excluded( $path ) ) {
			return false;
		}
		if ( 'all' !== $this->config['uploads'] && $this->in_dir( $path, $this->config['dirs']['uploads'] ) && ! $this->in_custom( $path ) ) {
			return self::is_risky_upload( $path );
		}
		return true;
	}

	/**
	 * Whether a path lies inside the monitored scope at all (used to tell a
	 * deleted file from one that is simply no longer monitored).
	 */
	public function contains( string $path ): bool {
		foreach ( $this->config['roots'] as $root ) {
			if ( $path === $root['path'] ) {
				return true;
			}
			if ( ! str_starts_with( $path, $root['path'] . '/' ) ) {
				continue;
			}
			if ( $root['recursive'] || ! str_contains( substr( $path, strlen( $root['path'] ) + 1 ), '/' ) ) {
				return $this->wants_file( $path ) && ! $this->excluded_ancestor( $path );
			}
		}
		return false;
	}

	/**
	 * Classify a file: area, source and source version.
	 *
	 * @param array<string, string> $plugin_versions Plugin folder (or single file) => version.
	 * @param array<string, string> $theme_versions  Theme folder => version.
	 * @return array{area: string, source: string, version: string, slug: string}
	 */
	public function classify( string $path, array $plugin_versions = array(), array $theme_versions = array() ): array {
		$d    = $this->config['dirs'];
		$name = basename( $path );

		foreach ( $this->config['custom'] as $custom ) {
			if ( $this->in_dir( $path, $custom ) ) {
				return self::out( self::AREA_CUSTOM, 'custom', '', '' );
			}
		}
		if ( $this->in_dir( $path, $d['plugins'] ) ) {
			$rest = substr( $path, strlen( $d['plugins'] ) + 1 );
			$slug = str_contains( $rest, '/' ) ? strstr( $rest, '/', true ) : $rest;
			$key  = str_contains( $rest, '/' ) ? $slug : $rest;
			$slug = str_contains( $rest, '/' ) ? $slug : preg_replace( '/\.php$/i', '', $rest );
			return self::out( self::AREA_PLUGIN, 'plugin:' . $slug, (string) ( $plugin_versions[ $key ] ?? '' ), (string) $slug );
		}
		if ( $this->in_dir( $path, $d['mu'] ) ) {
			$rest = substr( $path, strlen( $d['mu'] ) + 1 );
			$slug = str_contains( $rest, '/' ) ? strstr( $rest, '/', true ) : preg_replace( '/\.php$/i', '', $rest );
			return self::out( self::AREA_MU_PLUGIN, 'mu-plugin:' . $slug, '', (string) $slug );
		}
		foreach ( (array) ( $d['theme_roots'] ?? array( $d['themes'] ) ) as $theme_root ) {
			if ( $this->in_dir( $path, (string) $theme_root ) ) {
				$rest = substr( $path, strlen( (string) $theme_root ) + 1 );
				$slug = str_contains( $rest, '/' ) ? strstr( $rest, '/', true ) : '';
				return self::out( self::AREA_THEME, 'theme:' . $slug, (string) ( $theme_versions[ $slug ] ?? '' ), (string) $slug );
			}
		}
		if ( $this->in_dir( $path, $d['uploads'] ) ) {
			return self::out( self::AREA_UPLOAD, 'uploads', '', '' );
		}
		if ( dirname( $path ) === $d['content'] ) {
			if ( in_array( $name, $this->config['dropins'], true ) ) {
				return self::out( self::AREA_DROPIN, 'dropin', '', '' );
			}
			return self::out( self::AREA_CONTENT, 'wp-content', '', '' );
		}
		$abspath = $d['abspath'];
		if ( dirname( $path ) === $abspath || dirname( $path ) === dirname( $abspath ) ) {
			if ( in_array( $name, self::CONFIG_NAMES, true ) ) {
				return self::out( self::AREA_CONFIG, 'config', '', '' );
			}
			if ( dirname( $path ) === $abspath ) {
				return self::out( self::AREA_ROOT, 'core', (string) get_bloginfo( 'version' ), '' );
			}
		}
		if ( $this->in_dir( $path, Paths::admin_dir() ) || $this->in_dir( $path, Paths::includes_dir() ) ) {
			return self::out( self::AREA_CORE, 'core', (string) get_bloginfo( 'version' ), '' );
		}
		return self::out( self::AREA_CUSTOM, 'other', '', '' );
	}

	public function relative( string $path ): string {
		$root = $this->config['dirs']['abspath'] . '/';
		if ( str_starts_with( $path, $root ) ) {
			return substr( $path, strlen( $root ) );
		}
		$parent = dirname( $this->config['dirs']['abspath'] ) . '/';
		return str_starts_with( $path, $parent ) ? '../' . substr( $path, strlen( $parent ) ) : basename( $path );
	}

	/**
	 * Absolute directories from which file contents may be read for comparisons.
	 *
	 * @return list<string>
	 */
	public function readable_roots(): array {
		$out = array( $this->config['dirs']['abspath'] );
		foreach ( $this->config['roots'] as $root ) {
			if ( ! $root['recursive'] && str_ends_with( $root['path'], '/wp-config.php' ) ) {
				$out[] = $root['path'];
			}
		}
		return $out;
	}

	public static function extension( string $path ): string {
		$name = strtolower( basename( $path ) );
		if ( str_starts_with( $name, '.' ) && substr_count( $name, '.' ) === 1 ) {
			return substr( $name, 1 );
		}
		$dot = strrpos( $name, '.' );
		return false === $dot ? '' : substr( $name, $dot + 1 );
	}

	public static function is_php( string $path ): bool {
		return in_array( self::extension( $path ), self::PHP_EXTENSIONS, true );
	}

	public static function is_risky_upload( string $path ): bool {
		$name = basename( $path );
		if ( str_starts_with( $name, '.' ) ) {
			return true;
		}
		if ( in_array( self::extension( $path ), self::RISKY_UPLOAD_EXTENSIONS, true ) ) {
			return true;
		}
		// Double extensions such as shell.php.jpg are run as PHP by some servers.
		return (bool) preg_match( '/\.(php\d?|phtml|phar|pht)\./i', $name );
	}

	/**
	 * Drop-in file names WordPress loads from the content folder.
	 *
	 * @return array<string, mixed>
	 */
	public static function dropins(): array {
		if ( ! function_exists( '_get_dropins' ) ) {
			Paths::admin_include( 'plugin.php' );
		}
		return _get_dropins();
	}

	private function in_dir( string $path, string $dir ): bool {
		return '' !== $dir && str_starts_with( $path, $dir . '/' );
	}

	private function in_custom( string $path ): bool {
		foreach ( $this->config['custom'] as $custom ) {
			if ( $this->in_dir( $path, $custom ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether any parent folder of the path (below its root) is excluded.
	 */
	private function excluded_ancestor( string $path ): bool {
		$dir   = dirname( $path );
		$floor = $this->config['dirs']['abspath'];
		$min   = strlen( $floor );
		while ( strlen( $dir ) > $min && str_starts_with( $dir, $floor ) ) { // phpcs:ignore Generic.CodeAnalysis.ForLoopWithTestFunctionCall,Squiz.PHP.DisallowSizeFunctionsInLoops -- $dir shrinks each iteration.
			if ( $this->is_excluded( $dir, true ) ) {
				return true;
			}
			$dir = dirname( $dir );
		}
		return false;
	}

	/**
	 * @return array{area: string, source: string, version: string, slug: string}
	 */
	private static function out( string $area, string $source, string $version, string $slug ): array {
		return array(
			'area'    => $area,
			'source'  => mb_substr( $source, 0, 191 ),
			'version' => mb_substr( $version, 0, 64 ),
			'slug'    => $slug,
		);
	}

	/**
	 * @return array{path: string, recursive: bool}
	 */
	private static function root( string $path, bool $recursive ): array {
		return array(
			'path'      => self::norm( $path ),
			'recursive' => $recursive,
		);
	}

	private static function norm( string $path ): string {
		return untrailingslashit( wp_normalize_path( $path ) );
	}

	/**
	 * @param list<array{path: string, recursive: bool}> $roots Roots.
	 * @return list<array{path: string, recursive: bool}>
	 */
	private static function dedupe( array $roots ): array {
		$out = array();
		foreach ( $roots as $r ) {
			$covered = false;
			foreach ( $roots as $other ) {
				if ( $other === $r || ! $other['recursive'] ) {
					continue;
				}
				if ( str_starts_with( $r['path'], $other['path'] . '/' ) ) {
					$covered = true;
					break;
				}
			}
			foreach ( $out as $kept ) {
				if ( $kept['path'] === $r['path'] ) {
					$covered = true;
					break;
				}
			}
			if ( ! $covered ) {
				$out[] = $r;
			}
		}
		return $out;
	}
}
