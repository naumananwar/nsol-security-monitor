<?php
/**
 * Walks scan roots and queues files for analysis.
 *
 * Resumable: the walk state (roots left, directory stack) is a plain array the
 * runner stores between requests, so a site with hundreds of thousands of
 * files is discovered across many short requests.
 *
 * Symlinked directories are never followed (they can loop or point outside
 * the site). Symlinked files that resolve outside the WordPress root are
 * recorded as skipped so the report shows them.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Scanner;

use NsolSecurityMonitor\Core\Paths;

defined( 'ABSPATH' ) || exit;

final class FileDiscovery {

	private const BATCH = 500;

	/** @var list<array{path: string, root: string, size: int, mtime: int, status?: int, note?: string}> */
	private array $pending = array();

	/** @var list<string> */
	private array $site_roots;

	/**
	 * @param array{extensions: list<string>, images: bool, max_bytes: int, excluded: list<string>} $options Options.
	 */
	public function __construct( private ScanRepository $repo, private int $scan_id, private array $options ) {
		$this->site_roots = Paths::site_roots();
	}

	/**
	 * Whether a symbolic link target is inside one of this site's folders.
	 */
	private function in_site( string $real ): bool {
		foreach ( $this->site_roots as $root ) {
			if ( Paths::within( $real, $root ) ) {
				return true;
			}
			$root_real = realpath( $root );
			if ( false !== $root_real && Paths::within( $real, $root_real ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Initial state for a list of roots.
	 *
	 * @param list<array{path: string, recursive: bool, key: string, mtime_filter: bool}> $roots Roots.
	 * @return array<string, mixed>
	 */
	public static function initial_state( array $roots, int $mtime_cutoff ): array {
		return array(
			'roots'      => array_values( $roots ),
			'root_index' => -1,
			'stack'      => array(),
			'cutoff'     => $mtime_cutoff,
			'queued'     => 0,
			'unreadable' => array(),
			'done'       => false,
		);
	}

	/**
	 * Continue the walk until done or the budget runs out.
	 *
	 * @param array<string, mixed> $state  Walk state (modified).
	 * @param callable(): bool     $stop   Returns true when time is up.
	 */
	public function run( array &$state, callable $stop ): void {
		while ( ! $state['done'] ) {
			if ( $stop() ) {
				break;
			}
			if ( ! $state['stack'] ) {
				++$state['root_index'];
				if ( $state['root_index'] >= count( $state['roots'] ) ) {
					$state['done'] = true;
					break;
				}
				$root = $state['roots'][ $state['root_index'] ];
				if ( is_file( $root['path'] ) ) {
					$this->consider_file( $root['path'], $root, $state );
					continue;
				}
				if ( ! is_dir( $root['path'] ) || $this->is_excluded( $root['path'] ) ) {
					continue;
				}
				$state['stack'][] = $root['path'];
			}
			$dir = (string) array_pop( $state['stack'] );
			$this->walk_dir( $dir, $state['roots'][ $state['root_index'] ], $state );
		}
		$this->flush( $state );
	}

	/**
	 * @param array{path: string, recursive: bool, key: string, mtime_filter: bool} $root  Current root.
	 * @param array<string, mixed>                                                  $state State.
	 */
	private function walk_dir( string $dir, array $root, array &$state ): void {
		$entries = @scandir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable dirs are recorded.
		if ( false === $entries ) {
			if ( count( $state['unreadable'] ) < 50 ) {
				$state['unreadable'][] = $dir;
			}
			return;
		}
		foreach ( $entries as $name ) {
			if ( '.' === $name || '..' === $name ) {
				continue;
			}
			$path = $dir . '/' . $name;
			if ( is_dir( $path ) ) {
				if ( $root['recursive'] && ! is_link( $path ) && ! $this->is_excluded( $path ) ) {
					$state['stack'][] = $path;
				}
				continue;
			}
			$this->consider_file( $path, $root, $state );
		}
	}

	/**
	 * @param array{path: string, recursive: bool, key: string, mtime_filter: bool} $root  Root.
	 * @param array<string, mixed>                                                  $state State.
	 */
	private function consider_file( string $path, array $root, array &$state ): void {
		$ext = FileAnalyzer::extension( $path );
		if ( ! $this->wanted( $ext, $root['key'] ) ) {
			return;
		}
		if ( $this->is_excluded( $path ) ) {
			return;
		}
		$item = array(
			'path'  => $path,
			'root'  => $root['key'],
			'size'  => 0,
			'mtime' => 0,
		);
		if ( is_link( $path ) ) {
			$real = realpath( $path );
			if ( false === $real || ! $this->in_site( wp_normalize_path( $real ) ) ) {
				$item['status'] = ScanRepository::ITEM_SKIPPED;
				$item['note']   = 'symlink_outside';
				$this->push( $item, $state );
				return;
			}
		}
		$stat = @stat( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Vanished files are ignored.
		if ( false === $stat ) {
			return;
		}
		$item['size']  = (int) $stat['size'];
		$item['mtime'] = (int) $stat['mtime'];
		// ctime is included because it cannot be backdated with touch(), unlike mtime.
		if ( $root['mtime_filter'] && max( $item['mtime'], (int) $stat['ctime'] ) < (int) $state['cutoff'] ) {
			return;
		}
		$this->push( $item, $state );
	}

	private function wanted( string $ext, string $root_key ): bool {
		if ( 'targeted' === $root_key ) {
			return true;
		}
		if ( '' === $ext ) {
			return false;
		}
		$php_family = in_array( $ext, FileAnalyzer::PHP_EXTENSIONS, true ) && in_array( 'php', $this->options['extensions'], true );
		if ( $php_family || in_array( $ext, $this->options['extensions'], true ) ) {
			return true;
		}
		if ( 'ico' === $ext ) {
			return true;
		}
		// Other images only where uploads are inspected and the option is on.
		return $this->options['images'] && in_array( $ext, FileAnalyzer::IMAGE_EXTENSIONS, true ) && in_array( $root_key, array( 'uploads', 'full', 'custom', 'targeted' ), true );
	}

	private function is_excluded( string $path ): bool {
		foreach ( $this->options['excluded'] as $ex ) {
			if ( $path === $ex || str_starts_with( $path, $ex . '/' ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * @param array{path: string, root: string, size: int, mtime: int, status?: int, note?: string} $item  Item.
	 * @param array<string, mixed>                                                                  $state State.
	 */
	private function push( array $item, array &$state ): void {
		if ( strlen( $item['path'] ) > 1024 ) {
			return;
		}
		$this->pending[] = $item;
		if ( count( $this->pending ) >= self::BATCH ) {
			$this->flush( $state );
		}
	}

	/**
	 * @param array<string, mixed> $state State.
	 */
	private function flush( array &$state ): void {
		if ( ! $this->pending ) {
			return;
		}
		$this->repo->add_items( $this->scan_id, $this->pending );
		$state['queued'] += count( $this->pending );
		$this->pending    = array();
	}

	/**
	 * Absolute exclusion list: user settings plus this plugin's development folders.
	 *
	 * @param list<string> $relative Paths relative to the WordPress folder.
	 * @return list<string>
	 */
	public static function exclusions( array $relative ): array {
		$root = Paths::core_root();
		$out  = array();
		foreach ( $relative as $rel ) {
			$rel = trim( wp_normalize_path( $rel ), '/' );
			if ( '' !== $rel && ! str_contains( $rel, '..' ) ) {
				$out[] = $root . '/' . $rel;
			}
		}
		$own = untrailingslashit( wp_normalize_path( NSOLSM_DIR ) );
		foreach ( array( 'tests', 'signatures', 'node_modules', 'vendor', 'dist', 'bin' ) as $dev ) {
			$out[] = $own . '/' . $dev;
		}
		// The quarantine key and protection files the plugin writes itself.
		$out = array_merge( $out, \NsolSecurityMonitor\Core\Paths::own_data_files() );
		/**
		 * Filters absolute paths excluded from scanning.
		 *
		 * @param list<string> $out Absolute, normalized paths without trailing slash.
		 */
		return array_values( array_filter( (array) apply_filters( 'nsolsm_scan_exclusions', $out ), 'is_string' ) );
	}
}
