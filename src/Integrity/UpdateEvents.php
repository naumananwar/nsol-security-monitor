<?php
/**
 * Records WordPress updates, installs and similar file-changing actions so
 * file changes can be matched to them.
 *
 * Each record has a time window and a scope (the folder of the updated
 * plugin or theme, the core folders, or the configuration files that
 * plugins commonly touch on activation). A change is correlated with an
 * event when the file lies in its scope and was written within its window.
 *
 * Records are kept in one network option, at most 200 entries and 60 days.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Integrity;

use NsolSecurityMonitor\Core\Paths;

defined( 'ABSPATH' ) || exit;

final class UpdateEvents {

	public const OPTION = 'nsolsm_update_events';

	private const MAX_EVENTS = 200;
	private const MAX_AGE    = 60 * DAY_IN_SECONDS;

	/** Slack around an event window for slow file systems and clock skew (seconds). */
	public const SLACK = 300;

	private static int $started = 0;

	/** @var callable(): void|null */
	private $after_record;

	/**
	 * @param callable(): void|null $after_record Called after an event is recorded (schedules a check).
	 */
	public function __construct( ?callable $after_record = null ) {
		$this->after_record = $after_record;
	}

	public function register(): void {
		add_filter( 'upgrader_pre_install', array( $this, 'on_pre_install' ), 10, 1 );
		add_action( 'upgrader_process_complete', array( $this, 'on_upgrader_complete' ), 20, 2 );
		add_action( '_core_updated_successfully', array( $this, 'on_core_updated' ), 20, 1 );
		add_action( 'activated_plugin', array( $this, 'on_plugin_toggled' ), 20, 1 );
		add_action( 'deactivated_plugin', array( $this, 'on_plugin_toggled' ), 20, 1 );
		add_action( 'deleted_plugin', array( $this, 'on_plugin_deleted' ), 20, 2 );
		add_action( 'deleted_theme', array( $this, 'on_theme_deleted' ), 20, 2 );
		add_action( 'switch_theme', array( $this, 'on_theme_switched' ), 20, 1 );
	}

	/**
	 * Note when the first package of this request starts installing.
	 *
	 * @param mixed $response Filter value, returned unchanged.
	 * @return mixed
	 */
	public function on_pre_install( $response ) {
		if ( 0 === self::$started ) {
			self::$started = time();
		}
		return $response;
	}

	/**
	 * @param mixed                $upgrader Upgrader instance.
	 * @param array<string, mixed> $extra    Hook extra.
	 */
	public function on_upgrader_complete( $upgrader, $extra ): void {
		$extra  = is_array( $extra ) ? $extra : array();
		$type   = (string) ( $extra['type'] ?? '' );
		$action = (string) ( $extra['action'] ?? '' );
		if ( ! in_array( $action, array( 'install', 'update' ), true ) ) {
			return;
		}
		$items = array();
		if ( 'plugin' === $type ) {
			$files = isset( $extra['plugins'] ) ? (array) $extra['plugins'] : ( isset( $extra['plugin'] ) ? array( $extra['plugin'] ) : array() );
			if ( ! $files && is_object( $upgrader ) && method_exists( $upgrader, 'plugin_info' ) ) {
				$info  = $upgrader->plugin_info();
				$files = $info ? array( $info ) : array();
			}
			foreach ( $files as $file ) {
				if ( is_string( $file ) && '' !== $file && ! str_contains( $file, '..' ) ) {
					$items[] = self::plugin_item( $file );
				}
			}
		} elseif ( 'theme' === $type ) {
			$themes = isset( $extra['themes'] ) ? (array) $extra['themes'] : ( isset( $extra['theme'] ) ? array( $extra['theme'] ) : array() );
			if ( ! $themes && is_object( $upgrader ) && method_exists( $upgrader, 'theme_info' ) ) {
				$theme  = $upgrader->theme_info();
				$themes = $theme instanceof \WP_Theme ? array( $theme->get_stylesheet() ) : array();
			}
			foreach ( $themes as $slug ) {
				if ( is_string( $slug ) && '' !== $slug && ! str_contains( $slug, '..' ) ) {
					$items[] = self::theme_item( $slug );
				}
			}
		} elseif ( 'core' === $type ) {
			$this->on_core_updated( (string) get_bloginfo( 'version' ) );
			return;
		} else {
			return; // Translations are not monitored.
		}
		if ( $items ) {
			$this->record( $type, $action, $items );
		}
	}

	public function on_core_updated( string $version = '' ): void {
		// Both hooks fire for one core update; keep a single record.
		foreach ( array_reverse( $this->all() ) as $event ) {
			if ( 'core' === $event['kind'] && $event['finished'] > time() - 15 * MINUTE_IN_SECONDS ) {
				return;
			}
		}
		$abspath = Paths::core_root();
		$this->record(
			'core',
			'update',
			array(
				array(
					'type'    => 'core',
					'slug'    => 'wordpress',
					'name'    => 'WordPress',
					'version' => '' !== $version ? $version : (string) get_bloginfo( 'version' ),
					'paths'   => array( Paths::admin_dir() . '/', Paths::includes_dir() . '/', $abspath . '/*' ),
				),
			)
		);
	}

	/**
	 * Activation and deactivation: caching and security plugins write
	 * drop-ins, wp-config.php and .htaccess at that moment.
	 *
	 * @param string $plugin Plugin file.
	 */
	public function on_plugin_toggled( $plugin ): void {
		if ( ! is_string( $plugin ) || '' === $plugin ) {
			return;
		}
		$item    = self::plugin_item( $plugin );
		$abspath = Paths::core_root();
		$content = Paths::content_dir();

		$item['paths'][] = $content . '/*';
		foreach ( array_unique( array( $abspath, Paths::home_root() ) ) as $root ) {
			foreach ( array( 'wp-config.php', '.htaccess', '.user.ini', 'web.config' ) as $file ) {
				$item['paths'][] = $root . '/' . $file;
			}
		}
		$config = Paths::wp_config_file();
		if ( '' !== $config ) {
			$item['paths'][] = $config;
		}
		$this->record( 'plugin', doing_action( 'activated_plugin' ) ? 'activate' : 'deactivate', array( $item ) );
	}

	/**
	 * @param string $plugin  Plugin file.
	 * @param bool   $deleted Whether deletion succeeded.
	 */
	public function on_plugin_deleted( $plugin, $deleted = true ): void {
		if ( $deleted && is_string( $plugin ) && '' !== $plugin && ! str_contains( $plugin, '..' ) ) {
			$this->record( 'plugin', 'delete', array( self::plugin_item( $plugin, false ) ) );
		}
	}

	/**
	 * @param string $stylesheet Theme folder.
	 * @param bool   $deleted    Whether deletion succeeded.
	 */
	public function on_theme_deleted( $stylesheet, $deleted = true ): void {
		if ( $deleted && is_string( $stylesheet ) && '' !== $stylesheet && ! str_contains( $stylesheet, '..' ) ) {
			$this->record( 'theme', 'delete', array( self::theme_item( $stylesheet, false ) ) );
		}
	}

	/**
	 * Theme switches rarely touch files, but some themes generate files on activation.
	 *
	 * @param string $name Theme name.
	 */
	public function on_theme_switched( $name ): void {
		$theme = wp_get_theme();
		$this->record( 'theme', 'switch', array( self::theme_item( $theme->get_stylesheet() ) ) );
	}

	/**
	 * Store an event.
	 *
	 * @param list<array<string, mixed>> $items Items.
	 */
	public function record( string $kind, string $action, array $items ): void {
		$now      = time();
		$started  = self::$started > 0 && self::$started <= $now ? self::$started : $now - 120;
		$events   = $this->all();
		$events[] = array(
			'id'       => substr( md5( uniqid( '', true ) . wp_rand() ), 0, 16 ),
			'kind'     => $kind,
			'action'   => $action,
			'items'    => $items,
			'started'  => $started,
			'finished' => $now,
			'user_id'  => get_current_user_id(),
			'via'      => self::via(),
		);
		$cutoff   = $now - self::MAX_AGE;
		$events   = array_values( array_filter( $events, static fn( $e ) => (int) $e['finished'] >= $cutoff ) );
		if ( count( $events ) > self::MAX_EVENTS ) {
			$events = array_slice( $events, -self::MAX_EVENTS );
		}
		update_site_option( self::OPTION, $events );
		self::$started = 0;
		if ( $this->after_record && in_array( $action, array( 'install', 'update', 'activate', 'deactivate' ), true ) ) {
			( $this->after_record )();
		}
	}

	/**
	 * @return list<array<string, mixed>>
	 */
	public function all(): array {
		$events = get_site_option( self::OPTION, array() );
		return is_array( $events ) ? array_values( array_filter( $events, 'is_array' ) ) : array();
	}

	/**
	 * @return array<string, mixed>|null
	 */
	public function get( string $id ): ?array {
		foreach ( $this->all() as $event ) {
			if ( $event['id'] === $id ) {
				return $event;
			}
		}
		return null;
	}

	/**
	 * Events that finished after a time (newest first).
	 *
	 * @return list<array<string, mixed>>
	 */
	public function since( int $time ): array {
		$out = array_values( array_filter( $this->all(), static fn( $e ) => (int) $e['finished'] >= $time ) );
		return array_reverse( $out );
	}

	/**
	 * Find the event that explains a change.
	 *
	 * For added or modified files the file's change time (ctime) must fall
	 * inside the event window. Deleted files have no timestamp left, so any
	 * deletion-capable event (update, delete) since the previous check
	 * covering the path counts.
	 *
	 * @param list<array<string, mixed>> $events Candidate events (newest first), see since().
	 * @return array<string, mixed>|null
	 */
	public static function match( array $events, string $path, string $type, int $ctime ): ?array {
		foreach ( $events as $event ) {
			if ( 'deleted' === $type ) {
				if ( ! in_array( $event['action'], array( 'update', 'delete', 'install' ), true ) ) {
					continue;
				}
			} elseif ( $ctime < (int) $event['started'] - self::SLACK || $ctime > (int) $event['finished'] + self::SLACK ) {
				continue;
			} elseif ( 'delete' === $event['action'] ) {
				continue;
			}
			foreach ( (array) $event['items'] as $item ) {
				foreach ( (array) ( $item['paths'] ?? array() ) as $scope ) {
					if ( self::path_in( $path, (string) $scope ) ) {
						return $event;
					}
				}
			}
		}
		return null;
	}

	/**
	 * Human-readable label, e.g. "Plugin updated: WooCommerce 10.3.0 by admin".
	 *
	 * @param array<string, mixed> $event Event.
	 */
	public static function label( array $event ): string {
		$names = array();
		foreach ( (array) $event['items'] as $item ) {
			$names[] = trim( (string) ( $item['name'] ?? $item['slug'] ?? '' ) . ( ! empty( $item['version'] ) ? ' ' . $item['version'] : '' ) );
		}
		$what   = implode( ', ', array_slice( array_filter( $names ), 0, 3 ) ) . ( count( $names ) > 3 ? ' +' . ( count( $names ) - 3 ) : '' );
		$labels = array(
			'plugin' => array(
				'update'     => __( 'Plugin updated', 'nsol-security-monitor' ),
				'install'    => __( 'Plugin installed', 'nsol-security-monitor' ),
				'activate'   => __( 'Plugin activated', 'nsol-security-monitor' ),
				'deactivate' => __( 'Plugin deactivated', 'nsol-security-monitor' ),
				'delete'     => __( 'Plugin deleted', 'nsol-security-monitor' ),
			),
			'theme'  => array(
				'update'  => __( 'Theme updated', 'nsol-security-monitor' ),
				'install' => __( 'Theme installed', 'nsol-security-monitor' ),
				'switch'  => __( 'Theme activated', 'nsol-security-monitor' ),
				'delete'  => __( 'Theme deleted', 'nsol-security-monitor' ),
			),
			'core'   => array(
				'update' => __( 'WordPress updated', 'nsol-security-monitor' ),
			),
		);
		$base   = $labels[ $event['kind'] ][ $event['action'] ] ?? ( $event['kind'] . ' ' . $event['action'] );
		$user   = ! empty( $event['user_id'] ) ? get_userdata( (int) $event['user_id'] ) : false;
		$by     = $user ? $user->user_login : ( 'auto' === ( $event['via'] ?? '' ) ? __( 'automatic update', 'nsol-security-monitor' ) : ( 'cli' === ( $event['via'] ?? '' ) ? 'WP-CLI' : '' ) );
		/* translators: 1: action (e.g. "Plugin updated"), 2: component names, 3: user or "automatic update". */
		return mb_substr( '' !== $by ? sprintf( __( '%1$s: %2$s (%3$s)', 'nsol-security-monitor' ), $base, $what, $by ) : sprintf( '%1$s: %2$s', $base, $what ), 0, 255 );
	}

	/**
	 * @return array<string, mixed>
	 */
	private static function plugin_item( string $file, bool $read_header = true ): array {
		$dir     = Paths::plugins_dir();
		$folder  = str_contains( $file, '/' ) ? strstr( $file, '/', true ) : '';
		$name    = '' !== $folder ? $folder : preg_replace( '/\.php$/', '', $file );
		$version = '';
		$abs     = $dir . '/' . $file;
		if ( $read_header && is_file( $abs ) ) {
			$data    = get_file_data(
				$abs,
				array(
					'Name'    => 'Plugin Name',
					'Version' => 'Version',
				)
			);
			$name    = '' !== $data['Name'] ? $data['Name'] : $name;
			$version = (string) $data['Version'];
		}
		return array(
			'type'    => 'plugin',
			'slug'    => '' !== $folder ? $folder : (string) $name,
			'name'    => mb_substr( wp_strip_all_tags( (string) $name ), 0, 80 ),
			'version' => mb_substr( $version, 0, 40 ),
			'paths'   => array( '' !== $folder ? $dir . '/' . $folder . '/' : $abs ),
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	private static function theme_item( string $stylesheet, bool $read_header = true ): array {
		$theme = $read_header ? wp_get_theme( $stylesheet ) : null;
		$root  = untrailingslashit( wp_normalize_path( get_theme_root( $stylesheet ) ) );
		return array(
			'type'    => 'theme',
			'slug'    => $stylesheet,
			'name'    => mb_substr( $theme && $theme->exists() ? wp_strip_all_tags( (string) $theme->get( 'Name' ) ) : $stylesheet, 0, 80 ),
			'version' => mb_substr( $theme && $theme->exists() ? (string) $theme->get( 'Version' ) : '', 0, 40 ),
			'paths'   => array( $root . '/' . $stylesheet . '/' ),
		);
	}

	/**
	 * Scope forms: "dir/" (everything below), "dir/*" (files directly in dir), or an exact file.
	 */
	public static function path_in( string $path, string $scope ): bool {
		if ( str_ends_with( $scope, '/*' ) ) {
			$dir = substr( $scope, 0, -2 );
			return dirname( $path ) === $dir;
		}
		if ( str_ends_with( $scope, '/' ) ) {
			return str_starts_with( $path, $scope );
		}
		return $path === $scope;
	}

	private static function via(): string {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return 'cli';
		}
		if ( wp_doing_cron() || doing_action( 'wp_maybe_auto_update' ) ) {
			return 'auto';
		}
		return 'admin';
	}
}
