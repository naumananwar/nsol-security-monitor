<?php
/**
 * Environment diagnostics. Reports capabilities and limits without exposing
 * secrets, absolute paths or full server configuration.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Core;

use NsolSecurityMonitor\Database\Migrator;
use NsolSecurityMonitor\Events\EventRepository;

defined( 'ABSPATH' ) || exit;

final class Diagnostics {

	public function __construct( private Container $container ) {}

	/**
	 * @return list<array{group: string, items: list<array{id: string, label: string, value: string, status: string, help?: string}>}>
	 */
	public function report(): array {
		global $wpdb;

		$migrator   = $this->container->get( Migrator::class );
		$memory     = (string) ini_get( 'memory_limit' );
		$memory_b   = wp_convert_hr_to_bytes( $memory );
		$exec       = (int) ini_get( 'max_execution_time' );
		$next_cron  = wp_next_scheduled( Plugin::CRON_DAILY );
		$last_maint = (int) get_site_option( 'nsolsm_last_maintenance', 0 );
		$disk_free  = function_exists( 'disk_free_space' ) ? @disk_free_space( Paths::content_dir() ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Often disabled on shared hosting.
		$fs_method  = function_exists( 'get_filesystem_method' ) ? get_filesystem_method() : $this->filesystem_method();

		return array(
			array(
				'group' => __( 'Environment', 'nsol-security-monitor' ),
				'items' => array(
					self::item( 'php', __( 'PHP version', 'nsol-security-monitor' ), PHP_VERSION, version_compare( PHP_VERSION, '8.1', '>=' ) ? 'good' : 'bad' ),
					self::item( 'wp', __( 'WordPress version', 'nsol-security-monitor' ), get_bloginfo( 'version' ), 'good' ),
					self::item( 'mysql', __( 'Database server', 'nsol-security-monitor' ), (string) $wpdb->db_server_info(), 'good' ),
					self::item( 'multisite', __( 'Multisite', 'nsol-security-monitor' ), is_multisite() ? ( Capabilities::is_network_mode() ? __( 'Yes, network-activated', 'nsol-security-monitor' ) : __( 'Yes, per-site', 'nsol-security-monitor' ) ) : __( 'No', 'nsol-security-monitor' ), 'good' ),
					self::item( 'edition', __( 'Edition', 'nsol-security-monitor' ), Edition::name(), 'good' ),
				),
			),
			array(
				'group' => __( 'Resources', 'nsol-security-monitor' ),
				'items' => array(
					self::item( 'memory', __( 'PHP memory limit', 'nsol-security-monitor' ), $memory, ( -1 === $memory_b || $memory_b >= 128 * MB_IN_BYTES ) ? 'good' : 'warning', __( 'Scans adapt to low memory but run slower below 128M.', 'nsol-security-monitor' ) ),
					self::item( 'exec', __( 'Max execution time', 'nsol-security-monitor' ), 0 === $exec ? __( 'Unlimited', 'nsol-security-monitor' ) : $exec . 's', 'good', __( 'Background jobs stop well before this limit and resume in the next run.', 'nsol-security-monitor' ) ),
					self::item( 'disk', __( 'Free disk space (content folder)', 'nsol-security-monitor' ), false === $disk_free ? __( 'Not detectable on this host', 'nsol-security-monitor' ) : size_format( (int) $disk_free ), false === $disk_free ? 'unknown' : ( $disk_free > 500 * MB_IN_BYTES ? 'good' : 'warning' ) ),
				),
			),
			array(
				'group' => __( 'Capabilities', 'nsol-security-monitor' ),
				'items' => array(
					self::item( 'fs', __( 'Filesystem access method', 'nsol-security-monitor' ), $fs_method, 'direct' === $fs_method ? 'good' : 'warning', __( 'Quarantine and restore write files with PHP directly. With another method, WordPress itself may not be able to write files either.', 'nsol-security-monitor' ) ),
					self::vault_item(),
					self::item( 'content_writable', __( 'Content folder writable', 'nsol-security-monitor' ), wp_is_writable( Paths::content_dir() ) ? __( 'Yes', 'nsol-security-monitor' ) : __( 'No', 'nsol-security-monitor' ), wp_is_writable( Paths::content_dir() ) ? 'good' : 'warning' ),
					self::item( 'sodium', __( 'Sodium cryptography', 'nsol-security-monitor' ), function_exists( 'sodium_crypto_secretbox' ) ? __( 'Native', 'nsol-security-monitor' ) : __( 'Polyfill (slower)', 'nsol-security-monitor' ), function_exists( 'sodium_crypto_secretbox' ) ? 'good' : 'warning' ),
					self::item( 'zip', __( 'ZipArchive', 'nsol-security-monitor' ), class_exists( 'ZipArchive' ) ? __( 'Available', 'nsol-security-monitor' ) : __( 'Missing', 'nsol-security-monitor' ), class_exists( 'ZipArchive' ) ? 'good' : 'warning', __( 'Used to download quarantined files as a zip archive; without it they are downloaded unpacked with a .quarantined extension.', 'nsol-security-monitor' ) ),
					self::item( 'openssl', __( 'OpenSSL', 'nsol-security-monitor' ), extension_loaded( 'openssl' ) ? __( 'Available', 'nsol-security-monitor' ) : __( 'Missing', 'nsol-security-monitor' ), extension_loaded( 'openssl' ) ? 'good' : 'warning' ),
					self::item( 'object_cache', __( 'Persistent object cache', 'nsol-security-monitor' ), wp_using_ext_object_cache() ? __( 'Yes', 'nsol-security-monitor' ) : __( 'No', 'nsol-security-monitor' ), 'good' ),
				),
			),
			array(
				'group' => __( 'Background processing', 'nsol-security-monitor' ),
				'items' => array(
					self::item( 'wp_cron', __( 'WP-Cron', 'nsol-security-monitor' ), ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) ? __( 'Disabled (server cron expected)', 'nsol-security-monitor' ) : __( 'Enabled', 'nsol-security-monitor' ), 'good', __( 'If WP-Cron is disabled, make sure a real server cron calls wp-cron.php.', 'nsol-security-monitor' ) ),
					self::item( 'maint_next', __( 'Next maintenance run', 'nsol-security-monitor' ), $next_cron ? gmdate( 'c', $next_cron ) : __( 'Not scheduled', 'nsol-security-monitor' ), $next_cron ? 'good' : 'bad' ),
					self::item( 'maint_last', __( 'Last maintenance run', 'nsol-security-monitor' ), $last_maint ? gmdate( 'c', $last_maint ) : __( 'Never', 'nsol-security-monitor' ), 'good' ),
				),
			),
			array(
				'group' => __( 'NSOL Security Monitor', 'nsol-security-monitor' ),
				'items' => array(
					self::item( 'version', __( 'Plugin version', 'nsol-security-monitor' ), NSOLSM_VERSION, 'good' ),
					self::item( 'db', __( 'Database schema', 'nsol-security-monitor' ), sprintf( '%d / %d', $migrator->current_version(), $migrator->latest_version() ), $migrator->needs_migration() ? 'bad' : 'good' ),
					self::item( 'events', __( 'Stored security events', 'nsol-security-monitor' ), number_format_i18n( $this->container->get( EventRepository::class )->total() ), 'good' ),
				),
			),
		);
	}

	/**
	 * @return array{id: string, label: string, value: string, status: string, help?: string}
	 */
	private static function item( string $id, string $label, string $value, string $status, string $help = '' ): array {
		$item = array(
			'id'     => $id,
			'label'  => $label,
			'value'  => $value,
			'status' => $status,
		);
		if ( '' !== $help ) {
			$item['help'] = $help;
		}
		return $item;
	}

	private function filesystem_method(): string {
		\NsolSecurityMonitor\Core\Paths::admin_include( 'file.php' );
		return get_filesystem_method();
	}

	/**
	 * Quarantine folder status, without revealing the full server path.
	 *
	 * @return array<string, string>
	 */
	private static function vault_item(): array {
		$info = ( new \NsolSecurityMonitor\Quarantine\Vault() )->info();
		if ( ! $info['exists'] ) {
			return self::item( 'vault', __( 'Quarantine folder', 'nsol-security-monitor' ), __( 'Not created yet (created on first use)', 'nsol-security-monitor' ), 'good' );
		}
		$ok = $info['writable'] && $info['key_ok'];
		return self::item(
			'vault',
			__( 'Quarantine folder', 'nsol-security-monitor' ),
			$info['location'] . ' (' . ( $info['outside_webroot'] ? __( 'outside the web root', 'nsol-security-monitor' ) : __( 'inside the web root, access denied by server rules', 'nsol-security-monitor' ) ) . ')',
			$ok ? 'good' : 'bad',
			$ok ? __( 'Files are stored encrypted, without extensions.', 'nsol-security-monitor' ) : __( 'The folder is not writable or its key file is missing.', 'nsol-security-monitor' )
		);
	}
}
