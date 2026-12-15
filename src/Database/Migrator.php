<?php
/**
 * Versioned schema migrations.
 *
 * Each migration is a class in Migrations/ with an integer version. Applied
 * versions are tracked in a network-wide option. Migrations run under a lock
 * so concurrent requests after an update cannot run them twice.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Database;

use NsolSecurityMonitor\Database\Migrations\Migration;
use NsolSecurityMonitor\Database\Migrations\Migration0001Events;
use NsolSecurityMonitor\Database\Migrations\Migration0002Scanner;
use NsolSecurityMonitor\Database\Migrations\Migration0003Integrity;
use NsolSecurityMonitor\Database\Migrations\Migration0004Login;
use NsolSecurityMonitor\Database\Migrations\Migration0005Vulnerabilities;
use NsolSecurityMonitor\Database\Migrations\Migration0006Quarantine;
use NsolSecurityMonitor\Database\Migrations\Migration0007EventObjects;
use NsolSecurityMonitor\Database\Migrations\Migration0008Notifications;
use NsolSecurityMonitor\Database\Migrations\Migration0009AutoloadOptions;
use NsolSecurityMonitor\Jobs\Lock;

defined( 'ABSPATH' ) || exit;

final class Migrator {

	public const OPTION = 'nsolsm_db_version';

	public function __construct( private Tables $tables ) {}

	/**
	 * Ordered migrations. Append new ones; never reorder or edit shipped ones.
	 *
	 * @return list<Migration>
	 */
	private function migrations(): array {
		return array(
			new Migration0001Events( $this->tables ),
			new Migration0002Scanner( $this->tables ),
			new Migration0003Integrity( $this->tables ),
			new Migration0004Login( $this->tables ),
			new Migration0005Vulnerabilities( $this->tables ),
			new Migration0006Quarantine( $this->tables ),
			new Migration0007EventObjects( $this->tables ),
			new Migration0008Notifications( $this->tables ),
			new Migration0009AutoloadOptions(),
		);
	}

	/**
	 * Version of the newest migration. Kept as a constant so the check that
	 * runs on every request does not load the migration classes; a unit test
	 * keeps it in sync with migrations().
	 */
	public const LATEST = 9;

	public function latest_version(): int {
		return self::LATEST;
	}

	/**
	 * Highest version among the migration classes (for the consistency test).
	 */
	public function highest_defined_version(): int {
		$latest = 0;
		foreach ( $this->migrations() as $m ) {
			$latest = max( $latest, $m->version() );
		}
		return $latest;
	}

	public function current_version(): int {
		return (int) ( is_multisite() ? get_site_option( self::OPTION, 0 ) : get_option( self::OPTION, 0 ) );
	}

	public function needs_migration(): bool {
		return $this->current_version() < $this->latest_version();
	}

	/**
	 * Cheap check on every load; only migrates when behind.
	 */
	public function maybe_migrate(): void {
		if ( $this->needs_migration() ) {
			$this->migrate();
		}
	}

	/**
	 * Apply pending migrations.
	 *
	 * @return list<int> Versions applied.
	 */
	public function migrate(): array {
		$lock = new Lock( 'migrate', 300 );
		if ( ! $lock->acquire() ) {
			return array();
		}
		$applied = array();
		try {
			\NsolSecurityMonitor\Core\Paths::admin_include( 'upgrade.php' );
			$current = $this->current_version();
			foreach ( $this->migrations() as $m ) {
				if ( $m->version() <= $current ) {
					continue;
				}
				$m->up();
				self::store_version( $m->version() );
				$applied[] = $m->version();
				$current   = $m->version();
			}
		} finally {
			$lock->release();
		}
		return $applied;
	}

	/**
	 * Drop every NSOL Security Monitor table. Only called from uninstall when the user opted in.
	 */
	public function drop_all(): void {
		global $wpdb;
		foreach ( $this->tables->all() as $table ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Uninstall only; table name from a fixed allow-list.
			$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $table ) );
		}
		delete_site_option( self::OPTION );
	}

	/**
	 * Single sites keep the schema version autoloaded: it is read on every request.
	 */
	private static function store_version( int $version ): void {
		if ( is_multisite() ) {
			update_site_option( self::OPTION, $version );
		} else {
			update_option( self::OPTION, $version, true );
		}
	}
}
