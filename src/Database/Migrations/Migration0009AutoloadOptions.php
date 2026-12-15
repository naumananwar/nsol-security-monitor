<?php
/**
 * Single sites: load NSOL Security Monitor's settings with WordPress's other autoloaded
 * options instead of one database query each on every request. Multisite
 * installs keep network options, which WordPress caches separately.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Database\Migrations;

defined( 'ABSPATH' ) || exit;

final class Migration0009AutoloadOptions implements Migration {

	public function version(): int {
		return 9;
	}

	public function up(): void {
		if ( is_multisite() ) {
			return;
		}
		// Sections read on every request get a row even before the first
		// save (an empty section means "all defaults"), so a missing option
		// does not cost a query on each page load.
		foreach ( array( 'network', 'logging', 'login', 'hardening' ) as $section ) {
			add_option( 'nsolsm_settings_' . $section, array(), '', true );
		}
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$names   = $wpdb->get_col( $wpdb->prepare( 'SELECT option_name FROM %i WHERE option_name LIKE %s', $wpdb->options, $wpdb->esc_like( 'nsolsm_settings_' ) . '%' ) );
		$names[] = 'nsolsm_db_version';
		wp_set_option_autoload_values( array_fill_keys( array_map( 'strval', $names ), true ) );
	}
}
