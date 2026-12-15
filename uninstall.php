<?php
/**
 * Uninstall routine.
 *
 * Data is removed only when the administrator enabled "Delete all NSOL Security Monitor
 * data when the plugin is deleted". Quarantined files are never deleted here,
 * because they may be the only copy of a file the site owner still needs.
 *
 * @package NsolSecurityMonitor
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

if ( version_compare( PHP_VERSION, '8.1', '<' ) ) {
	return;
}

define( 'NSOLSM_FILE', __DIR__ . '/nsol-security-monitor.php' );
define( 'NSOLSM_DIR', __DIR__ . '/' );

require_once __DIR__ . '/src/Autoloader.php';
\NsolSecurityMonitor\Autoloader::register( __DIR__ . '/src/' );

nsolsm_uninstall();

/**
 * Runs inside a function to keep variables out of the global scope.
 */
function nsolsm_uninstall(): void {
	$schema   = new \NsolSecurityMonitor\Settings\Schema();
	$settings = new \NsolSecurityMonitor\Settings\Settings( $schema );

	// Read the flag from both stores: network mode may have changed before uninstall.
	$single  = get_option( 'nsolsm_settings_advanced', array() );
	$network = get_site_option( 'nsolsm_settings_advanced', array() );
	$delete  = ( is_array( $single ) && ! empty( $single['delete_data_on_uninstall'] ) ) || ( is_array( $network ) && ! empty( $network['delete_data_on_uninstall'] ) );

	wp_clear_scheduled_hook( 'nsolsm_daily_maintenance' );
	wp_clear_scheduled_hook( 'nsolsm_scheduled_scan' );
	wp_clear_scheduled_hook( 'nsolsm_integrity_check' );
	wp_clear_scheduled_hook( 'nsolsm_integrity_after_update' );
	wp_clear_scheduled_hook( 'nsolsm_integrity_retry' );
	wp_unschedule_hook( 'nsolsm_scan_tick' );
	wp_clear_scheduled_hook( 'nsolsm_vuln_check' );
	wp_clear_scheduled_hook( 'nsolsm_vuln_tick' );
	wp_clear_scheduled_hook( 'nsolsm_vuln_rematch' );
	delete_site_option( 'nsolsm_vuln_job' );
	wp_clear_scheduled_hook( 'nsolsm_quarantine_maintenance' );
	// A third-party API key is a credential: never left behind, even when other data is kept.
	delete_site_option( 'nsolsm_wordfence_key' );
	// Slack and webhook addresses are credentials too.
	delete_site_option( 'nsolsm_notify_channels' );
	wp_clear_scheduled_hook( 'nsolsm_notifications_deliver' );
	// Server rules NSOL Security Monitor added to .htaccess files are removed: nothing is left behind in server configuration.
	$nsolsm_rules = new \NsolSecurityMonitor\Hardening\ServerRules( new \NsolSecurityMonitor\Quarantine\HealthCheck() );
	foreach ( array( \NsolSecurityMonitor\Hardening\ServerRules::UPLOADS_PHP, \NsolSecurityMonitor\Hardening\ServerRules::NO_INDEXES ) as $nsolsm_rule ) {
		$nsolsm_rules->revert( $nsolsm_rule );
	}
	delete_site_option( 'nsolsm_hardening_rules' );

	if ( ! $delete ) {
		return;
	}

	( new \NsolSecurityMonitor\Database\Migrator( new \NsolSecurityMonitor\Database\Tables() ) )->drop_all();
	$settings->delete_all();
	\NsolSecurityMonitor\Jobs\Lock::release_all();
	delete_site_option( 'nsolsm_last_maintenance' );
	delete_site_option( 'nsolsm_job_token' );
	delete_site_option( 'nsolsm_integrity_baseline' );
	delete_site_option( 'nsolsm_integrity_last_full' );
	delete_site_option( 'nsolsm_update_events' );
	delete_site_option( 'nsolsm_admin_snapshot' );
	delete_site_option( 'nsolsm_login_tracking_since' );
	delete_site_option( 'nsolsm_vuln_status' );
	delete_site_option( 'nsolsm_wporg_status' );
	delete_site_option( 'nsolsm_wporg_seen' );
	delete_site_option( 'nsolsm_vault_test' );
	delete_site_option( 'nsolsm_emergency_restore' );
	delete_site_option( 'nsolsm_hardening_results' );
	delete_site_option( 'nsolsm_setup' );
	// The quarantine folder and its location (nsolsm_vault) are kept on purpose: quarantined files
	// may be the only copy of something the site owner needs. Reinstalling picks the folder up again.

	// Two-factor secrets, backup codes and login history kept per user (all sites share the users table).
	foreach ( array_merge( \NsolSecurityMonitor\Login\TwoFactor\TwoFactorManager::ALL_META, array( 'nsolsm_last_login', 'nsolsm_known_logins' ) ) as $meta_key ) {
		delete_metadata( 'user', 0, $meta_key, '', true );
	}

	global $wpdb;
	// Rate-limit transients.
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery
	$wpdb->query(
		$wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
			$wpdb->esc_like( '_transient_nsolsm_' ) . '%',
			$wpdb->esc_like( '_transient_timeout_nsolsm_' ) . '%',
			$wpdb->esc_like( '_site_transient_nsolsm_' ) . '%',
			$wpdb->esc_like( '_site_transient_timeout_nsolsm_' ) . '%'
		)
	);
	if ( is_multisite() ) {
		// Core checksum cache (site transients live in sitemeta on multisite).
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->sitemeta} WHERE meta_key LIKE %s OR meta_key LIKE %s",
				$wpdb->esc_like( '_site_transient_nsolsm_' ) . '%',
				$wpdb->esc_like( '_site_transient_timeout_nsolsm_' ) . '%'
			)
		);
	}
}
