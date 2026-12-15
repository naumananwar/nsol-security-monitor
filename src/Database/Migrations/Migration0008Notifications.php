<?php
/**
 * Notification history and delivery state.
 *
 * One row per notification. Repeats of the same alert within the
 * suppression period increase `repeats` on the existing row instead of
 * creating (and sending) a new one. `channels` holds the per-channel
 * delivery state as JSON: status, attempts, last error and send time.
 *
 * Also moves the alert recipients from the vulnerability settings into the
 * shared notification settings, so every alert goes to the same people.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Database\Migrations;

use NsolSecurityMonitor\Core\Capabilities;
use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class Migration0008Notifications implements Migration {

	public function __construct( private Tables $tables ) {}

	public function version(): int {
		return 8;
	}

	public function up(): void {
		global $wpdb;
		$charset = $wpdb->get_charset_collate();
		$table   = $this->tables->name( Tables::NOTIFICATIONS );

		dbDelta(
			"CREATE TABLE {$table} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  blog_id bigint(20) unsigned NOT NULL DEFAULT 0,
  type varchar(32) NOT NULL DEFAULT '',
  severity tinyint(3) unsigned NOT NULL DEFAULT 1,
  title varchar(255) NOT NULL DEFAULT '',
  body text NULL,
  link varchar(255) NOT NULL DEFAULT '',
  dedupe_key char(32) NOT NULL DEFAULT '',
  repeats int(10) unsigned NOT NULL DEFAULT 1,
  status varchar(12) NOT NULL DEFAULT 'unread',
  on_dashboard tinyint(1) unsigned NOT NULL DEFAULT 0,
  channels text NULL,
  next_retry_at int(10) unsigned NOT NULL DEFAULT 0,
  created_at int(10) unsigned NOT NULL DEFAULT 0,
  last_seen_at int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY dedupe (dedupe_key, created_at),
  KEY dashboard (on_dashboard, status, severity),
  KEY retry (next_retry_at),
  KEY created (created_at)
) {$charset};"
		);

		// Shared recipients: copy the old vulnerability alert recipients once.
		$network = Capabilities::is_network_mode();
		$read    = static fn( string $name ) => $network ? get_site_option( $name, array() ) : get_option( $name, array() );
		$vuln    = $read( 'nsolsm_settings_vulnerabilities' );
		$notify  = $read( 'nsolsm_settings_notifications' );
		if ( is_array( $vuln ) && ! empty( $vuln['notify_emails'] ) && is_array( $vuln['notify_emails'] ) ) {
			$notify = is_array( $notify ) ? $notify : array();
			if ( empty( $notify['email_recipients'] ) ) {
				$notify['email_recipients'] = array_values( $vuln['notify_emails'] );
				if ( $network ) {
					update_site_option( 'nsolsm_settings_notifications', $notify );
				} else {
					update_option( 'nsolsm_settings_notifications', $notify, false );
				}
			}
		}
	}
}
