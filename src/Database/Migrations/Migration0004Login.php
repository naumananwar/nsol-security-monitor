<?php
/**
 * Login protection tables.
 *
 * `login_attempts` holds failed authentication attempts for the short time
 * they are needed to detect brute force (purged after 48 hours). Usernames
 * are stored only as a keyed fingerprint. `lockouts` holds IP restrictions
 * and their history (purged 30 days after they end).
 *
 * Both tables store an "IP key": the address itself for IPv4, the /64 prefix
 * for IPv6, because one IPv6 subscriber usually controls a whole /64.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Database\Migrations;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class Migration0004Login implements Migration {

	public function __construct( private Tables $tables ) {}

	public function version(): int {
		return 4;
	}

	public function up(): void {
		global $wpdb;
		$charset  = $wpdb->get_charset_collate();
		$attempts = $this->tables->name( Tables::LOGIN_ATTEMPTS );
		$lockouts = $this->tables->name( Tables::LOCKOUTS );

		dbDelta(
			"CREATE TABLE {$attempts} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ip_key varchar(64) NOT NULL DEFAULT '',
  user_hash char(16) NOT NULL DEFAULT '',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  kind varchar(16) NOT NULL DEFAULT 'password',
  created_at int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY ip_time (ip_key, created_at),
  KEY user_time (user_hash, created_at),
  KEY created (created_at)
) {$charset};"
		);

		dbDelta(
			"CREATE TABLE {$lockouts} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ip_key varchar(64) NOT NULL DEFAULT '',
  level tinyint(3) unsigned NOT NULL DEFAULT 1,
  reason varchar(20) NOT NULL DEFAULT 'brute_force',
  attempts int(10) unsigned NOT NULL DEFAULT 0,
  usernames smallint(5) unsigned NOT NULL DEFAULT 0,
  blocked int(10) unsigned NOT NULL DEFAULT 0,
  note varchar(191) NOT NULL DEFAULT '',
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at int(10) unsigned NOT NULL DEFAULT 0,
  expires_at int(10) unsigned NOT NULL DEFAULT 0,
  released_at int(10) unsigned NOT NULL DEFAULT 0,
  released_by bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY ip_active (ip_key, expires_at),
  KEY expires (expires_at),
  KEY created (created_at)
) {$charset};"
		);

		// Sites upgrading from 0.3 do not run the activator: record when login tracking began.
		if ( false === get_site_option( 'nsolsm_login_tracking_since' ) ) {
			update_site_option( 'nsolsm_login_tracking_since', time() );
		}
	}
}
