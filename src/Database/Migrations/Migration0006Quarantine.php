<?php
/**
 * Quarantine tables.
 *
 * `quarantine` holds one row per quarantined file: where it came from, its
 * hashes, permissions and time, the detection evidence, the encrypted vault
 * copy and what happened to it since (restored, deleted). File contents are
 * never stored in the database; they live encrypted in the vault folder.
 * `recovery_log` records every quarantine, restore, replacement, download,
 * verification and deletion attempt, including failures and refusals.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Database\Migrations;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class Migration0006Quarantine implements Migration {

	public function __construct( private Tables $tables ) {}

	public function version(): int {
		return 6;
	}

	public function up(): void {
		global $wpdb;
		$charset    = $wpdb->get_charset_collate();
		$quarantine = $this->tables->name( Tables::QUARANTINE );
		$log        = $this->tables->name( Tables::RECOVERY_LOG );

		dbDelta(
			"CREATE TABLE {$quarantine} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  uuid char(36) NOT NULL DEFAULT '',
  original_path varchar(1024) NOT NULL DEFAULT '',
  path_hash char(40) NOT NULL DEFAULT '',
  original_sha256 char(64) NOT NULL DEFAULT '',
  original_size bigint(20) unsigned NOT NULL DEFAULT 0,
  original_perms smallint(5) unsigned NOT NULL DEFAULT 0,
  original_mtime int(10) unsigned NOT NULL DEFAULT 0,
  vault_file varchar(64) NOT NULL DEFAULT '',
  vault_sha256 char(64) NOT NULL DEFAULT '',
  finding_id bigint(20) unsigned NOT NULL DEFAULT 0,
  classification varchar(32) NOT NULL DEFAULT '',
  rule_id varchar(64) NOT NULL DEFAULT '',
  severity tinyint(3) unsigned NOT NULL DEFAULT 0,
  reason varchar(16) NOT NULL DEFAULT 'manual',
  evidence text NOT NULL,
  note varchar(191) NOT NULL DEFAULT '',
  status varchar(16) NOT NULL DEFAULT 'pending',
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at int(10) unsigned NOT NULL DEFAULT 0,
  updated_at int(10) unsigned NOT NULL DEFAULT 0,
  restored_by bigint(20) unsigned NOT NULL DEFAULT 0,
  restored_at int(10) unsigned NOT NULL DEFAULT 0,
  deleted_by bigint(20) unsigned NOT NULL DEFAULT 0,
  deleted_at int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY uuid (uuid),
  KEY status (status, id),
  KEY path_hash (path_hash),
  KEY finding (finding_id)
) {$charset};"
		);
		dbDelta(
			"CREATE TABLE {$log} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  quarantine_id bigint(20) unsigned NOT NULL DEFAULT 0,
  action varchar(24) NOT NULL DEFAULT '',
  result varchar(16) NOT NULL DEFAULT '',
  path varchar(1024) NOT NULL DEFAULT '',
  message text NOT NULL,
  details text NOT NULL,
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  via varchar(16) NOT NULL DEFAULT '',
  created_at int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY quarantine (quarantine_id, id),
  KEY created (created_at)
) {$charset};"
		);
	}
}
