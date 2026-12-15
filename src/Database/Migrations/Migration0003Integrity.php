<?php
/**
 * File integrity tables: the baseline index, the change history and the
 * optional store of earlier file versions used for comparisons.
 *
 * The index keeps two states per file: the baseline (what an administrator
 * or a verified update accepted) and the state seen by the latest check.
 * A change stays unresolved until it is trusted, which moves the baseline,
 * or until the file returns to its baseline content.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Database\Migrations;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class Migration0003Integrity implements Migration {

	public function __construct( private Tables $tables ) {}

	public function version(): int {
		return 3;
	}

	public function up(): void {
		global $wpdb;
		$charset   = $wpdb->get_charset_collate();
		$index     = $this->tables->name( Tables::FILE_INDEX );
		$changes   = $this->tables->name( Tables::FILE_CHANGES );
		$snapshots = $this->tables->name( Tables::FILE_SNAPSHOTS );

		dbDelta(
			"CREATE TABLE {$index} (
  path_hash char(40) NOT NULL,
  path varchar(1024) NOT NULL,
  area varchar(16) NOT NULL DEFAULT '',
  source varchar(191) NOT NULL DEFAULT '',
  source_version varchar(64) NOT NULL DEFAULT '',
  state varchar(12) NOT NULL DEFAULT 'ok',
  base_sha256 char(64) NOT NULL DEFAULT '',
  base_size bigint(20) unsigned NOT NULL DEFAULT 0,
  base_perms smallint(5) unsigned NOT NULL DEFAULT 0,
  base_mtime int(10) unsigned NOT NULL DEFAULT 0,
  baseline_at datetime DEFAULT NULL,
  trusted_by bigint(20) unsigned NOT NULL DEFAULT 0,
  cur_sha256 char(64) NOT NULL DEFAULT '',
  cur_size bigint(20) unsigned NOT NULL DEFAULT 0,
  cur_perms smallint(5) unsigned NOT NULL DEFAULT 0,
  cur_mtime int(10) unsigned NOT NULL DEFAULT 0,
  cur_ctime int(10) unsigned NOT NULL DEFAULT 0,
  cur_inode bigint(20) unsigned NOT NULL DEFAULT 0,
  ref_state varchar(12) NOT NULL DEFAULT '',
  hashed_at int(10) unsigned NOT NULL DEFAULT 0,
  seen_check bigint(20) unsigned NOT NULL DEFAULT 0,
  open_change bigint(20) unsigned NOT NULL DEFAULT 0,
  change_count int(10) unsigned NOT NULL DEFAULT 0,
  last_change_at datetime DEFAULT NULL,
  PRIMARY KEY  (path_hash),
  KEY area (area),
  KEY state (state),
  KEY seen_check (seen_check),
  KEY base_sha256 (base_sha256),
  KEY cur_sha256 (cur_sha256)
) {$charset};"
		);

		dbDelta(
			"CREATE TABLE {$changes} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  path_hash char(40) NOT NULL,
  path varchar(1024) NOT NULL,
  area varchar(16) NOT NULL DEFAULT '',
  source varchar(191) NOT NULL DEFAULT '',
  source_version varchar(64) NOT NULL DEFAULT '',
  change_type varchar(12) NOT NULL,
  old_sha256 char(64) NOT NULL DEFAULT '',
  new_sha256 char(64) NOT NULL DEFAULT '',
  old_size bigint(20) DEFAULT NULL,
  new_size bigint(20) DEFAULT NULL,
  old_perms smallint(5) unsigned DEFAULT NULL,
  new_perms smallint(5) unsigned DEFAULT NULL,
  old_mtime int(10) unsigned DEFAULT NULL,
  new_mtime int(10) unsigned DEFAULT NULL,
  reference varchar(16) NOT NULL DEFAULT 'none',
  event_id varchar(40) NOT NULL DEFAULT '',
  event_label varchar(255) NOT NULL DEFAULT '',
  risk tinyint(3) unsigned NOT NULL DEFAULT 1,
  reasons text DEFAULT NULL,
  status varchar(16) NOT NULL DEFAULT 'open',
  auto tinyint(1) unsigned NOT NULL DEFAULT 0,
  note varchar(255) NOT NULL DEFAULT '',
  check_id bigint(20) unsigned NOT NULL DEFAULT 0,
  detected_at datetime NOT NULL,
  last_seen_at datetime NOT NULL,
  status_by bigint(20) unsigned NOT NULL DEFAULT 0,
  status_at datetime DEFAULT NULL,
  PRIMARY KEY  (id),
  KEY status_risk (status,risk),
  KEY path_hash (path_hash),
  KEY detected_at (detected_at),
  KEY event_id (event_id),
  KEY old_sha256 (old_sha256),
  KEY new_sha256 (new_sha256)
) {$charset};"
		);

		dbDelta(
			"CREATE TABLE {$snapshots} (
  sha256 char(64) NOT NULL,
  size int(10) unsigned NOT NULL DEFAULT 0,
  stored_size int(10) unsigned NOT NULL DEFAULT 0,
  redacted tinyint(1) unsigned NOT NULL DEFAULT 0,
  content longblob NOT NULL,
  created_at datetime NOT NULL,
  PRIMARY KEY  (sha256)
) {$charset};"
		);
	}
}
