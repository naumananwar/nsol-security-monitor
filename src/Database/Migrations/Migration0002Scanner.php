<?php
/**
 * Scanner tables: scan jobs, the per-scan work queue and findings.
 *
 * File contents are never stored; findings keep only short, sanitized
 * evidence excerpts.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Database\Migrations;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class Migration0002Scanner implements Migration {

	public function __construct( private Tables $tables ) {}

	public function version(): int {
		return 2;
	}

	public function up(): void {
		global $wpdb;
		$charset  = $wpdb->get_charset_collate();
		$scans    = $this->tables->name( Tables::SCANS );
		$items    = $this->tables->name( Tables::SCAN_ITEMS );
		$findings = $this->tables->name( Tables::FINDINGS );

		dbDelta(
			"CREATE TABLE {$scans} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  scan_type varchar(20) NOT NULL,
  status varchar(20) NOT NULL DEFAULT 'queued',
  phase varchar(20) NOT NULL DEFAULT 'prepare',
  options longtext DEFAULT NULL,
  cursor_state longtext DEFAULT NULL,
  stats longtext DEFAULT NULL,
  files_total int(10) unsigned NOT NULL DEFAULT 0,
  files_scanned int(10) unsigned NOT NULL DEFAULT 0,
  files_skipped int(10) unsigned NOT NULL DEFAULT 0,
  findings_count int(10) unsigned NOT NULL DEFAULT 0,
  attempts tinyint(3) unsigned NOT NULL DEFAULT 0,
  triggered_by varchar(20) NOT NULL DEFAULT 'manual',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  error text DEFAULT NULL,
  created_at datetime NOT NULL,
  started_at datetime DEFAULT NULL,
  heartbeat_at datetime DEFAULT NULL,
  finished_at datetime DEFAULT NULL,
  PRIMARY KEY  (id),
  KEY status (status),
  KEY created_at (created_at)
) {$charset};"
		);

		dbDelta(
			"CREATE TABLE {$items} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  scan_id bigint(20) unsigned NOT NULL,
  path varchar(1024) NOT NULL,
  path_hash char(40) NOT NULL,
  root varchar(16) NOT NULL DEFAULT '',
  file_size bigint(20) unsigned NOT NULL DEFAULT 0,
  file_mtime int(10) unsigned NOT NULL DEFAULT 0,
  status tinyint(3) unsigned NOT NULL DEFAULT 0,
  attempts tinyint(3) unsigned NOT NULL DEFAULT 0,
  note varchar(64) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  KEY scan_status (scan_id,status,id),
  KEY scan_path (scan_id,path_hash)
) {$charset};"
		);

		dbDelta(
			"CREATE TABLE {$findings} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  path varchar(1024) NOT NULL,
  path_hash char(40) NOT NULL,
  rule_id varchar(64) NOT NULL,
  method varchar(16) NOT NULL,
  classification varchar(24) NOT NULL,
  severity tinyint(3) unsigned NOT NULL DEFAULT 1,
  confidence tinyint(3) unsigned NOT NULL DEFAULT 0,
  title varchar(191) NOT NULL DEFAULT '',
  description text NOT NULL,
  recommendation text NOT NULL,
  evidence longtext DEFAULT NULL,
  file_hash char(64) NOT NULL DEFAULT '',
  file_size bigint(20) unsigned NOT NULL DEFAULT 0,
  file_mtime int(10) unsigned NOT NULL DEFAULT 0,
  status varchar(16) NOT NULL DEFAULT 'open',
  first_seen datetime NOT NULL,
  last_seen datetime NOT NULL,
  last_scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
  status_changed_by bigint(20) unsigned NOT NULL DEFAULT 0,
  status_changed_at datetime DEFAULT NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY path_rule (path_hash,rule_id),
  KEY status_severity (status,severity),
  KEY last_scan (last_scan_id)
) {$charset};"
		);
	}
}
