<?php
/**
 * Vulnerability intelligence tables.
 *
 * `vuln_records` holds vulnerability records from the configured sources,
 * only for software installed on this site (one row per record and
 * affected product). `vuln_findings` links records to installed software,
 * with first/last seen times and how each finding ended (updated, removed,
 * record changed), so the history stays available after a fix.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Database\Migrations;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class Migration0005Vulnerabilities implements Migration {

	public function __construct( private Tables $tables ) {}

	public function version(): int {
		return 5;
	}

	public function up(): void {
		global $wpdb;
		$charset  = $wpdb->get_charset_collate();
		$records  = $this->tables->name( Tables::VULN_RECORDS );
		$findings = $this->tables->name( Tables::VULN_FINDINGS );

		dbDelta(
			"CREATE TABLE {$records} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  source varchar(32) NOT NULL DEFAULT '',
  source_id varchar(100) NOT NULL DEFAULT '',
  software_type varchar(10) NOT NULL DEFAULT '',
  slug varchar(191) NOT NULL DEFAULT '',
  software_name varchar(255) NOT NULL DEFAULT '',
  title text NOT NULL,
  description text NOT NULL,
  affected text NOT NULL,
  patched tinyint(1) NOT NULL DEFAULT 0,
  patched_versions text NOT NULL,
  remediation text NOT NULL,
  severity tinyint(3) unsigned NOT NULL DEFAULT 0,
  cvss_score decimal(3,1) DEFAULT NULL,
  cvss_rating varchar(16) NOT NULL DEFAULT '',
  cvss_vector varchar(191) NOT NULL DEFAULT '',
  cve varchar(32) NOT NULL DEFAULT '',
  cwe varchar(255) NOT NULL DEFAULT '',
  reference_url varchar(255) NOT NULL DEFAULT '',
  refs text NOT NULL,
  informational tinyint(1) NOT NULL DEFAULT 0,
  published int(10) unsigned NOT NULL DEFAULT 0,
  updated int(10) unsigned NOT NULL DEFAULT 0,
  copyrights text NOT NULL,
  hash char(40) NOT NULL DEFAULT '',
  fetched_at int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY source_record (source, source_id, software_type, slug),
  KEY software (software_type, slug)
) {$charset};"
		);
		dbDelta(
			"CREATE TABLE {$findings} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  record_id bigint(20) unsigned NOT NULL DEFAULT 0,
  software_type varchar(10) NOT NULL DEFAULT '',
  slug varchar(191) NOT NULL DEFAULT '',
  software_name varchar(255) NOT NULL DEFAULT '',
  installed_version varchar(64) NOT NULL DEFAULT '',
  status varchar(16) NOT NULL DEFAULT 'open',
  match_type varchar(16) NOT NULL DEFAULT 'affected',
  first_seen int(10) unsigned NOT NULL DEFAULT 0,
  last_seen int(10) unsigned NOT NULL DEFAULT 0,
  resolved_at int(10) unsigned NOT NULL DEFAULT 0,
  resolved_reason varchar(32) NOT NULL DEFAULT '',
  resolved_version varchar(64) NOT NULL DEFAULT '',
  ignored_by bigint(20) unsigned NOT NULL DEFAULT 0,
  ignored_at int(10) unsigned NOT NULL DEFAULT 0,
  ignore_note varchar(191) NOT NULL DEFAULT '',
  notified_at int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY record_software (record_id, software_type, slug),
  KEY status (status),
  KEY software (software_type, slug)
) {$charset};"
		);
	}
}
