<?php
/**
 * Creates the security events table.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Database\Migrations;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class Migration0001Events implements Migration {

	public function __construct( private Tables $tables ) {}

	public function version(): int {
		return 1;
	}

	public function up(): void {
		global $wpdb;
		$table   = $this->tables->name( Tables::EVENTS );
		$charset = $wpdb->get_charset_collate();

		// dbDelta formatting rules: two spaces after PRIMARY KEY, one field per line.
		$sql = "CREATE TABLE {$table} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  blog_id bigint(20) unsigned NOT NULL DEFAULT 0,
  event_type varchar(64) NOT NULL,
  severity tinyint(3) unsigned NOT NULL DEFAULT 1,
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  ip varbinary(16) DEFAULT NULL,
  user_agent varchar(255) NOT NULL DEFAULT '',
  object_type varchar(32) NOT NULL DEFAULT '',
  object_id varchar(191) NOT NULL DEFAULT '',
  message text NOT NULL,
  result varchar(16) NOT NULL DEFAULT 'success',
  meta longtext DEFAULT NULL,
  created_at datetime NOT NULL,
  PRIMARY KEY  (id),
  KEY created_at (created_at),
  KEY type_created (event_type,created_at),
  KEY severity_created (severity,created_at),
  KEY user_id (user_id),
  KEY ip (ip),
  KEY blog_created (blog_id,created_at)
) {$charset};";

		dbDelta( $sql );
	}
}
