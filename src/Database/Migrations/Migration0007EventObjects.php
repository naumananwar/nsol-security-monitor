<?php
/**
 * Index on the affected object of events, so the activity log can show
 * everything that happened to one user, plugin, file or setting quickly.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Database\Migrations;

use NsolSecurityMonitor\Database\Tables;

defined( 'ABSPATH' ) || exit;

final class Migration0007EventObjects implements Migration {

	public function __construct( private Tables $tables ) {}

	public function version(): int {
		return 7;
	}

	public function up(): void {
		global $wpdb;
		$table = $this->tables->name( Tables::EVENTS );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$exists = $wpdb->get_var( $wpdb->prepare( 'SHOW INDEX FROM %i WHERE Key_name = %s', $table, 'object_ref' ) );
		if ( null === $exists ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Adding an index in a versioned migration.
			$wpdb->query( $wpdb->prepare( 'ALTER TABLE %i ADD KEY object_ref (object_type, object_id(64))', $table ) );
		}
	}
}
