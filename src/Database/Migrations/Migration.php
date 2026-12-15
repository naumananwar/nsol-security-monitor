<?php
/**
 * Migration contract.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Database\Migrations;

defined( 'ABSPATH' ) || exit;

interface Migration {

	public function version(): int;

	/**
	 * Apply the migration. Must be idempotent (dbDelta-style) so a retry after a
	 * partial failure is safe.
	 */
	public function up(): void;
}
