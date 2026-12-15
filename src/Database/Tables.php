<?php
/**
 * Table name resolution.
 *
 * All tables use the network base prefix: on multisite every site shares one
 * filesystem, so scan and integrity data are network-wide, while per-site
 * records (events) carry a blog_id column.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Database;

defined( 'ABSPATH' ) || exit;

final class Tables {

	public const EVENTS     = 'events';
	public const SCANS      = 'scans';
	public const SCAN_ITEMS = 'scan_items';
	public const FINDINGS   = 'findings';

	public const FILE_INDEX     = 'file_index';
	public const FILE_CHANGES   = 'file_changes';
	public const FILE_SNAPSHOTS = 'file_snapshots';

	public const LOGIN_ATTEMPTS = 'login_attempts';
	public const LOCKOUTS       = 'lockouts';

	public const VULN_RECORDS  = 'vuln_records';
	public const VULN_FINDINGS = 'vuln_findings';

	public const QUARANTINE   = 'quarantine';
	public const RECOVERY_LOG = 'recovery_log';

	public const NOTIFICATIONS = 'notifications';

	/**
	 * Known logical table names. Used to reject anything else.
	 *
	 * @var list<string>
	 */
	private const KNOWN = array( self::EVENTS, self::SCANS, self::SCAN_ITEMS, self::FINDINGS, self::FILE_INDEX, self::FILE_CHANGES, self::FILE_SNAPSHOTS, self::LOGIN_ATTEMPTS, self::LOCKOUTS, self::VULN_RECORDS, self::VULN_FINDINGS, self::QUARANTINE, self::RECOVERY_LOG, self::NOTIFICATIONS );

	public function name( string $logical ): string {
		global $wpdb;
		if ( ! in_array( $logical, self::KNOWN, true ) ) {
			throw new \InvalidArgumentException( 'Unknown NSOL Security Monitor table.' );
		}
		return $wpdb->base_prefix . 'nsolsm_' . $logical;
	}


	/**
	 * @return array<string, string> Logical name => physical name.
	 */
	public function all(): array {
		$out = array();
		foreach ( self::KNOWN as $logical ) {
			$out[ $logical ] = $this->name( $logical );
		}
		return $out;
	}
}
