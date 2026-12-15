<?php
/**
 * Compact, machine-readable security status of this site.
 *
 * Intended for a central (agency) dashboard that monitors many sites: the
 * dashboard authenticates with a WordPress application password of a user
 * who has the "nsolsm_view" capability and reads GET /nsolsm/v1/status.
 * The snapshot contains counts, timestamps and rule results only: no user
 * names, IP addresses, file paths or secrets.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Dashboard;

use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Core\Edition;
use NsolSecurityMonitor\Events\EventRepository;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Hardening\HardeningManager;
use NsolSecurityMonitor\Integrity\ChangeRepository;
use NsolSecurityMonitor\Notifications\NotificationRepository;
use NsolSecurityMonitor\Quarantine\QuarantineManager;
use NsolSecurityMonitor\Scanner\FindingRepository;
use NsolSecurityMonitor\Scanner\ScanRepository;
use NsolSecurityMonitor\Vulnerabilities\VulnerabilityManager;

defined( 'ABSPATH' ) || exit;

final class StatusSnapshot {

	/** Version of this response format; bumped on incompatible changes. */
	public const SCHEMA = 1;

	/**
	 * @return array<string, mixed>
	 */
	public static function build( Container $c ): array {
		$facts  = Health::facts( $c );
		$health = Health::evaluate( $facts );
		$vuln   = $c->get( VulnerabilityManager::class )->overview();
		$events = $c->get( EventRepository::class );
		$since  = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
		$unread = $c->get( NotificationRepository::class )->unread_by_severity();
		$scan   = $c->get( ScanRepository::class )->active();
		$failed = array();
		foreach ( $health['rules'] as $r ) {
			if ( Health::FAIL === $r['status'] ) {
				$failed[] = array(
					'id'       => $r['id'],
					'severity' => $r['severity'],
				);
			}
		}
		return array(
			'schema'          => self::SCHEMA,
			'generated_at'    => gmdate( 'c' ),
			'site'            => array(
				'url'       => home_url( '/' ),
				'name'      => wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES ),
				'wordpress' => get_bloginfo( 'version' ),
				'php'       => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION,
				'multisite' => is_multisite(),
			),
			'plugin'          => array(
				'version' => NSOLSM_VERSION,
				'edition' => Edition::slug(),
			),
			'health'          => array(
				'level'     => $health['level'],
				'passed'    => $health['passed'],
				'evaluated' => $health['evaluated'],
				'failed'    => $failed,
			),
			'malware'         => array(
				'last_scan'   => $facts['scanned_at'] ? gmdate( 'c', (int) $facts['scanned_at'] ) : null,
				'scan_active' => null !== $scan,
				'open'        => $c->get( FindingRepository::class )->open_summary()['by_classification'],
			),
			'integrity'       => array(
				'baseline'   => (bool) $facts['baseline_ready'],
				'last_check' => $facts['integrity_at'] ? gmdate( 'c', (int) $facts['integrity_at'] ) : null,
				'unresolved' => $c->get( ChangeRepository::class )->unresolved_summary(),
			),
			'vulnerabilities' => array(
				'open'            => $vuln['counts']['by_severity'],
				'updates'         => (int) $vuln['health']['updates'],
				'closed_plugins'  => count( $vuln['health']['closed'] ),
				'plugin_database' => (bool) $vuln['plugin_database'],
				'data_updated'    => $vuln['freshness']['updated'] ? gmdate( 'c', (int) $vuln['freshness']['updated'] ) : null,
			),
			'logins_24h'      => array(
				'success'  => $events->count_type_since( EventTypes::AUTH_LOGIN_SUCCESS, $since ),
				'failed'   => $events->count_type_since( EventTypes::AUTH_LOGIN_FAILED, $since ),
				'lockouts' => $events->count_type_since( EventTypes::AUTH_LOCKOUT, $since ),
			),
			'quarantine'      => array(
				'files' => (int) $c->get( QuarantineManager::class )->overview()['counts']['quarantined'],
			),
			'hardening'       => array(
				'checked_at' => $facts['hardening_at'] ? gmdate( 'c', (int) $facts['hardening_at'] ) : null,
				'counts'     => HardeningManager::counts( $c->get( HardeningManager::class )->latest()['results'] ),
			),
			'alerts'          => array(
				'unread_critical' => (int) ( $unread[ EventTypes::SEVERITY_CRITICAL ] ?? 0 ),
				'unread_high'     => (int) ( $unread[ EventTypes::SEVERITY_HIGH ] ?? 0 ),
			),
		);
	}
}
