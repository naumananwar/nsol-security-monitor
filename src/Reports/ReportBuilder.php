<?php
/**
 * Collects the data for a client-friendly security report.
 *
 * Every number comes from data the modules recorded; sections without data
 * say so. Period figures are taken from the activity log, which is subject to
 * the log retention settings: events older than the retention period are no
 * longer counted, and the report states the oldest stored event.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Reports;

use NsolSecurityMonitor\Core\Branding;
use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Core\Edition;
use NsolSecurityMonitor\Dashboard\Health;
use NsolSecurityMonitor\Detection\Signatures\SignaturePack;
use NsolSecurityMonitor\Events\EventRepository;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Hardening\Checks;
use NsolSecurityMonitor\Hardening\HardeningManager;
use NsolSecurityMonitor\Integrity\ChangeRepository;
use NsolSecurityMonitor\Integrity\IntegrityRunner;
use NsolSecurityMonitor\Login\LoginManager;
use NsolSecurityMonitor\Quarantine\QuarantineManager;
use NsolSecurityMonitor\Scanner\FindingRepository;
use NsolSecurityMonitor\Scanner\ScanRepository;
use NsolSecurityMonitor\Scanner\ScanTypes;
use NsolSecurityMonitor\Vulnerabilities\FindingRepository as VulnFindings;
use NsolSecurityMonitor\Vulnerabilities\RecordRepository;
use NsolSecurityMonitor\Vulnerabilities\Severity;
use NsolSecurityMonitor\Vulnerabilities\VulnerabilityManager;

defined( 'ABSPATH' ) || exit;

final class ReportBuilder {

	public const SECTIONS = array( 'health', 'malware', 'vulnerabilities', 'integrity', 'logins', 'quarantine', 'hardening', 'events' );

	public const MAX_DAYS = 366;

	public function __construct( private Container $c ) {}

	/**
	 * Validates report options from a request or the command line.
	 *
	 * @param array<string, mixed> $in Raw input.
	 * @return array{from: int, to: int, prepared_for: string, prepared_by: string, notes: string, sections: list<string>}|\WP_Error
	 */
	public static function options( array $in, int $now ) {
		$days = isset( $in['days'] ) ? (int) $in['days'] : 30;
		$to   = $now;
		$from = $now - max( 1, $days ) * DAY_IN_SECONDS;
		if ( ! empty( $in['from'] ) && is_string( $in['from'] ) ) {
			$f = strtotime( $in['from'] . ' 00:00:00 UTC' );
			$t = ! empty( $in['to'] ) && is_string( $in['to'] ) ? strtotime( $in['to'] . ' 23:59:59 UTC' ) : $now;
			if ( false === $f || false === $t || $f > $t ) {
				return new \WP_Error( 'nsolsm_report_period', __( 'Choose a valid period: the start date must be before the end date.', 'nsol-security-monitor' ) );
			}
			$from = $f;
			$to   = min( $t, $now );
		}
		if ( $to - $from > self::MAX_DAYS * DAY_IN_SECONDS ) {
			return new \WP_Error( 'nsolsm_report_period', __( 'A report can cover at most one year.', 'nsol-security-monitor' ) );
		}
		$sections = array();
		foreach ( (array) ( $in['sections'] ?? self::SECTIONS ) as $s ) {
			if ( is_string( $s ) && in_array( $s, self::SECTIONS, true ) ) {
				$sections[] = $s;
			}
		}
		$text = static fn( string $key, int $max ): string => isset( $in[ $key ] ) && is_string( $in[ $key ] ) ? mb_substr( sanitize_text_field( $in[ $key ] ), 0, $max ) : '';
		return array(
			'from'         => $from,
			'to'           => $to,
			'prepared_for' => $text( 'prepared_for', 120 ),
			'prepared_by'  => $text( 'prepared_by', 120 ),
			'notes'        => isset( $in['notes'] ) && is_string( $in['notes'] ) ? mb_substr( sanitize_textarea_field( $in['notes'] ), 0, 2000 ) : '',
			'sections'     => $sections ?: self::SECTIONS,
		);
	}

	/**
	 * @param array{from: int, to: int, prepared_for: string, prepared_by: string, notes: string, sections: list<string>} $o Options.
	 * @return array<string, mixed>
	 */
	public function build( array $o ): array {
		$events = $this->c->get( EventRepository::class );
		$period = array(
			'from' => gmdate( 'Y-m-d H:i:s', $o['from'] ),
			'to'   => gmdate( 'Y-m-d H:i:s', $o['to'] ),
		);
		$count  = static fn( array $f ): int => $events->count( array_merge( $period, $f ) );
		$vuln   = $this->c->get( VulnerabilityManager::class )->overview();
		$data   = array(
			'meta'     => array(
				'site_name'    => wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES ),
				'site_url'     => home_url( '/' ),
				'generated_at' => time(),
				'from'         => $o['from'],
				'to'           => $o['to'],
				'prepared_for' => $o['prepared_for'],
				'prepared_by'  => $o['prepared_by'],
				'notes'        => $o['notes'],
				'sections'     => $o['sections'],
				'edition'      => Edition::name(),
				'version'      => NSOLSM_VERSION,
				'oldest_event' => $events->oldest(),
				'wordpress'    => get_bloginfo( 'version' ),
			),
			'branding' => self::branding(),
		);
		$s      = $o['sections'];

		if ( in_array( 'health', $s, true ) ) {
			$data['health'] = Health::evaluate( Health::facts( $this->c ) );
		}
		if ( in_array( 'malware', $s, true ) ) {
			$scans = array();
			foreach ( $this->c->get( ScanRepository::class )->history( 100 ) as $row ) {
				$done = '' !== (string) $row['finished_at'] ? (int) strtotime( $row['finished_at'] . ' UTC' ) : 0;
				if ( $done < $o['from'] || $done > $o['to'] ) {
					continue;
				}
				$scans[] = array(
					'type'     => ScanTypes::label( (string) $row['scan_type'] ),
					'status'   => (string) $row['status'],
					'finished' => $done,
					'files'    => (int) $row['files_scanned'],
					'findings' => (int) $row['findings_count'],
				);
			}
			$pack            = SignaturePack::bundled();
			$data['malware'] = array(
				'scans'      => $scans,
				'open'       => $this->c->get( FindingRepository::class )->open_summary(),
				'signatures' => $pack->is_valid() ? $pack->version() : '',
			);
		}
		if ( in_array( 'vulnerabilities', $s, true ) ) {
			$repo     = $this->c->get( VulnFindings::class );
			$table    = $this->c->get( RecordRepository::class )->table();
			$open     = array();
			$resolved = 0;
			foreach ( $repo->query( array( 'status' => 'open' ), $table, 50 ) as $v ) {
				$open[] = array(
					'software' => (string) ( $v['software_name'] ?: $v['slug'] ),
					'version'  => (string) $v['installed_version'],
					'title'    => wp_strip_all_tags( (string) $v['title'] ),
					'severity' => Severity::name( (int) $v['severity'] ),
					'cve'      => (string) $v['cve'],
					'fixed'    => implode( ', ', array_map( 'strval', (array) $v['patched_versions'] ) ),
				);
			}
			foreach ( $repo->query( array( 'status' => 'resolved' ), $table, 500 ) as $v ) {
				if ( (int) $v['resolved_at'] >= $o['from'] && (int) $v['resolved_at'] <= $o['to'] ) {
					++$resolved;
				}
			}
			$data['vulnerabilities'] = array(
				'counts'          => $vuln['counts'],
				'open'            => $open,
				'resolved'        => $resolved,
				'updates'         => (int) $vuln['health']['updates'],
				'closed'          => count( $vuln['health']['closed'] ),
				'abandoned'       => count( $vuln['health']['abandoned'] ),
				'plugin_database' => (bool) $vuln['plugin_database'],
				'updated'         => (int) $vuln['freshness']['updated'],
			);
		}
		if ( in_array( 'integrity', $s, true ) ) {
			$data['integrity'] = array(
				'baseline'   => IntegrityRunner::baseline_info(),
				'checks'     => $count( array( 'type' => EventTypes::INTEGRITY_CHECK ) ),
				'detections' => $count( array( 'type' => EventTypes::INTEGRITY_CHANGES ) ),
				'unresolved' => $this->c->get( ChangeRepository::class )->unresolved_summary(),
			);
		}
		if ( in_array( 'logins', $s, true ) ) {
			$login          = $this->c->get( LoginManager::class )->overview();
			$data['logins'] = array(
				'success'     => $count( array( 'type' => EventTypes::AUTH_LOGIN_SUCCESS ) ),
				'failed'      => $count( array( 'type' => EventTypes::AUTH_LOGIN_FAILED ) ),
				'lockouts'    => $count( array( 'type' => EventTypes::AUTH_LOCKOUT ) ),
				'new_devices' => $count( array( 'type' => EventTypes::AUTH_NEW_DEVICE ) ),
				'twofa_fail'  => $count( array( 'type' => EventTypes::TWOFA_FAILED ) ),
				'limits'      => (bool) $login['policy']['enabled'],
				'admins'      => (int) $login['admins']['total'],
				'admins_2fa'  => (int) $login['admins']['total'] - (int) $login['admins']['no_2fa'],
			);
		}
		if ( in_array( 'quarantine', $s, true ) ) {
			$q                  = $this->c->get( QuarantineManager::class )->overview();
			$data['quarantine'] = array(
				'quarantined' => $count( array( 'type' => EventTypes::QUARANTINE_DONE ) ),
				'failed'      => $count( array( 'type' => EventTypes::QUARANTINE_FAILED ) ),
				'restored'    => $count( array( 'type' => EventTypes::RECOVERY_DONE ) ),
				'deleted'     => $count( array( 'type' => EventTypes::QUARANTINE_DELETED ) ),
				'current'     => (int) $q['counts']['quarantined'],
			);
		}
		if ( in_array( 'hardening', $s, true ) ) {
			$h     = $this->c->get( HardeningManager::class )->latest();
			$items = array();
			foreach ( $h['results'] as $r ) {
				if ( in_array( $r['status'] ?? '', array( Checks::FAIL, Checks::WARNING ), true ) ) {
					$items[] = array(
						'title'   => (string) $r['title'],
						'status'  => (string) $r['status'],
						'summary' => (string) ( $r['summary'] ?? '' ),
					);
				}
			}
			usort( $items, static fn( $a, $b ) => strcmp( $a['status'], $b['status'] ) );
			$data['hardening'] = array(
				'checked_at' => (int) $h['checked_at'],
				'counts'     => HardeningManager::counts( $h['results'] ),
				'items'      => $items,
			);
		}
		if ( in_array( 'events', $s, true ) ) {
			$labels  = EventTypes::labels();
			$notable = array();
			foreach ( $events->query( array_merge( $period, array( 'severity_min' => EventTypes::SEVERITY_HIGH ) ), 25 )['items'] as $e ) {
				$notable[] = array(
					'time'     => (int) strtotime( $e['created_at'] . ' UTC' ),
					'label'    => $labels[ $e['type'] ] ?? $e['type'],
					'severity' => (string) $e['severity'],
					'message'  => (string) $e['message'],
				);
			}
			$by_sev         = $events->summary( $period, 1 )['by_severity'];
			$data['events'] = array(
				'total'       => array_sum( $by_sev ),
				'by_severity' => $by_sev,
				'notable'     => $notable,
			);
		}

		/**
		 * Filters report data. Add-ons may add sections (rendered by the
		 * `nsolsm_report_sections_html` filter).
		 *
		 * @param array<string, mixed> $data    Report data.
		 * @param array<string, mixed> $options Validated options.
		 */
		$filtered = apply_filters( 'nsolsm_report_data', $data, $o );
		return is_array( $filtered ) ? $filtered : $data;
	}

	/**
	 * Report branding. White-label add-ons replace it through the
	 * `nsolsm_report_branding` filter; values are validated here.
	 *
	 * @return array{name: string, logo_url: string, accent: string, footer: string}
	 */
	public static function branding(): array {
		$defaults = array(
			'name'     => Branding::get( 'name' ),
			'logo_url' => '',
			'accent'   => '#4f46e5',
			/* translators: 1: product name, 2: version. */
			'footer'   => sprintf( __( 'Generated with %1$s %2$s.', 'nsol-security-monitor' ), Branding::get( 'name' ), NSOLSM_VERSION ),
		);
		/**
		 * Filters report branding (white-label reports).
		 *
		 * @param array{name: string, logo_url: string, accent: string, footer: string} $branding Branding.
		 */
		$b   = apply_filters( 'nsolsm_report_branding', $defaults );
		$b   = is_array( $b ) ? $b : $defaults;
		$out = $defaults;
		if ( isset( $b['name'] ) && is_string( $b['name'] ) ) {
			$out['name'] = mb_substr( sanitize_text_field( $b['name'] ), 0, 80 );
		}
		if ( isset( $b['logo_url'] ) && is_string( $b['logo_url'] ) && ( str_starts_with( $b['logo_url'], 'https://' ) || str_starts_with( $b['logo_url'], 'data:image/png;base64,' ) ) ) {
			$out['logo_url'] = esc_url_raw( $b['logo_url'], array( 'https', 'data' ) );
		}
		if ( isset( $b['accent'] ) && is_string( $b['accent'] ) && preg_match( '/^#[0-9a-fA-F]{6}$/', $b['accent'] ) ) {
			$out['accent'] = $b['accent'];
		}
		if ( isset( $b['footer'] ) && is_string( $b['footer'] ) ) {
			$out['footer'] = mb_substr( sanitize_text_field( $b['footer'] ), 0, 200 );
		}
		return $out;
	}
}
