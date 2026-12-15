<?php
/**
 * Dashboard summary built only from data that actually exists.
 *
 * Modules that are not installed are reported as such; nothing is inferred
 * or simulated.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Hardening\HardeningManager;
use NsolSecurityMonitor\Notifications\NotificationRepository;
use NsolSecurityMonitor\Core\Plugin;
use NsolSecurityMonitor\Events\EventRepository;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Integrity\ChangeRepository;
use NsolSecurityMonitor\Integrity\IntegrityRunner;
use NsolSecurityMonitor\Scanner\FindingRepository;
use NsolSecurityMonitor\Scanner\ScanRepository;
use NsolSecurityMonitor\Scanner\ScanTypes;
use NsolSecurityMonitor\Dashboard\Health;
use NsolSecurityMonitor\Detection\Signatures\SignaturePack;
use NsolSecurityMonitor\Integrity\IndexRepository;
use NsolSecurityMonitor\Setup\SetupState;

defined( 'ABSPATH' ) || exit;

final class DashboardController extends Controller {

	public function register_routes(): void {
		register_rest_route(
			Router::NAMESPACE,
			'/dashboard',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'summary' ),
				'permission_callback' => $this->can_view(),
			)
		);
		register_rest_route(
			Router::NAMESPACE,
			'/status',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'status' ),
				'permission_callback' => $this->can_view(),
			)
		);
	}

	/**
	 * Compact status for central monitoring (see StatusSnapshot).
	 *
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function status() {
		$limited = $this->rate_limit( 'status', 60, 60 );
		if ( $limited ) {
			return $limited;
		}
		return $this->respond( \NsolSecurityMonitor\Dashboard\StatusSnapshot::build( $this->container ) );
	}

	/**
	 * @param array<string, mixed>|null $last_scan Last completed scan.
	 * @return array{id: string, label: string, status: string, detail: string}
	 */
	private function scanner_module( ?array $last_scan, string $schedule ): array {
		if ( ! $last_scan ) {
			return array(
				'id'     => 'scanner',
				'label'  => __( 'Malware scanner', 'nsol-security-monitor' ),
				'status' => 'attention',
				'detail' => __( 'No scan has completed yet. Run a scan to check files for known malware, suspicious code and modified core files.', 'nsol-security-monitor' ),
			);
		}
		$age  = time() - (int) strtotime( $last_scan['finished_at'] . ' UTC' );
		$when = human_time_diff( time() - $age );
		return array(
			'id'     => 'scanner',
			'label'  => __( 'Malware scanner', 'nsol-security-monitor' ),
			'status' => $age > 8 * DAY_IN_SECONDS ? 'attention' : 'active',
			/* translators: 1: time since last scan, 2: schedule (off/daily/weekly). */
			'detail' => sprintf( __( 'Last completed scan %1$s ago. Scheduled scans: %2$s.', 'nsol-security-monitor' ), $when, 'off' === $schedule ? __( 'off', 'nsol-security-monitor' ) : ( 'weekly' === $schedule ? __( 'weekly', 'nsol-security-monitor' ) : __( 'daily', 'nsol-security-monitor' ) ) ),
		);
	}

	/**
	 * @param array{status: string, built_at: int}           $baseline Baseline info.
	 * @param array<string, mixed>|null                      $last     Last completed integrity check.
	 * @param array{total: int, by_risk: array<string, int>} $open Unresolved changes.
	 * @return array{id: string, label: string, status: string, detail: string}
	 */
	private function integrity_module( array $baseline, ?array $last, array $open, string $schedule ): array {
		$label = __( 'File integrity monitoring', 'nsol-security-monitor' );
		if ( 'ready' !== $baseline['status'] ) {
			return array(
				'id'     => 'integrity',
				'label'  => $label,
				'status' => 'attention',
				'detail' => __( 'No baseline recorded yet. Record one to be told about new, modified and deleted files.', 'nsol-security-monitor' ),
			);
		}
		$when   = $last ? human_time_diff( (int) strtotime( $last['finished_at'] . ' UTC' ) ) : '';
		$detail = $last
			/* translators: %s: time since the last check */
			? sprintf( __( 'Last check %s ago.', 'nsol-security-monitor' ), $when )
			: __( 'Baseline recorded; no check since.', 'nsol-security-monitor' );
		if ( $open['total'] > 0 ) {
			/* translators: %d: number of changes */
			$detail .= ' ' . sprintf( _n( '%d file change needs review.', '%d file changes need review.', $open['total'], 'nsol-security-monitor' ), $open['total'] );
		}
		if ( 'off' === $schedule ) {
			$detail .= ' ' . __( 'Scheduled checks are off.', 'nsol-security-monitor' );
		}
		$stale = ! $last || time() - (int) strtotime( $last['finished_at'] . ' UTC' ) > 3 * DAY_IN_SECONDS;
		return array(
			'id'     => 'integrity',
			'label'  => $label,
			'status' => ( $open['total'] > 0 || $stale || 'off' === $schedule ) ? 'attention' : 'active',
			'detail' => $detail,
		);
	}

	/**
	 * @return array{id: string, label: string, status: string, detail: string}
	 */
	private function login_module(): array {
		$label = __( 'Login protection', 'nsol-security-monitor' );
		if ( \NsolSecurityMonitor\Login\SafeMode::active() ) {
			return array(
				'id'     => 'login',
				'label'  => $label,
				'status' => 'attention',
				'detail' => __( 'Safe mode is on (NSOLSM_SAFE_MODE): lockouts and two-factor checks are turned off.', 'nsol-security-monitor' ),
			);
		}
		$overview = $this->container->get( \NsolSecurityMonitor\Login\LoginManager::class )->overview();
		$parts    = array();
		$parts[]  = $overview['policy']['enabled']
			/* translators: %d: number of failed logins */
			? sprintf( __( 'Failed login limit: %d attempts.', 'nsol-security-monitor' ), $overview['policy']['max_attempts'] )
			: __( 'Failed login limits are off.', 'nsol-security-monitor' );
		/* translators: 1: administrators with two-factor, 2: all administrators */
		$parts[] = sprintf( __( 'Administrators with two-factor: %1$d of %2$d.', 'nsol-security-monitor' ), $overview['admins']['total'] - $overview['admins']['no_2fa'], $overview['admins']['total'] );
		if ( $overview['active'] > 0 ) {
			/* translators: %d: number of lockouts */
			$parts[] = sprintf( _n( '%d address locked out.', '%d addresses locked out.', $overview['active'], 'nsol-security-monitor' ), $overview['active'] );
		}
		return array(
			'id'     => 'login',
			'label'  => $label,
			'status' => ( ! $overview['policy']['enabled'] || $overview['admins']['no_2fa'] > 0 ) ? 'attention' : 'active',
			'detail' => implode( ' ', $parts ),
		);
	}

	/**
	 * @param array<string, mixed> $o Vulnerability overview.
	 * @return array{id: string, label: string, status: string, detail: string}
	 */
	private function vulnerability_module( array $o ): array {
		$label = __( 'Vulnerability monitoring', 'nsol-security-monitor' );
		$parts = array();
		$open  = (int) $o['counts']['open'];
		$crit  = (int) $o['counts']['by_severity']['critical'] + (int) $o['counts']['by_severity']['high'];
		if ( $open > 0 ) {
			/* translators: 1: open findings, 2: of which critical or high */
			$parts[] = sprintf( _n( '%1$d known vulnerability in installed software (%2$d critical or high).', '%1$d known vulnerabilities in installed software (%2$d critical or high).', $open, 'nsol-security-monitor' ), $open, $crit );
		}
		$closed = count( $o['health']['closed'] );
		if ( $closed > 0 ) {
			/* translators: %d: number of plugins */
			$parts[] = sprintf( _n( '%d installed plugin was closed on WordPress.org.', '%d installed plugins were closed on WordPress.org.', $closed, 'nsol-security-monitor' ), $closed );
		}
		if ( ! $o['plugin_database'] ) {
			$parts[] = __( 'Plugin and theme vulnerabilities are not checked yet: no vulnerability database has delivered data (a free Wordfence Intelligence key can be added). WordPress core, updates and WordPress.org status are checked.', 'nsol-security-monitor' );
		}
		if ( $o['freshness']['never'] ) {
			$parts[] = __( 'No check has completed yet.', 'nsol-security-monitor' );
		} elseif ( $o['freshness']['stale'] ) {
			$parts[] = __( 'Vulnerability data is more than 3 days old.', 'nsol-security-monitor' );
		} else {
			/* translators: %s: time since the data was updated */
			$parts[] = sprintf( __( 'Data updated %s ago.', 'nsol-security-monitor' ), human_time_diff( (int) $o['freshness']['updated'] ) );
		}
		if ( ! $o['enabled'] ) {
			$parts[] = __( 'Daily checks are off.', 'nsol-security-monitor' );
		}
		$attention = $open > 0 || $closed > 0 || ! $o['plugin_database'] || $o['freshness']['never'] || $o['freshness']['stale'] || ! $o['enabled'];
		return array(
			'id'     => 'vulnerabilities',
			'label'  => $label,
			'status' => $attention ? 'attention' : 'active',
			'detail' => implode( ' ', $parts ),
		);
	}

	/**
	 * @param array<string, mixed> $o Quarantine overview.
	 * @return array{id: string, label: string, status: string, detail: string}
	 */
	private function quarantine_module( array $o ): array {
		$parts = array();
		$count = (int) $o['counts']['quarantined'];
		if ( ! $o['available'] ) {
			$parts[] = __( 'Unavailable: the libsodium encryption functions are missing on this server.', 'nsol-security-monitor' );
		} elseif ( $count > 0 ) {
			/* translators: %d: number of files */
			$parts[] = sprintf( _n( '%d file is in quarantine.', '%d files are in quarantine.', $count, 'nsol-security-monitor' ), $count );
		} else {
			$parts[] = __( 'No files in quarantine.', 'nsol-security-monitor' );
		}
		$parts[] = $o['auto'] ? __( 'Known malware is quarantined automatically after scans.', 'nsol-security-monitor' ) : __( 'Files are quarantined only when you decide (automatic quarantine is off).', 'nsol-security-monitor' );
		if ( $o['vault']['exists'] && ( ! $o['vault']['writable'] || ! $o['vault']['key_ok'] ) ) {
			$parts[] = __( 'The quarantine folder is not writable or its key file is missing.', 'nsol-security-monitor' );
		}
		if ( is_array( $o['self_test'] ) && 'exposed' === $o['self_test']['result'] ) {
			$parts[] = __( 'The web server serves the quarantine folder (files are encrypted, but access should be denied).', 'nsol-security-monitor' );
		}
		$attention = ! $o['available'] || $o['emergency'] || ( $o['vault']['exists'] && ( ! $o['vault']['writable'] || ! $o['vault']['key_ok'] ) ) || ( is_array( $o['self_test'] ) && 'exposed' === $o['self_test']['result'] );
		return array(
			'id'     => 'quarantine',
			'label'  => __( 'Quarantine and recovery', 'nsol-security-monitor' ),
			'status' => $attention ? 'attention' : 'active',
			'detail' => implode( ' ', $parts ),
		);
	}

	/**
	 * @param array{checked_at: int, results: list<array<string, mixed>>, regressions: list<string>} $h Latest results.
	 * @return array<string, string>
	 */
	private function hardening_module( array $h ): array {
		$c = HardeningManager::counts( $h['results'] );
		if ( 0 === $h['checked_at'] ) {
			$detail = __( 'Not checked yet. Open the Hardening screen to run the checklist.', 'nsol-security-monitor' );
		} else {
			/* translators: 1: checks needing attention, 2: recommendations. */
			$detail = sprintf( __( '%1$d checks need attention, %2$d recommendations. Checked daily; changes for the worse raise an alert.', 'nsol-security-monitor' ), $c['fail'], $c['warning'] );
		}
		return array(
			'id'     => 'hardening',
			'label'  => __( 'Hardening checklist and alerts', 'nsol-security-monitor' ),
			'status' => $c['fail'] > 0 ? 'attention' : 'active',
			'detail' => $detail,
		);
	}

	/**
	 * When detection data was last updated. Signatures ship with the plugin
	 * (signed); vulnerability data is downloaded by the vulnerability module.
	 *
	 * @param array<string, mixed> $vuln Vulnerability overview.
	 * @return array{signatures: array{valid: bool, version: string, created_at: string, count: int}, vulnerabilities: array{updated: int, never: bool, stale: bool}}
	 */
	public static function intelligence( array $vuln ): array {
		$pack = SignaturePack::bundled();
		return array(
			'signatures'      => array(
				'valid'      => $pack->is_valid(),
				'version'    => $pack->version(),
				'created_at' => $pack->created_at(),
				'count'      => count( $pack->signatures() ),
			),
			'vulnerabilities' => array(
				'updated' => (int) $vuln['freshness']['updated'],
				'never'   => (bool) $vuln['freshness']['never'],
				'stale'   => (bool) $vuln['freshness']['stale'],
			),
		);
	}

	public function summary(): \WP_REST_Response {
		$events = $this->container->get( EventRepository::class );
		$since  = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );

		$scope = EventsController::filters_from_request( new \WP_REST_Request() );
		$blog  = isset( $scope['blog_id'] ) ? (int) $scope['blog_id'] : null;

		$recent_elevated = $events->query( array_merge( $scope, array( 'severity_min' => EventTypes::SEVERITY_WARNING ) ), 6 )['items'];
		$labels          = EventTypes::labels();
		$recent_elevated = array_map(
			fn( array $e ) => array(
				'id'         => $e['id'],
				'type'       => $e['type'],
				'label'      => $labels[ $e['type'] ] ?? $e['type'],
				'severity'   => $e['severity'],
				'message'    => $e['message'],
				'created_at' => self::iso( $e['created_at'] ),
			),
			$recent_elevated
		);

		$scans     = $this->container->get( ScanRepository::class );
		$last_scan = $scans->last_completed();
		$active    = $scans->active();
		$core_scan = null;
		foreach ( array( ScanTypes::QUICK, ScanTypes::FULL, ScanTypes::CORE ) as $t ) {
			$row = $scans->last_completed( $t );
			if ( $row && ( ! $core_scan || (int) $row['id'] > (int) $core_scan['id'] ) ) {
				$core_scan = $row;
			}
		}
		$schedule = (string) $this->container->get( \NsolSecurityMonitor\Settings\Settings::class )->get( 'scanner', 'schedule', 'off' );

		$int_baseline = IntegrityRunner::baseline_info();
		$int_last     = $scans->last_completed( IntegrityRunner::TYPE );
		$int_open     = $this->container->get( ChangeRepository::class )->unresolved_summary();
		$int_schedule = (string) $this->container->get( \NsolSecurityMonitor\Settings\Settings::class )->get( 'integrity', 'schedule', 'daily' );

		$vuln = $this->container->get( \NsolSecurityMonitor\Vulnerabilities\VulnerabilityManager::class )->overview();
		$quar = $this->container->get( \NsolSecurityMonitor\Quarantine\QuarantineManager::class )->overview();

		$hard   = $this->container->get( HardeningManager::class )->latest();
		$unread = $this->container->get( NotificationRepository::class )->unread_by_severity();

		/**
		 * Filters the protection modules reported on the dashboard. Each module
		 * reports its own real status; unbuilt modules are simply absent.
		 *
		 * @param list<array{id: string, label: string, status: string, detail: string}> $modules Modules.
		 */
		$modules = apply_filters(
			'nsolsm_dashboard_modules',
			array(
				array(
					'id'     => 'activity',
					'label'  => __( 'Security activity log', 'nsol-security-monitor' ),
					'status' => 'active',
					'detail' => __( 'Logins, user changes, plugin/theme/core changes and settings changes are recorded.', 'nsol-security-monitor' ),
				),
				$this->scanner_module( $last_scan, $schedule ),
				$this->integrity_module( $int_baseline, $int_last, $int_open, $int_schedule ),
				$this->login_module(),
				$this->vulnerability_module( $vuln ),
				$this->quarantine_module( $quar ),
				$this->hardening_module( $hard ),
			)
		);

		return $this->respond(
			array(
				'generated_at'    => gmdate( 'c' ),
				'events_24h'      => $events->count_by_severity( $since, $blog ),
				'logins_24h'      => array(
					'success' => $events->count_type_since( EventTypes::AUTH_LOGIN_SUCCESS, $since, $blog ),
					'failed'  => $events->count_type_since( EventTypes::AUTH_LOGIN_FAILED, $since, $blog ),
				),
				'daily'           => $events->daily_counts( 14, $blog ),
				'recent'          => $recent_elevated,
				'modules'         => $modules,
				'scanner'         => array(
					'findings'  => $this->container->get( FindingRepository::class )->open_summary(),
					'last_scan' => $last_scan ? array(
						'id'          => (int) $last_scan['id'],
						'type'        => (string) $last_scan['scan_type'],
						'type_label'  => ScanTypes::label( (string) $last_scan['scan_type'] ),
						'finished_at' => self::iso( (string) $last_scan['finished_at'] ),
						'files'       => (int) $last_scan['files_scanned'],
						'skipped'     => (int) $last_scan['files_skipped'],
					) : null,
					'core'      => $core_scan ? array(
						'status'      => (string) ( $core_scan['stats']['core']['status'] ?? 'not_checked' ),
						'version'     => (string) ( $core_scan['stats']['core']['version'] ?? '' ),
						'finished_at' => self::iso( (string) $core_scan['finished_at'] ),
					) : null,
					'active'    => $active ? array(
						'id'     => (int) $active['id'],
						'status' => (string) $active['status'],
						'type'   => (string) $active['scan_type'],
					) : null,
					'schedule'  => $schedule,
				),
				'integrity'       => array(
					'baseline'   => $int_baseline['status'],
					'unresolved' => $int_open,
					'last_check' => $int_last ? self::iso( (string) $int_last['finished_at'] ) : null,
					'schedule'   => $int_schedule,
				),
				'vulnerabilities' => array(
					'counts'          => $vuln['counts'],
					'plugin_database' => $vuln['plugin_database'],
					'freshness'       => $vuln['freshness'],
					'closed'          => count( $vuln['health']['closed'] ),
					'abandoned'       => count( $vuln['health']['abandoned'] ),
					'updates'         => $vuln['health']['updates'],
				),
				'quarantine'      => array(
					'counts'    => $quar['counts'],
					'auto'      => $quar['auto'],
					'available' => $quar['available'],
				),
				'notifications'   => array(
					'critical' => $unread[ EventTypes::SEVERITY_CRITICAL ] ?? 0,
					'high'     => $unread[ EventTypes::SEVERITY_HIGH ] ?? 0,
					'warning'  => $unread[ EventTypes::SEVERITY_WARNING ] ?? 0,
				),
				'hardening'       => array(
					'checked_at' => $hard['checked_at'] ? gmdate( 'c', $hard['checked_at'] ) : null,
					'counts'     => HardeningManager::counts( $hard['results'] ),
				),
				'health'          => Health::evaluate( Health::facts( $this->container ) ),
				'intelligence'    => self::intelligence( $vuln ),
				'monitored_files' => 'ready' === $int_baseline['status'] ? $this->container->get( IndexRepository::class )->count() : 0,
				'setup'           => SetupState::get(),
				'maintenance'     => array(
					'scheduled' => (bool) wp_next_scheduled( Plugin::CRON_DAILY ),
					'last_run'  => (int) get_site_option( 'nsolsm_last_maintenance', 0 ) ?: null,
				),
			)
		);
	}
}
