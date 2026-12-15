<?php
/**
 * Public entry point for scans: start, cancel, advance, schedule.
 *
 * Only one scan runs at a time. Starting a scan while another is active is
 * refused rather than queued, so the state shown in the UI is always simple.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Scanner;

use NsolSecurityMonitor\Setup\SetupState;

use NsolSecurityMonitor\Core\Paths;

use NsolSecurityMonitor\Core\Plugin;
use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Jobs\Budget;
use NsolSecurityMonitor\Jobs\Dispatcher;
use NsolSecurityMonitor\Security\SafePath;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class ScanManager {

	public const CRON_SCHEDULED = 'nsolsm_scheduled_scan';

	private const MAX_PATHS     = 20;
	private const HISTORY_DAYS  = 180;
	private const STALLED_AFTER = 5 * MINUTE_IN_SECONDS;

	private ?ScanRunner $runner_instance = null;

	public function __construct(
		private ScanRepository $scans,
		private \Closure $runner_factory,
		private Dispatcher $dispatcher,
		private Settings $settings,
		private EventLogger $logger
	) {}

	public function register(): void {
		add_action( Dispatcher::HOOK, array( $this, 'background_tick' ) );
		add_action( 'wp_ajax_' . Dispatcher::AJAX_ACTION, array( $this, 'ajax_tick' ) );
		add_action( 'wp_ajax_nopriv_' . Dispatcher::AJAX_ACTION, array( $this, 'ajax_tick' ) );
		add_action( self::CRON_SCHEDULED, array( $this, 'run_scheduled' ) );
		add_action( Plugin::CRON_DAILY, array( $this, 'prune_history' ) );
		add_action( 'nsolsm_settings_updated', array( $this, 'on_settings_updated' ) );
		add_action( 'admin_init', array( $this, 'sync_schedule' ) );
	}

	/**
	 * Start a scan.
	 *
	 * @param list<string> $paths Paths relative to the WordPress root (custom/targeted only).
	 * @return int|\WP_Error Scan id.
	 */
	public function start( string $type, array $paths = array(), string $triggered_by = 'manual', ?int $user_id = null ): int|\WP_Error {
		if ( ! in_array( $type, ScanTypes::all(), true ) ) {
			return new \WP_Error( 'nsolsm_bad_type', __( 'Unknown scan type.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		$options = array();
		if ( in_array( $type, array( ScanTypes::CUSTOM, ScanTypes::TARGETED ), true ) ) {
			$resolved = $this->resolve_paths( $paths, ScanTypes::TARGETED === $type );
			if ( is_wp_error( $resolved ) ) {
				return $resolved;
			}
			$options['paths'] = $resolved;
		}

		$active = $this->scans->active();
		if ( $active ) {
			return new \WP_Error(
				'nsolsm_scan_running',
				__( 'A scan or file integrity check is already running. Wait for it to finish or cancel it first.', 'nsol-security-monitor' ),
				array(
					'status'  => 409,
					'scan_id' => (int) $active['id'],
				)
			);
		}

		$user_id = $user_id ?? get_current_user_id();
		$id      = $this->scans->create( $type, $options, $triggered_by, $user_id );
		if ( $id <= 0 ) {
			return new \WP_Error( 'nsolsm_db', __( 'Could not create the scan record.', 'nsol-security-monitor' ), array( 'status' => 500 ) );
		}
		$this->logger->log(
			EventTypes::SCAN_STARTED,
			array(
				'user_id'     => $user_id,
				'result'      => 'info',
				'object_type' => 'scan',
				'object_id'   => (string) $id,
				/* translators: 1: scan type label, 2: trigger (manual, scheduled, cli). */
				'message'     => sprintf( __( '%1$s started (%2$s).', 'nsol-security-monitor' ), ScanTypes::labels()[ $type ], $triggered_by ),
				'meta'        => array(
					'scan_type' => $type,
					'trigger'   => $triggered_by,
					'paths'     => isset( $options['paths'] ) ? array_map( array( SafePath::class, 'relative_to_abspath' ), $options['paths'] ) : array(),
				),
			)
		);
		$this->logger->flush();
		$this->dispatcher->dispatch( $id );
		return $id;
	}

	/**
	 * Request cancellation. The worker stops at the next file boundary.
	 */
	public function cancel( int $id ): bool|\WP_Error {
		$scan = $this->scans->get( $id );
		if ( ! $scan ) {
			return new \WP_Error( 'nsolsm_not_found', __( 'Scan not found.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		if ( ! in_array( $scan['status'], array( 'queued', 'running' ), true ) ) {
			return new \WP_Error( 'nsolsm_not_active', __( 'This scan is not running.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		if ( ! $this->scans->transition( $id, array( 'queued', 'running' ), 'cancelling' ) ) {
			return new \WP_Error( 'nsolsm_conflict', __( 'The scan changed state; refresh and try again.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		$this->dispatcher->dispatch( $id );
		return true;
	}

	/**
	 * Advance a scan within the given budget (UI polling and WP-CLI).
	 *
	 * @return string busy|idle|continue|finished
	 */
	public function tick( int $id, Budget $budget ): string {
		return $this->runner()->tick( $id, $budget );
	}

	/**
	 * Run a scan to completion in this process (WP-CLI).
	 *
	 * @param callable(array<string, mixed>): void|null $progress Called after each slice.
	 * @return array<string, mixed>|null Final scan row.
	 */
	public function run_to_completion( int $id, ?callable $progress = null ): ?array {
		do {
			$state = $this->runner()->tick( $id, Budget::background() );
			$scan  = $this->scans->get( $id );
			if ( $progress && $scan ) {
				$progress( $scan );
			}
			if ( 'busy' === $state ) {
				sleep( 2 );
			}
		} while ( in_array( $state, array( 'continue', 'busy' ), true ) && $scan && in_array( $scan['status'], ScanRepository::ACTIVE_STATUSES, true ) );
		return $this->scans->get( $id );
	}

	public function background_tick( int $id = 0 ): void {
		if ( $id > 0 ) {
			$this->runner()->tick( $id, Budget::background() );
		}
	}

	/**
	 * Loopback handler. Authenticated by the dispatcher token, not a user session.
	 */
	public function ajax_tick(): void {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Loopback request authenticated with a secret token (Dispatcher::verify).
		$token = isset( $_POST['token'] ) && is_string( $_POST['token'] ) ? sanitize_text_field( wp_unslash( $_POST['token'] ) ) : '';
		$job   = isset( $_POST['job'] ) ? absint( $_POST['job'] ) : 0;
		// phpcs:enable
		if ( $job <= 0 || ! Dispatcher::verify( $token ) ) {
			wp_die( '', '', array( 'response' => 403 ) );
		}
		ignore_user_abort( true );
		if ( function_exists( 'fastcgi_finish_request' ) ) {
			fastcgi_finish_request();
		}
		$this->runner()->tick( $job, Budget::background() );
		wp_die( '', '', array( 'response' => 200 ) );
	}

	/**
	 * Status with derived progress information for the UI.
	 *
	 * @param array<string, mixed> $scan Scan row.
	 * @return array<string, mixed>
	 */
	public function describe( array $scan ): array {
		$total   = (int) $scan['files_total'];
		$done    = (int) $scan['files_scanned'] + (int) $scan['files_skipped'];
		$percent = null;
		if ( 'analyze' === $scan['phase'] && $total > 0 ) {
			$percent = (int) min( 99, floor( $done * 100 / $total ) );
		} elseif ( in_array( $scan['phase'], array( 'finalize', 'done' ), true ) ) {
			$percent = 'completed' === $scan['status'] ? 100 : null;
		}
		$discovered = 0;
		if ( 'discover' === $scan['phase'] && is_array( $scan['cursor_state'] ) ) {
			$discovered = (int) ( $scan['cursor_state']['discovery']['queued'] ?? 0 );
		}
		$heartbeat = $scan['heartbeat_at'] ? strtotime( $scan['heartbeat_at'] . ' UTC' ) : ( $scan['created_at'] ? strtotime( $scan['created_at'] . ' UTC' ) : 0 );
		$stalled   = in_array( $scan['status'], ScanRepository::ACTIVE_STATUSES, true ) && $heartbeat && $heartbeat < time() - self::STALLED_AFTER;

		$stats = is_array( $scan['stats'] ) ? $scan['stats'] : array();
		if ( isset( $stats['skipped']['sample'] ) && is_array( $stats['skipped']['sample'] ) ) {
			foreach ( $stats['skipped']['sample'] as $k => $row ) {
				$stats['skipped']['sample'][ $k ]['path'] = SafePath::relative_to_abspath( (string) $row['path'] );
			}
		}
		if ( isset( $stats['unreadable'] ) && is_array( $stats['unreadable'] ) ) {
			$stats['unreadable'] = array_map( static fn( $p ) => SafePath::relative_to_abspath( (string) $p ), $stats['unreadable'] );
		}
		$options = is_array( $scan['options'] ) ? $scan['options'] : array();
		if ( isset( $options['paths'] ) && is_array( $options['paths'] ) ) {
			$options['paths'] = array_map( static fn( $p ) => SafePath::relative_to_abspath( (string) $p ), $options['paths'] );
		}

		return array(
			'id'             => (int) $scan['id'],
			'type'           => (string) $scan['scan_type'],
			'type_label'     => ScanTypes::label( (string) $scan['scan_type'] ),
			'status'         => (string) $scan['status'],
			'phase'          => (string) $scan['phase'],
			'percent'        => $percent,
			'discovered'     => $discovered,
			'files_total'    => $total,
			'files_scanned'  => (int) $scan['files_scanned'],
			'files_skipped'  => (int) $scan['files_skipped'],
			'findings_count' => (int) $scan['findings_count'],
			'options'        => $options,
			'stats'          => $stats,
			'triggered_by'   => (string) $scan['triggered_by'],
			'user_id'        => (int) $scan['user_id'],
			'error'          => (string) ( $scan['error'] ?? '' ),
			'stalled'        => $stalled,
			'created_at'     => $scan['created_at'],
			'started_at'     => $scan['started_at'],
			'finished_at'    => $scan['finished_at'],
		);
	}

	/**
	 * Validate user-supplied paths: inside the WordPress root, existing,
	 * directories for custom scans and files for targeted scans.
	 *
	 * @param list<string> $paths Paths.
	 * @return list<string>|\WP_Error Absolute normalized paths.
	 */
	public function resolve_paths( array $paths, bool $files ): array|\WP_Error {
		$paths = array_values( array_unique( array_filter( array_map( 'trim', array_map( 'strval', $paths ) ) ) ) );
		if ( ! $paths ) {
			return new \WP_Error( 'nsolsm_no_paths', __( 'Enter at least one path.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		if ( count( $paths ) > self::MAX_PATHS ) {
			/* translators: %d: maximum number of paths. */
			return new \WP_Error( 'nsolsm_too_many_paths', sprintf( __( 'At most %d paths per scan.', 'nsol-security-monitor' ), self::MAX_PATHS ), array( 'status' => 400 ) );
		}
		$abspath   = Paths::core_root();
		$real_root = untrailingslashit( wp_normalize_path( (string) realpath( $abspath ) ) );
		// Content, plugin, theme and uploads folders may be configured outside the WordPress folder.
		$roots = Paths::site_roots();
		$out   = array();
		foreach ( $paths as $p ) {
			$norm   = wp_normalize_path( $p );
			$inside = false;
			foreach ( $roots as $root ) {
				$inside = $inside || Paths::within( $norm, $root );
			}
			$candidate = $inside ? $p : $abspath . '/' . ltrim( $p, '/\\' );
			$real      = SafePath::resolve_within( $candidate, $roots );
			if ( null === $real || ( $files ? ! is_file( $real ) : ! is_dir( $real ) ) ) {
				return new \WP_Error(
					'nsolsm_bad_path',
					/* translators: %s: path entered by the user. */
					sprintf( $files ? __( 'Not a file inside this site\'s folders: %s', 'nsol-security-monitor' ) : __( 'Not a folder inside this site\'s folders: %s', 'nsol-security-monitor' ), $p ),
					array( 'status' => 400 )
				);
			}
			$real = wp_normalize_path( $real );
			if ( Paths::within( $real, $real_root ) ) {
				$real = $abspath . substr( $real, strlen( $real_root ) );
			}
			$out[] = untrailingslashit( $real );
		}
		// Drop folders nested inside another selected folder so no file is queued twice.
		if ( ! $files ) {
			sort( $out );
			$kept = array();
			foreach ( $out as $p ) {
				$nested = false;
				foreach ( $kept as $k ) {
					if ( $p === $k || str_starts_with( $p, $k . '/' ) ) {
						$nested = true;
						break;
					}
				}
				if ( ! $nested ) {
					$kept[] = $p;
				}
			}
			$out = $kept;
		}
		return $out;
	}

	public function run_scheduled(): void {
		$type = (string) $this->settings->get( 'scanner', 'scheduled_type', ScanTypes::QUICK );
		if ( ! SetupState::automatic_allowed() || 'off' === $this->settings->get( 'scanner', 'schedule', 'off' ) || $this->scans->active() ) {
			return;
		}
		$this->start( ScanTypes::FULL === $type ? ScanTypes::FULL : ScanTypes::QUICK, array(), 'scheduled', 0 );
	}

	/**
	 * @param string $section Settings section that changed.
	 */
	public function on_settings_updated( string $section ): void {
		if ( 'scanner' === $section ) {
			wp_clear_scheduled_hook( self::CRON_SCHEDULED );
			$this->sync_schedule();
		}
	}

	/**
	 * Make the cron schedule match the setting (self-heals a lost schedule).
	 */
	public function sync_schedule(): void {
		$want = SetupState::automatic_allowed() ? (string) $this->settings->get( 'scanner', 'schedule', 'off' ) : 'off';
		$next = wp_next_scheduled( self::CRON_SCHEDULED );
		if ( 'off' === $want ) {
			if ( $next ) {
				wp_clear_scheduled_hook( self::CRON_SCHEDULED );
			}
			return;
		}
		$recurrence = 'weekly' === $want ? 'weekly' : 'daily';
		$event      = $next ? wp_get_scheduled_event( self::CRON_SCHEDULED ) : false;
		if ( $event && $event->schedule === $recurrence ) {
			return;
		}
		wp_clear_scheduled_hook( self::CRON_SCHEDULED );
		// First run in the small hours (site time) to stay out of busy periods.
		$start = ( new \DateTimeImmutable( 'tomorrow 03:00', wp_timezone() ) )->getTimestamp();
		wp_schedule_event( $start, $recurrence, self::CRON_SCHEDULED );
	}

	public function prune_history(): void {
		$this->scans->prune( gmdate( 'Y-m-d H:i:s', time() - self::HISTORY_DAYS * DAY_IN_SECONDS ) );
	}

	public function next_scheduled(): ?int {
		$next = wp_next_scheduled( self::CRON_SCHEDULED );
		return $next ? (int) $next : null;
	}
	/**
	 * Built on first use, so ordinary page loads do not load its code.
	 */
	private function runner(): ScanRunner {
		return $this->runner_instance ??= ( $this->runner_factory )();
	}
}
