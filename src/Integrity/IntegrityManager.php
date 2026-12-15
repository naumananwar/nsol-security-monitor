<?php
/**
 * Public entry point for file integrity monitoring: start checks, rebuild
 * the baseline, schedule checks, review changes and compare file versions.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Integrity;

use NsolSecurityMonitor\Setup\SetupState;

use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Jobs\Dispatcher;
use NsolSecurityMonitor\Scanner\ScanRepository;
use NsolSecurityMonitor\Security\SafePath;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class IntegrityManager {

	public const CRON_SCHEDULED    = 'nsolsm_integrity_check';
	public const CRON_AFTER_UPDATE = 'nsolsm_integrity_after_update';
	public const CRON_RETRY        = 'nsolsm_integrity_retry';

	private const AFTER_UPDATE_DELAY = 2 * MINUTE_IN_SECONDS;
	private const RETRY_DELAY        = 10 * MINUTE_IN_SECONDS;
	private const MAX_VIEW_BYTES     = 1048576;
	private const MAX_BULK           = 1000;

	public function __construct(
		private ScanRepository $scans,
		private IndexRepository $index,
		private ChangeRepository $changes,
		private SnapshotStore $snapshots,
		private UpdateEvents $events,
		private Dispatcher $dispatcher,
		private Settings $settings,
		private EventLogger $logger
	) {}

	public function register(): void {
		$this->events->register();
		add_action( self::CRON_SCHEDULED, array( $this, 'run_scheduled' ) );
		add_action( self::CRON_AFTER_UPDATE, array( $this, 'run_after_update' ) );
		add_action( self::CRON_RETRY, array( $this, 'run_scheduled' ) );
		add_action( 'nsolsm_settings_updated', array( $this, 'on_settings_updated' ) );
		add_action( 'admin_init', array( $this, 'sync_schedule' ) );
	}

	/**
	 * Start a check.
	 *
	 * @param string $mode check|full|baseline.
	 * @return int|\WP_Error Job id.
	 */
	public function start( string $mode = 'check', string $triggered_by = 'manual', ?int $user_id = null ): int|\WP_Error {
		if ( ! in_array( $mode, array( 'check', 'full', 'baseline' ), true ) ) {
			return new \WP_Error( 'nsolsm_bad_mode', __( 'Unknown check type.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		$active = $this->scans->active();
		if ( $active ) {
			return new \WP_Error(
				'nsolsm_scan_running',
				IntegrityRunner::TYPE === $active['scan_type']
					? __( 'A file integrity check is already running.', 'nsol-security-monitor' )
					: __( 'A malware scan is running. The integrity check can start when it has finished.', 'nsol-security-monitor' ),
				array(
					'status'  => 409,
					'scan_id' => (int) $active['id'],
				)
			);
		}
		$user_id = $user_id ?? get_current_user_id();
		$options = array(
			'mode' => 'baseline' === $mode ? 'baseline' : 'check',
			'full' => 'full' === $mode,
		);
		$id      = $this->scans->create( IntegrityRunner::TYPE, $options, $triggered_by, $user_id );
		if ( $id <= 0 ) {
			return new \WP_Error( 'nsolsm_db', __( 'Could not create the check record.', 'nsol-security-monitor' ), array( 'status' => 500 ) );
		}
		$this->dispatcher->dispatch( $id );
		return $id;
	}

	public function run_scheduled(): void {
		if ( ! SetupState::automatic_allowed() || 'off' === $this->settings->get( 'integrity', 'schedule', 'daily' ) ) {
			return;
		}
		if ( $this->scans->active() ) {
			// A malware scan is running; try again a little later rather than skipping a whole period.
			if ( ! wp_next_scheduled( self::CRON_RETRY ) ) {
				wp_schedule_single_event( time() + self::RETRY_DELAY, self::CRON_RETRY );
			}
			return;
		}
		$this->start( 'check', 'scheduled', 0 );
	}

	/**
	 * Check shortly after updates, while the update event is fresh.
	 */
	public function run_after_update(): void {
		if ( ! SetupState::automatic_allowed() || 'ready' !== IntegrityRunner::baseline_info()['status'] ) {
			return;
		}
		if ( $this->scans->active() ) {
			wp_schedule_single_event( time() + self::RETRY_DELAY, self::CRON_AFTER_UPDATE );
			return;
		}
		$this->start( 'check', 'update', 0 );
	}

	/**
	 * Called by UpdateEvents after an update or install was recorded.
	 */
	public function schedule_after_update(): void {
		if ( ! SetupState::automatic_allowed() || ! $this->settings->get( 'integrity', 'check_after_updates', true ) || 'ready' !== IntegrityRunner::baseline_info()['status'] ) {
			return;
		}
		$next = wp_next_scheduled( self::CRON_AFTER_UPDATE );
		if ( $next && $next <= time() + self::AFTER_UPDATE_DELAY ) {
			return;
		}
		wp_schedule_single_event( time() + self::AFTER_UPDATE_DELAY, self::CRON_AFTER_UPDATE );
	}

	/**
	 * @param string $section Settings section that changed.
	 */
	public function on_settings_updated( string $section ): void {
		if ( 'integrity' === $section ) {
			wp_clear_scheduled_hook( self::CRON_SCHEDULED );
			$this->sync_schedule();
		}
	}

	public function sync_schedule(): void {
		$want = SetupState::automatic_allowed() ? (string) $this->settings->get( 'integrity', 'schedule', 'daily' ) : 'off';
		$next = wp_next_scheduled( self::CRON_SCHEDULED );
		if ( 'off' === $want ) {
			if ( $next ) {
				wp_clear_scheduled_hook( self::CRON_SCHEDULED );
			}
			return;
		}
		$recurrence = in_array( $want, array( 'hourly', 'twicedaily', 'daily' ), true ) ? $want : 'daily';
		$event      = $next ? wp_get_scheduled_event( self::CRON_SCHEDULED ) : false;
		if ( $event && $event->schedule === $recurrence ) {
			return;
		}
		wp_clear_scheduled_hook( self::CRON_SCHEDULED );
		// First run soon if there is no baseline yet, otherwise at 02:30 site time.
		$start = 'ready' === IntegrityRunner::baseline_info()['status'] && 'daily' === $recurrence
			? ( new \DateTimeImmutable( 'tomorrow 02:30', wp_timezone() ) )->getTimestamp()
			: time() + 10 * MINUTE_IN_SECONDS;
		wp_schedule_event( $start, $recurrence, self::CRON_SCHEDULED );
	}

	public function next_scheduled(): ?int {
		$next = wp_next_scheduled( self::CRON_SCHEDULED );
		return $next ? (int) $next : null;
	}

	/**
	 * Change the review status of changes.
	 *
	 * Trusting a change moves the baseline of that file to the state that was
	 * detected, so the change stops being reported. If the file has changed
	 * again since, the next check reports that as a new change.
	 *
	 * @param list<int> $ids Change ids.
	 * @return array{updated: int, skipped: int}|\WP_Error
	 */
	public function set_status( array $ids, string $status, int $user_id, string $note = '' ): array|\WP_Error {
		if ( ! in_array( $status, array( ChangeRepository::TRUSTED, ChangeRepository::INVESTIGATING, ChangeRepository::OPEN ), true ) ) {
			return new \WP_Error( 'nsolsm_bad_status', __( 'Unknown status.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		$ids = array_slice( array_values( array_unique( array_filter( array_map( 'intval', $ids ) ) ) ), 0, self::MAX_BULK );
		if ( ! $ids ) {
			return new \WP_Error( 'nsolsm_no_ids', __( 'No changes selected.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		$updated = 0;
		$skipped = 0;
		$paths   = array();
		foreach ( $ids as $id ) {
			$change = $this->changes->get( $id );
			if ( ! $change || ! in_array( $change['status'], ChangeRepository::UNRESOLVED, true ) ) {
				++$skipped;
				continue;
			}
			if ( ChangeRepository::TRUSTED === $status ) {
				if ( ! $this->changes->close( $id, ChangeRepository::TRUSTED, $user_id, '' !== $note ? $note : 'trusted', false ) ) {
					++$skipped;
					continue;
				}
				$this->rebaseline( $change, $user_id );
			} else {
				$this->changes->update(
					$id,
					array(
						'status'    => $status,
						'status_by' => $user_id,
						'status_at' => current_time( 'mysql', true ),
						'note'      => mb_substr( $note, 0, 255 ),
						'auto'      => 0,
					)
				);
			}
			++$updated;
			if ( count( $paths ) < 5 ) {
				$paths[] = SafePath::relative_to_abspath( (string) $change['path'] );
			}
		}
		if ( $updated > 0 ) {
			$labels = array(
				ChangeRepository::TRUSTED       => __( 'trusted', 'nsol-security-monitor' ),
				ChangeRepository::INVESTIGATING => __( 'marked as under investigation', 'nsol-security-monitor' ),
				ChangeRepository::OPEN          => __( 'reopened', 'nsol-security-monitor' ),
			);
			$this->logger->log(
				EventTypes::INTEGRITY_STATUS,
				array(
					'user_id'     => $user_id,
					'severity'    => ChangeRepository::TRUSTED === $status ? EventTypes::SEVERITY_WARNING : EventTypes::SEVERITY_INFO,
					'result'      => 'info',
					'object_type' => 'file_change',
					'object_id'   => 1 === count( $ids ) ? (string) $ids[0] : '',
					'message'     => 1 === $updated
						/* translators: 1: file path, 2: new status. */
						? sprintf( __( 'File change in %1$s was %2$s.', 'nsol-security-monitor' ), $paths[0] ?? '', $labels[ $status ] )
						/* translators: 1: number of changes, 2: new status. */
						: sprintf( __( '%1$d file changes were %2$s.', 'nsol-security-monitor' ), $updated, $labels[ $status ] ),
					'meta'        => array(
						'ids'    => array_slice( $ids, 0, 50 ),
						'paths'  => $paths,
						'status' => $status,
					),
				)
			);
			$this->logger->flush();
		}
		return array(
			'updated' => $updated,
			'skipped' => $skipped,
		);
	}

	/**
	 * Accept the detected state of a file as its new baseline.
	 *
	 * @param array<string, mixed> $change Change row.
	 */
	private function rebaseline( array $change, int $user_id ): void {
		$row = $this->index->get( (string) $change['path_hash'] );
		if ( ! $row || (int) $row['open_change'] !== (int) $change['id'] ) {
			return; // A newer change replaced this one; it stays for review.
		}
		if ( IndexRepository::STATE_DELETED === $row['state'] ) {
			$this->index->delete( (string) $row['path_hash'] );
			return;
		}
		$this->index->update(
			(string) $row['path_hash'],
			array_merge(
				IntegrityRunner::base_from_current( $row, current_time( 'mysql', true ), $user_id ),
				array( 'open_change' => 0 )
			)
		);
	}

	/**
	 * Overview for the admin screen.
	 *
	 * @return array<string, mixed>
	 */
	public function overview(): array {
		$baseline = IntegrityRunner::baseline_info();
		$last     = $this->scans->last_completed( IntegrityRunner::TYPE );
		$active   = $this->scans->active();
		$next     = $this->next_scheduled();
		$s        = $this->settings->section( 'integrity' );
		$builder  = $baseline['built_by'] ? get_userdata( $baseline['built_by'] ) : false;
		$full_at  = (int) get_site_option( IntegrityRunner::FULL_OPTION, 0 );
		$events   = array();
		foreach ( array_slice( $this->events->since( time() - 30 * DAY_IN_SECONDS ), 0, 10 ) as $e ) {
			$events[] = array(
				'id'    => (string) $e['id'],
				'label' => UpdateEvents::label( $e ),
				'kind'  => (string) $e['kind'],
				'time'  => gmdate( 'c', (int) $e['finished'] ),
			);
		}
		return array(
			'baseline'  => array(
				'status'   => $baseline['status'],
				'built_at' => $baseline['built_at'] ? gmdate( 'c', $baseline['built_at'] ) : null,
				'built_by' => $builder ? $builder->display_name : '',
				'files'    => $this->index->count(),
				'by_area'  => $this->index->count_by_area(),
			),
			'last'      => $last,
			'active'    => $active && IntegrityRunner::TYPE === $active['scan_type'] ? $active : null,
			'busy'      => $active && IntegrityRunner::TYPE !== $active['scan_type'] ? $active : null,
			'summary'   => $this->changes->unresolved_summary(),
			'by_event'  => $this->changes->unresolved_by_event(),
			'hotspots'  => array_map(
				static fn( $h ) => array(
					'path'    => SafePath::relative_to_abspath( $h['path'] ),
					'changes' => $h['changes'],
					'last'    => $h['last'] ? gmdate( 'c', (int) strtotime( $h['last'] . ' UTC' ) ) : null,
				),
				$this->index->hotspots()
			),
			'events'    => $events,
			'schedule'  => array(
				'frequency'     => (string) $s['schedule'],
				'next'          => $next ? gmdate( 'c', $next ) : null,
				'after_updates' => (bool) $s['check_after_updates'],
			),
			'last_full' => $full_at ? gmdate( 'c', $full_at ) : null,
			'copies'    => array(
				'enabled' => (bool) $s['keep_copies'],
				'count'   => $this->snapshots->count(),
				'bytes'   => $this->snapshots->used(),
				'limit'   => max( 1, (int) $s['copies_limit_mb'] ) * 1048576,
			),
		);
	}

	/**
	 * Compare the baseline version of a file with the detected (or current) version.
	 *
	 * File contents are only returned to users who can manage NSOL Security Monitor (the
	 * REST layer enforces this), are always redacted, and every view is logged.
	 *
	 * @param array<string, mixed> $change Change row.
	 * @return array<string, mixed>
	 */
	public function compare( array $change, int $user_id ): array {
		$scope = new Scope( Scope::resolve( $this->settings ) );
		$path  = (string) $change['path'];
		$out   = array(
			'left'          => null,
			'right'         => null,
			'diff'          => null,
			'lines'         => null,
			'redacted'      => false,
			'notes'         => array(),
			'too_different' => false,
		);

		// Left side: the baseline version.
		$left = null;
		if ( 'added' !== $change['change_type'] ) {
			if ( 'perms' === $change['change_type'] ) {
				$out['notes'][] = __( 'Only the permissions changed; the content is identical.', 'nsol-security-monitor' );
				return $out;
			}
			$snap = $this->snapshots->load( (string) $change['old_sha256'] );
			if ( $snap ) {
				$left            = $snap['content'];
				$out['left']     = array(
					'label'  => __( 'Baseline copy', 'nsol-security-monitor' ),
					'source' => 'copy',
				);
				$out['redacted'] = $snap['redacted'];
			} else {
				$official = $this->fetch_official( $change, $scope );
				if ( is_string( $official ) ) {
					$red         = SecretRedactor::redact( $official, $path );
					$left        = $red['content'];
					$out['left'] = array(
						'label'  => __( 'Official WordPress.org version', 'nsol-security-monitor' ),
						'source' => 'official',
					);
				} else {
					$out['notes'][] = $official instanceof \WP_Error ? $official->get_error_message() : __( 'No earlier copy of this file is available. Copies are kept only for small text files without a public original, within the storage limit.', 'nsol-security-monitor' );
				}
			}
		}

		// Right side: the detected version (current file if unchanged since, or a stored copy).
		$right = null;
		if ( 'deleted' !== $change['change_type'] ) {
			$current = $this->read_current( $path, $scope );
			if ( is_string( $current ) && hash_equals( (string) $change['new_sha256'], hash( 'sha256', $current ) ) ) {
				$red          = SecretRedactor::redact( $current, $path );
				$right        = $red['content'];
				$out['right'] = array(
					'label'  => __( 'Detected version (current file)', 'nsol-security-monitor' ),
					'source' => 'file',
				);
				if ( $red['count'] > 0 ) {
					$out['redacted'] = true;
				}
			} else {
				$snap = $this->snapshots->load( (string) $change['new_sha256'] );
				if ( $snap ) {
					$right           = $snap['content'];
					$out['right']    = array(
						'label'  => __( 'Detected version (stored copy)', 'nsol-security-monitor' ),
						'source' => 'copy',
					);
					$out['redacted'] = $snap['redacted'];
					$out['notes'][]  = __( 'The file has changed again since this change was detected. The comparison uses the copy stored at detection time.', 'nsol-security-monitor' );
				} elseif ( is_string( $current ) ) {
					$red             = SecretRedactor::redact( $current, $path );
					$right           = $red['content'];
					$out['right']    = array(
						'label'  => __( 'Current file (changed again since detection)', 'nsol-security-monitor' ),
						'source' => 'file',
					);
					$out['redacted'] = $out['redacted'] || $red['count'] > 0;
					$out['notes'][]  = __( 'The file has changed again since this change was detected; no copy of the detected version was kept, so the current file is shown.', 'nsol-security-monitor' );
				} elseif ( $current instanceof \WP_Error ) {
					$out['notes'][] = $current->get_error_message();
				}
			}
		}

		if ( null !== $left && null !== $right ) {
			$diff                 = LineDiff::compare( $left, $right );
			$out['too_different'] = $diff['too_different'];
			$out['diff']          = $diff;
			if ( $diff['too_different'] ) {
				$out['notes'][] = __( 'The versions differ too much to compare line by line. The detected version is shown in full.', 'nsol-security-monitor' );
				$out['lines']   = LineDiff::as_lines( $right );
			}
		} elseif ( null !== $right ) {
			$out['lines'] = LineDiff::as_lines( $right );
		} elseif ( null !== $left ) {
			$out['lines'] = LineDiff::as_lines( $left );
		}

		if ( null !== $left || null !== $right ) {
			$this->logger->log(
				EventTypes::INTEGRITY_FILE_VIEWED,
				array(
					'user_id'     => $user_id,
					'severity'    => EventTypes::SEVERITY_INFO,
					'result'      => 'info',
					'object_type' => 'file_change',
					'object_id'   => (string) $change['id'],
					/* translators: %s: file path. */
					'message'     => sprintf( __( 'Contents of %s were viewed in the file comparison.', 'nsol-security-monitor' ), SafePath::relative_to_abspath( $path ) ),
				)
			);
			$this->logger->flush();
		}
		return $out;
	}

	/**
	 * Read a monitored file for display: inside WordPress, text only, size-capped.
	 */
	private function read_current( string $path, Scope $scope ): string|\WP_Error|null {
		$real = SafePath::resolve_within( $path, $scope->readable_roots() );
		if ( null === $real || ! is_file( $real ) ) {
			return null;
		}
		$size = (int) @filesize( $real ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file.
		if ( $size > self::MAX_VIEW_BYTES ) {
			return new \WP_Error( 'nsolsm_too_large', __( 'The file is larger than 1 MB and is not shown.', 'nsol-security-monitor' ) );
		}
		$raw = @file_get_contents( $real, false, null, 0, self::MAX_VIEW_BYTES ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file, read-only.
		if ( ! is_string( $raw ) ) {
			return new \WP_Error( 'nsolsm_unreadable', __( 'The file could not be read.', 'nsol-security-monitor' ) );
		}
		if ( str_contains( substr( $raw, 0, 8192 ), "\0" ) ) {
			return new \WP_Error( 'nsolsm_binary', __( 'This is a binary file; only text files can be compared.', 'nsol-security-monitor' ) );
		}
		return $raw;
	}

	/**
	 * Download the official original of a core file or WordPress.org plugin
	 * file from the WordPress.org source repository.
	 *
	 * @param array<string, mixed> $change Change row.
	 */
	private function fetch_official( array $change, Scope $scope ): string|\WP_Error|null {
		$path  = (string) $change['path'];
		$area  = (string) $change['area'];
		$dirs  = $scope->config()['dirs'];
		$url   = '';
		$valid = '/^[0-9A-Za-z.\-+_]{1,40}$/';
		if ( in_array( $area, array( Scope::AREA_CORE, Scope::AREA_ROOT ), true ) && in_array( $change['reference'], array( OfficialChecksums::MISMATCH ), true ) ) {
			$version = (string) $change['source_version'];
			$rel     = $scope->relative( $path );
			if ( preg_match( $valid, $version ) && ! str_starts_with( $rel, '../' ) ) {
				$url = 'https://core.svn.wordpress.org/tags/' . rawurlencode( $version ) . '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $rel ) ) );
			}
		} elseif ( Scope::AREA_PLUGIN === $area && OfficialChecksums::MISMATCH === $change['reference'] ) {
			$folder  = substr( (string) $change['source'], strlen( 'plugin:' ) );
			$slug    = OfficialChecksums::wporg_plugins()[ $folder ] ?? '';
			$version = (string) $change['source_version'];
			$prefix  = $dirs['plugins'] . '/' . $folder . '/';
			if ( '' !== $slug && preg_match( $valid, $version ) && str_starts_with( $path, $prefix ) ) {
				$rel = substr( $path, strlen( $prefix ) );
				$url = 'https://plugins.svn.wordpress.org/' . rawurlencode( $slug ) . '/tags/' . rawurlencode( $version ) . '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $rel ) ) );
			}
		}
		if ( '' === $url || str_contains( $url, '..' ) ) {
			return null;
		}
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 10,
				'limit_response_size' => self::MAX_VIEW_BYTES,
			)
		);
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return new \WP_Error( 'nsolsm_official_unavailable', __( 'The official version of this file could not be downloaded from WordPress.org.', 'nsol-security-monitor' ) );
		}
		$body = (string) wp_remote_retrieve_body( $response );
		return str_contains( substr( $body, 0, 8192 ), "\0" ) ? null : $body;
	}

	/**
	 * Remove all integrity data (used before uninstall and by "reset").
	 */
	public function reset(): void {
		$this->index->truncate();
		$this->snapshots->truncate();
		delete_site_option( IntegrityRunner::BASELINE_OPTION );
		delete_site_option( IntegrityRunner::FULL_OPTION );
	}
}
