<?php
/**
 * Advances a scan job by one bounded slice of work.
 *
 * Phases: prepare -> discover -> analyze -> finalize. Each call ("tick") holds
 * the global scan lock, works until its budget is spent, saves progress and
 * returns. A crash mid-file leaves that item marked as processing; after two
 * attempts it is recorded as skipped ("crashed") so one hostile file can never
 * stall a scan forever.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Scanner;

use NsolSecurityMonitor\Detection\Heuristics\HeuristicAnalyzer;
use NsolSecurityMonitor\Detection\Signatures\SignatureMatcher;
use NsolSecurityMonitor\Detection\Signatures\SignaturePack;
use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Integrity\IntegrityRunner;
use NsolSecurityMonitor\Jobs\Budget;
use NsolSecurityMonitor\Jobs\Dispatcher;
use NsolSecurityMonitor\Jobs\Lock;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class ScanRunner {

	private const BATCH         = 25;
	private const MAX_AGE       = DAY_IN_SECONDS;
	private const QUICK_DEFAULT = 30 * DAY_IN_SECONDS;

	public function __construct(
		private ScanRepository $scans,
		private FindingRepository $findings,
		private Settings $settings,
		private EventLogger $logger,
		private Dispatcher $dispatcher,
		private ?IntegrityRunner $integrity = null
	) {}

	/**
	 * Run one slice.
	 *
	 * @return string busy|idle|continue|finished
	 */
	public function tick( int $scan_id, Budget $budget ): string {
		$state = $this->tick_locked( $scan_id, $budget );
		if ( 'continue' === $state ) {
			// Only after the lock is released, or the next request would find it busy.
			$this->dispatcher->dispatch( $scan_id );
		}
		return $state;
	}

	/**
	 * @return string busy|idle|continue|finished
	 */
	private function tick_locked( int $scan_id, Budget $budget ): string {
		$lock = new Lock( 'scan', 120 );
		if ( ! $lock->acquire() ) {
			return 'busy';
		}
		try {
			$scan = $this->scans->get( $scan_id );
			if ( null === $scan || ! in_array( $scan['status'], ScanRepository::ACTIVE_STATUSES, true ) ) {
				$this->dispatcher->clear( $scan_id );
				return 'idle';
			}
			if ( 'queued' === $scan['status'] ) {
				$this->scans->transition( $scan_id, array( 'queued' ), 'running' );
				$this->scans->update( $scan_id, array( 'started_at' => current_time( 'mysql', true ) ) );
				$scan['status']     = 'running';
				$scan['started_at'] = current_time( 'mysql', true );
			}
			if ( IntegrityRunner::TYPE === $scan['scan_type'] ) {
				// File integrity checks share the job queue and lock, but have their own pipeline.
				if ( null === $this->integrity ) {
					$this->fail( $scan, 'Integrity module unavailable.' );
					return 'finished';
				}
				return $this->integrity->step( $scan, $budget, $lock );
			}
			if ( 'cancelling' === $scan['status'] ) {
				$this->finish_cancelled( $scan );
				return 'finished';
			}
			if ( $scan['started_at'] && strtotime( $scan['started_at'] . ' UTC' ) < time() - self::MAX_AGE ) {
				$this->fail( $scan, __( 'The scan ran for more than 24 hours without finishing and was stopped. Background processing may be too slow on this server; try a smaller scan type.', 'nsol-security-monitor' ) );
				return 'finished';
			}

			$state = is_array( $scan['cursor_state'] ) ? $scan['cursor_state'] : array();
			$stats = is_array( $scan['stats'] ) ? $scan['stats'] : array();

			while ( ! $budget->exhausted() ) {
				$lock->heartbeat();
				switch ( $scan['phase'] ) {
					case 'prepare':
						$error = $this->prepare( $scan, $state, $stats );
						if ( null !== $error ) {
							$this->fail( $scan, $error, $stats );
							return 'finished';
						}
						$scan['phase'] = 'discover';
						break;
					case 'discover':
						if ( $this->discover( $scan, $state, $budget ) ) {
							$scan['phase'] = 'analyze';
							$this->scans->update( $scan_id, array( 'files_total' => (int) $state['discovery']['queued'] ) );
						}
						break;
					case 'analyze':
						$result = $this->analyze( $scan, $state, $stats, $budget );
						if ( 'cancel' === $result ) {
							$this->save( $scan_id, $scan['phase'], $state, $stats );
							$fresh = $this->scans->get( $scan_id );
							if ( $fresh ) {
								$this->finish_cancelled( $fresh );
							}
							return 'finished';
						}
						if ( 'done' === $result ) {
							$scan['phase'] = 'finalize';
						}
						break;
					case 'finalize':
						$this->finalize( $scan, $state, $stats );
						return 'finished';
					default:
						$this->fail( $scan, 'Unknown scan phase.', $stats );
						return 'finished';
				}
				$this->save( $scan_id, $scan['phase'], $state, $stats );
			}
			$this->save( $scan_id, $scan['phase'], $state, $stats );
			return 'continue';
		} catch ( \Throwable $e ) {
			$scan = $this->scans->get( $scan_id );
			if ( $scan ) {
				$this->fail( $scan, 'Internal error: ' . $e->getMessage() );
			}
			return 'finished';
		} finally {
			$this->logger->flush();
			$lock->release();
		}
	}

	/**
	 * @param array<string, mixed> $scan  Scan row.
	 * @param array<string, mixed> $state Cursor state.
	 * @param array<string, mixed> $stats Stats.
	 * @return string|null Error message, or null on success.
	 */
	private function prepare( array $scan, array &$state, array &$stats ): ?string {
		$pack = SignaturePack::bundled();
		if ( ! $pack->is_valid() ) {
			/* translators: %s: error code. */
			return sprintf( __( 'The signature database failed verification (%s) and was not used. Reinstall the plugin to restore it.', 'nsol-security-monitor' ), (string) $pack->error() );
		}
		$stats['signatures'] = array(
			'version'  => $pack->version(),
			'count'    => count( $pack->signatures() ),
			'rejected' => $pack->rejected(),
			'disabled' => array(),
		);

		$stats['core'] = array( 'status' => 'not_checked' );
		if ( ScanTypes::checks_core( (string) $scan['scan_type'] ) ) {
			$core = new CoreIntegrity();
			if ( $core->load() ) {
				$stats['core'] = array(
					'status'  => 'verified',
					'version' => $core->version(),
					'locale'  => $core->locale(),
					'files'   => $core->count(),
				);
			} else {
				$stats['core'] = array(
					'status'  => 'unavailable',
					'version' => $core->version(),
					'error'   => $core->error(),
				);
			}
		}

		$options = is_array( $scan['options'] ) ? $scan['options'] : array();
		$paths   = isset( $options['paths'] ) && is_array( $options['paths'] ) ? array_values( array_filter( $options['paths'], 'is_string' ) ) : array();
		$roots   = ScanTypes::roots( (string) $scan['scan_type'], $paths );

		$cutoff = 0;
		if ( ScanTypes::QUICK === $scan['scan_type'] ) {
			$cutoff = time() - self::QUICK_DEFAULT;
			$last   = $this->scans->last_completed();
			if ( $last && ! empty( $last['started_at'] ) ) {
				// Since the last completed scan began, with a day of slack, but never more than 30 days back.
				$cutoff = max( $cutoff, (int) strtotime( $last['started_at'] . ' UTC' ) - DAY_IN_SECONDS );
			}
			$stats['quick_cutoff'] = gmdate( 'c', $cutoff );
		}
		$state['discovery'] = FileDiscovery::initial_state( $roots, $cutoff );
		return null;
	}

	/**
	 * @param array<string, mixed> $scan  Scan row.
	 * @param array<string, mixed> $state Cursor state.
	 * @return bool True when discovery has finished.
	 */
	private function discover( array $scan, array &$state, Budget $budget ): bool {
		$discovery = new FileDiscovery( $this->scans, (int) $scan['id'], $this->discovery_options( (string) $scan['scan_type'] ) );
		$walk      = $state['discovery'];
		$discovery->run( $walk, array( $budget, 'exhausted' ) );
		$state['discovery'] = $walk;
		return (bool) $walk['done'];
	}

	/**
	 * @return array{extensions: list<string>, images: bool, max_bytes: int, excluded: list<string>}
	 */
	private function discovery_options( string $type ): array {
		$s = $this->settings->section( 'scanner' );
		return array(
			'extensions' => array_values( array_map( 'strtolower', (array) $s['extensions'] ) ),
			'images'     => (bool) $s['check_images'] && in_array( $type, array( ScanTypes::FULL, ScanTypes::UPLOADS, ScanTypes::CUSTOM, ScanTypes::TARGETED ), true ),
			'max_bytes'  => $this->max_bytes(),
			'excluded'   => FileDiscovery::exclusions( (array) $s['excluded_paths'] ),
		);
	}

	private function max_bytes(): int {
		return max( 1, (int) $this->settings->get( 'scanner', 'max_file_size_mb', 10 ) ) * 1048576;
	}

	/**
	 * @param array<string, mixed> $scan  Scan row.
	 * @param array<string, mixed> $state Cursor state.
	 * @param array<string, mixed> $stats Stats.
	 * @return string done|more|cancel
	 */
	private function analyze( array $scan, array &$state, array &$stats, Budget $budget ): string {
		$scan_id  = (int) $scan['id'];
		$pack     = SignaturePack::bundled();
		$disabled = (array) ( $stats['signatures']['disabled'] ?? array() );
		$sigs     = array_values( array_filter( $pack->signatures(), static fn( $s ) => ! isset( $disabled[ $s->id ] ) ) );
		$matcher  = new SignatureMatcher( $sigs );

		$core = null;
		if ( 'verified' === ( $stats['core']['status'] ?? '' ) ) {
			$core = new CoreIntegrity( (string) $stats['core']['version'] );
			if ( ! $core->load() ) {
				$core = null;
			}
		}
		$analyzer = new FileAnalyzer(
			$matcher,
			new HeuristicAnalyzer(),
			$core,
			array(
				'max_bytes'  => $this->max_bytes(),
				'heuristics' => (bool) $this->settings->get( 'scanner', 'heuristics', true ),
			)
		);
		$results  = (array) ( $stats['results'] ?? array() );
		$outcome  = 'more';
		$synced   = microtime( true );

		while ( ! $budget->exhausted() ) {
			if ( microtime( true ) - $synced > 3 ) {
				// Keep progress visible while a long slice runs.
				$this->update_counts( $scan_id );
				$this->scans->update( $scan_id, array( 'heartbeat_at' => current_time( 'mysql', true ) ) );
				$synced = microtime( true );
			}
			if ( 'running' !== $this->current_status( $scan_id ) ) {
				$outcome = 'cancel';
				break;
			}
			$items = $this->scans->claim_items( $scan_id, self::BATCH );
			if ( ! $items ) {
				$outcome = 'done';
				break;
			}
			foreach ( $items as $item ) {
				if ( $budget->exhausted() ) {
					break;
				}
				$item_id = (int) $item['id'];
				if ( (int) $item['attempts'] >= 2 ) {
					$this->scans->finish_item( $item_id, ScanRepository::ITEM_SKIPPED, 'crashed' );
					continue;
				}
				$this->scans->mark_processing( $item_id );
				$res = $analyzer->analyze( (string) $item['path'] );
				if ( $res['findings'] ) {
					$file = array(
						'path'  => (string) $item['path'],
						'hash'  => (string) @hash_file( 'sha256', (string) $item['path'] ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Vanished file yields empty hash.
						'size'  => (int) $item['file_size'],
						'mtime' => (int) $item['file_mtime'],
					);
					foreach ( $res['findings'] as $finding ) {
						$r             = $this->findings->upsert( $finding, $file, $scan_id );
						$results[ $r ] = (int) ( $results[ $r ] ?? 0 ) + 1;
						if ( 'new' === $r || 'reopened' === $r ) {
							$results['new_by_class'][ $finding->classification ] = (int) ( $results['new_by_class'][ $finding->classification ] ?? 0 ) + 1;
						}
					}
				}
				$this->scans->finish_item( $item_id, $res['status'], $res['note'] );
			}
		}

		$stats['results'] = $results;
		foreach ( $matcher->disabled_rules() as $id => $why ) {
			$stats['signatures']['disabled'][ $id ] = $why;
		}
		$this->update_counts( $scan_id );
		return $outcome;
	}

	/**
	 * @param array<string, mixed> $scan  Scan row.
	 * @param array<string, mixed> $state Cursor state.
	 * @param array<string, mixed> $stats Stats.
	 */
	private function finalize( array $scan, array $state, array $stats ): void {
		$scan_id = (int) $scan['id'];

		$resolved = $this->findings->resolve_not_seen( $scan_id, $this->scans->items_table() );

		if ( 'verified' === ( $stats['core']['status'] ?? '' ) ) {
			$core = new CoreIntegrity( (string) $stats['core']['version'] );
			if ( $core->load() ) {
				$missing = array();
				foreach ( $core->missing() as $abs ) {
					$this->findings->upsert(
						$core->missing_finding( $abs ),
						array(
							'path'  => $abs,
							'hash'  => '',
							'size'  => 0,
							'mtime' => 0,
						),
						$scan_id
					);
					$missing[] = sha1( $abs );
				}
				$stats['core']['missing'] = count( $missing );
				$resolved                += $this->findings->resolve_rules_except(
					array( CoreIntegrity::RULE_MISSING, CoreIntegrity::RULE_MODIFIED, CoreIntegrity::RULE_UNKNOWN ),
					$missing,
					$scan_id
				);
			}
		}
		$resolved += $this->findings->resolve_missing_files();

		$this->update_counts( $scan_id );
		$stats['skipped']    = $this->scans->skipped_summary( $scan_id );
		$stats['unreadable'] = (array) ( $state['discovery']['unreadable'] ?? array() );
		$stats['resolved']   = $resolved;
		$open                = $this->findings->count_for_scan( $scan_id );

		$this->scans->delete_items( $scan_id );
		$this->scans->update(
			$scan_id,
			array(
				'status'         => 'completed',
				'phase'          => 'done',
				'cursor_state'   => null,
				'stats'          => $stats,
				'findings_count' => $open,
				'finished_at'    => current_time( 'mysql', true ),
				'heartbeat_at'   => current_time( 'mysql', true ),
			)
		);
		$this->dispatcher->clear( $scan_id );

		$new      = (array) ( $stats['results']['new_by_class'] ?? array() );
		$critical = (int) ( $new[ Classification::KNOWN_MALWARE ] ?? 0 ) + (int) ( $new[ Classification::SUSPICIOUS_STRONG ] ?? 0 );
		$fresh    = (int) array_sum( $new );
		$scanned  = (int) ( $this->scans->get( $scan_id )['files_scanned'] ?? 0 );

		$this->logger->log(
			EventTypes::SCAN_COMPLETED,
			array(
				'user_id'     => (int) $scan['user_id'],
				'result'      => 'info',
				'object_type' => 'scan',
				'object_id'   => (string) $scan_id,
				/* translators: 1: scan type label, 2: files scanned, 3: open findings. */
				'message'     => sprintf( __( '%1$s finished: %2$d files inspected, %3$d open findings.', 'nsol-security-monitor' ), ScanTypes::labels()[ $scan['scan_type'] ] ?? $scan['scan_type'], $scanned, $open ),
				'meta'        => array(
					'scan_type' => $scan['scan_type'],
					'scanned'   => $scanned,
					'open'      => $open,
					'new'       => $fresh,
					'resolved'  => $resolved,
				),
			)
		);
		if ( $fresh > 0 ) {
			$this->logger->log(
				EventTypes::SCAN_FINDINGS,
				array(
					'user_id'     => 0,
					'severity'    => $critical > 0 ? EventTypes::SEVERITY_CRITICAL : EventTypes::SEVERITY_WARNING,
					'result'      => 'info',
					'object_type' => 'scan',
					'object_id'   => (string) $scan_id,
					/* translators: %d: number of findings. */
					'message'     => sprintf( _n( 'The scan reported %d new finding.', 'The scan reported %d new findings.', $fresh, 'nsol-security-monitor' ), $fresh ),
					'meta'        => array( 'by_classification' => $new ),
				)
			);
		}

		/**
		 * Fires after a scan completed and its findings were stored.
		 *
		 * @param int    $scan_id   Scan ID.
		 * @param string $scan_type Scan type.
		 */
		do_action( 'nsolsm_scan_completed', $scan_id, (string) $scan['scan_type'] );
	}

	/**
	 * @param array<string, mixed> $scan Scan row.
	 */
	private function finish_cancelled( array $scan ): void {
		$scan_id = (int) $scan['id'];
		$this->update_counts( $scan_id );
		$stats            = is_array( $scan['stats'] ) ? $scan['stats'] : array();
		$stats['skipped'] = $this->scans->skipped_summary( $scan_id );
		$this->scans->delete_items( $scan_id );
		$this->scans->update(
			$scan_id,
			array(
				'status'         => 'cancelled',
				'cursor_state'   => null,
				'stats'          => $stats,
				'findings_count' => $this->findings->count_for_scan( $scan_id ),
				'finished_at'    => current_time( 'mysql', true ),
			)
		);
		$this->dispatcher->clear( $scan_id );
		$this->logger->log(
			EventTypes::SCAN_CANCELLED,
			array(
				'user_id'     => 0,
				'result'      => 'info',
				'object_type' => 'scan',
				'object_id'   => (string) $scan_id,
				'message'     => __( 'Scan cancelled. Findings recorded before cancellation are kept; nothing was marked as resolved.', 'nsol-security-monitor' ),
			)
		);
	}

	/**
	 * @param array<string, mixed> $scan  Scan row.
	 * @param array<string, mixed> $stats Stats.
	 */
	private function fail( array $scan, string $message, array $stats = array() ): void {
		$scan_id = (int) $scan['id'];
		$this->update_counts( $scan_id );
		$this->scans->delete_items( $scan_id );
		$this->scans->update(
			$scan_id,
			array(
				'status'       => 'failed',
				'error'        => mb_substr( $message, 0, 1000 ),
				'cursor_state' => null,
				'stats'        => $stats ? $stats : ( is_array( $scan['stats'] ) ? $scan['stats'] : array() ),
				'finished_at'  => current_time( 'mysql', true ),
			)
		);
		$this->dispatcher->clear( $scan_id );
		$this->logger->log(
			EventTypes::SCAN_FAILED,
			array(
				'user_id'     => 0,
				'severity'    => EventTypes::SEVERITY_WARNING,
				'result'      => 'failure',
				'object_type' => 'scan',
				'object_id'   => (string) $scan_id,
				'message'     => $message,
			)
		);
	}

	private function update_counts( int $scan_id ): void {
		$c = $this->scans->item_counts( $scan_id );
		if ( array_sum( $c ) === 0 ) {
			return;
		}
		$this->scans->update(
			$scan_id,
			array(
				'files_scanned' => $c[ ScanRepository::ITEM_DONE ],
				'files_skipped' => $c[ ScanRepository::ITEM_SKIPPED ] + $c[ ScanRepository::ITEM_ERROR ],
			)
		);
	}

	/**
	 * @param array<string, mixed> $state Cursor state.
	 * @param array<string, mixed> $stats Stats.
	 */
	private function save( int $scan_id, string $phase, array $state, array $stats ): void {
		$this->scans->update(
			$scan_id,
			array(
				'phase'        => $phase,
				'cursor_state' => $state,
				'stats'        => $stats,
				'heartbeat_at' => current_time( 'mysql', true ),
			)
		);
	}

	private function current_status( int $scan_id ): string {
		$scan = $this->scans->get( $scan_id );
		return (string) ( $scan['status'] ?? '' );
	}
}
