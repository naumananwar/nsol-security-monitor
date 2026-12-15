<?php
/**
 * Runs file integrity checks in bounded slices.
 *
 * A check is a job in the scans table (scan_type "integrity"), so it shares
 * the scanner's lock, background dispatching, cancellation and history, and
 * never runs at the same time as a malware scan.
 *
 * Phases:
 *  - prepare:   resolve the scope, load official checksums and versions.
 *  - walk:      visit every monitored file. A cheap stat comparison (size,
 *               mtime, ctime, inode, permissions) decides which files are
 *               hashed again; during a full check every file is hashed.
 *  - deletions: baseline entries not seen by the walk are deleted files,
 *               unless they are simply no longer monitored.
 *  - finalize:  statistics, events, housekeeping.
 *
 * In baseline mode (first check, or a manual rebuild) the current state of
 * every file is accepted without recording changes.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Integrity;

use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Jobs\Budget;
use NsolSecurityMonitor\Jobs\Dispatcher;
use NsolSecurityMonitor\Jobs\Lock;
use NsolSecurityMonitor\Scanner\CoreIntegrity;
use NsolSecurityMonitor\Scanner\ScanRepository;
use NsolSecurityMonitor\Security\SafePath;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class IntegrityRunner {

	public const TYPE = 'integrity';

	public const BASELINE_OPTION = 'nsolsm_integrity_baseline';
	public const FULL_OPTION     = 'nsolsm_integrity_last_full';

	/** Files larger than this are tracked by size and timestamps only. */
	public const HASH_LIMIT = 64 * 1048576;

	private const BATCH         = 200;
	private const MAX_AGE       = DAY_IN_SECONDS;
	private const HISTORY_DAYS  = 180;
	private const MAX_UNREAD    = 50;
	private const SAMPLE_LIMIT  = 20;
	private const STAT_PROGRESS = 3;

	private ?Scope $scope = null;

	private ?OfficialChecksums $official = null;

	/** @var list<array<string, mixed>> */
	private array $events = array();

	public function __construct(
		private ScanRepository $scans,
		private IndexRepository $index,
		private ChangeRepository $changes,
		private SnapshotStore $snapshots,
		private UpdateEvents $update_events,
		private Settings $settings,
		private EventLogger $logger,
		private Dispatcher $dispatcher
	) {}

	/**
	 * Advance a check. Called by the scan runner with the scan lock held.
	 *
	 * @param array<string, mixed> $scan Job row.
	 * @return string continue|finished
	 */
	public function step( array $scan, Budget $budget, Lock $lock ): string {
		$id = (int) $scan['id'];
		try {
			if ( 'cancelling' === $scan['status'] ) {
				$this->finish_cancelled( $scan );
				return 'finished';
			}
			if ( $scan['started_at'] && strtotime( $scan['started_at'] . ' UTC' ) < time() - self::MAX_AGE ) {
				$this->fail( $scan, __( 'The integrity check ran for more than 24 hours without finishing and was stopped. Background processing may be too slow on this server; consider excluding large folders.', 'nsol-security-monitor' ) );
				return 'finished';
			}
			$state = is_array( $scan['cursor_state'] ) ? $scan['cursor_state'] : array();
			$stats = is_array( $scan['stats'] ) ? $scan['stats'] : array();
			$phase = (string) $scan['phase'];

			while ( ! $budget->exhausted() ) {
				$lock->heartbeat();
				switch ( $phase ) {
					case 'prepare':
						$this->prepare( $scan, $state, $stats );
						$phase = 'walk';
						break;
					case 'walk':
						if ( $this->walk( $id, $state, $stats, $budget, $lock ) ) {
							$phase = 'deletions';
						}
						break;
					case 'deletions':
						if ( $this->deletions( $id, $state, $stats, $budget ) ) {
							$phase = 'finalize';
						}
						break;
					case 'finalize':
						$this->finalize( $scan, $state, $stats );
						return 'finished';
					default:
						$this->fail( $scan, 'Unknown integrity check phase.', $stats );
						return 'finished';
				}
				$this->save( $id, $phase, $state, $stats );
				if ( 'cancelling' === $this->current_status( $id ) ) {
					$fresh = $this->scans->get( $id );
					if ( $fresh ) {
						$this->finish_cancelled( $fresh );
					}
					return 'finished';
				}
			}
			$this->save( $id, $phase, $state, $stats );
			return 'continue';
		} catch ( \Throwable $e ) {
			$fresh = $this->scans->get( $id );
			if ( $fresh ) {
				$this->fail( $fresh, 'Internal error: ' . $e->getMessage() );
			}
			return 'finished';
		}
	}

	/**
	 * @param array<string, mixed> $scan  Job row.
	 * @param array<string, mixed> $state Cursor state.
	 * @param array<string, mixed> $stats Stats.
	 */
	private function prepare( array $scan, array &$state, array &$stats ): void {
		$options  = is_array( $scan['options'] ) ? $scan['options'] : array();
		$baseline = self::baseline_info();
		$mode     = ( 'baseline' === ( $options['mode'] ?? '' ) || 'ready' !== $baseline['status'] || 0 === $this->index->count() ) ? 'baseline' : 'check';
		$s        = $this->settings->section( 'integrity' );
		$last     = (int) get_site_option( self::FULL_OPTION, 0 );
		$full     = 'baseline' === $mode || ! empty( $options['full'] ) || $last < time() - max( 1, (int) $s['full_rehash_days'] ) * DAY_IN_SECONDS;

		if ( 'baseline' === $mode ) {
			update_site_option(
				self::BASELINE_OPTION,
				array_merge(
					$baseline,
					array(
						'status'   => 'building',
						'check_id' => (int) $scan['id'],
					)
				)
			);
		}

		$core      = new CoreIntegrity();
		$core_ok   = $core->load();
		$previous  = $this->scans->last_completed( self::TYPE );
		$since     = $previous && ! empty( $previous['started_at'] ) ? (int) strtotime( $previous['started_at'] . ' UTC' ) : 0;
		$plugins   = self::plugin_versions();
		$themes    = array();
		$wporg     = ! empty( $s['wporg_checksums'] ) ? OfficialChecksums::wporg_plugins() : array();
		$all_theme = wp_get_themes();
		foreach ( $all_theme as $slug => $theme ) {
			$themes[ (string) $slug ] = (string) $theme->get( 'Version' );
		}

		$state = array(
			'mode'     => $mode,
			'full'     => $full,
			'scope'    => Scope::resolve( $this->settings ),
			'walk'     => array(
				'root'  => -1,
				'stack' => array(),
				'done'  => false,
			),
			'since'    => $since,
			'plugins'  => $plugins,
			'themes'   => $themes,
			'wporg'    => $wporg,
			'core'     => array(
				'ok'      => $core_ok,
				'version' => $core->version(),
				'locale'  => $core->locale(),
			),
			'copies'   => ! empty( $s['keep_copies'] ) ? max( 1, (int) $s['copies_limit_mb'] ) * 1048576 : 0,
			'trust'    => 'updates' === ( $s['auto_trust'] ?? 'verified' ) ? 'updates' : 'verified',
			'del'      => '',
			'unread'   => array(),
			'user_id'  => (int) $scan['user_id'],
			'started'  => time(),
			'progress' => 0,
		);
		$stats = array(
			'mode'       => $mode,
			'full'       => $full,
			'files'      => 0,
			'hashed'     => 0,
			'added'      => 0,
			'modified'   => 0,
			'perms'      => 0,
			'deleted'    => 0,
			'reverted'   => 0,
			'unresolved' => 0,
			'trusted'    => 0,
			'by_risk'    => array(),
			'skipped'    => array(
				'symlink'    => 0,
				'unreadable' => 0,
			),
			'large'      => 0,
			'core'       => array(
				'status'  => $core_ok ? 'verified' : 'unavailable',
				'version' => $core->version(),
				'error'   => $core_ok ? '' : $core->error(),
			),
			'wporg'      => array(
				'plugins' => count( $wporg ),
				'enabled' => ! empty( $s['wporg_checksums'] ),
			),
			'areas'      => array_map( static fn( $r ) => SafePath::relative_to_abspath( $r['path'] ), $state['scope']['roots'] ),
		);
	}

	/**
	 * @param array<string, mixed> $state Cursor state.
	 * @param array<string, mixed> $stats Stats.
	 * @return bool True when the walk is complete.
	 */
	private function walk( int $check_id, array &$state, array &$stats, Budget $budget, Lock $lock ): bool {
		$scope  = $this->scope( $state );
		$roots  = $scope->roots();
		$walk   = $state['walk'];
		$synced = microtime( true );

		while ( ! $walk['done'] && ! $budget->exhausted() ) {
			if ( ! $walk['stack'] ) {
				++$walk['root'];
				if ( $walk['root'] >= count( $roots ) ) {
					$walk['done'] = true;
					break;
				}
				$root = $roots[ $walk['root'] ];
				if ( is_file( $root['path'] ) ) {
					$file = $this->stat_file( $root['path'], $scope, $stats );
					if ( $file ) {
						$this->process_batch( $check_id, array( $file ), $state, $stats );
					}
					continue;
				}
				if ( ! is_dir( $root['path'] ) || is_link( $root['path'] ) || $scope->is_excluded( $root['path'], true ) ) {
					continue;
				}
				$walk['stack'][] = array( $root['path'], 0, $root['recursive'] );
			}

			[ $dir, $offset, $recursive ] = array_pop( $walk['stack'] );
			$entries                      = @scandir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable folders are recorded.
			if ( false === $entries ) {
				if ( count( $state['unread'] ) < self::MAX_UNREAD ) {
					$state['unread'][] = $dir;
				}
				continue;
			}
			$files = array();
			$index = 0;
			$next  = null;
			foreach ( $entries as $name ) {
				if ( '.' === $name || '..' === $name ) {
					continue;
				}
				$path = $dir . '/' . $name;
				if ( is_dir( $path ) ) {
					// Subfolders are queued on the first visit of a folder only.
					if ( 0 === $offset && $recursive && ! is_link( $path ) && ! $scope->is_excluded( $path, true ) ) {
						$walk['stack'][] = array( $path, 0, true );
					}
					continue;
				}
				if ( $index++ < $offset || null !== $next ) {
					continue;
				}
				if ( count( $files ) >= self::BATCH ) {
					$next = $index - 1;
					if ( $offset > 0 || ! $recursive ) {
						break;
					}
					// Keep going on the first visit only to queue the remaining subfolders.
					continue;
				}
				$file = $this->stat_file( $path, $scope, $stats );
				if ( $file ) {
					$files[] = $file;
				}
			}
			if ( null !== $next ) {
				// Resume this folder later, before its subfolders.
				$walk['stack'][] = array( $dir, $next, $recursive );
			}
			$this->process_batch( $check_id, $files, $state, $stats );
			$lock->heartbeat();

			if ( microtime( true ) - $synced > self::STAT_PROGRESS ) {
				$this->scans->update(
					$check_id,
					array(
						'files_scanned' => (int) $stats['files'],
						'heartbeat_at'  => current_time( 'mysql', true ),
					)
				);
				$synced = microtime( true );
			}
		}
		$state['walk'] = $walk;
		$this->scans->update( $check_id, array( 'files_scanned' => (int) $stats['files'] ) );
		return (bool) $walk['done'];
	}

	/**
	 * @param array<string, mixed> $stats Stats.
	 * @return array{path: string, size: int, mtime: int, ctime: int, inode: int, perms: int}|null
	 */
	private function stat_file( string $path, Scope $scope, array &$stats ): ?array {
		if ( strlen( $path ) > 1024 || ! $scope->wants_file( $path ) ) {
			return null;
		}
		if ( is_link( $path ) ) {
			++$stats['skipped']['symlink'];
			return null;
		}
		$st = @stat( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Vanished files are ignored.
		if ( false === $st ) {
			return null;
		}
		return array(
			'path'  => $path,
			'size'  => (int) $st['size'],
			'mtime' => (int) $st['mtime'],
			'ctime' => (int) $st['ctime'],
			'inode' => (int) $st['ino'],
			'perms' => (int) $st['mode'] & 0o7777,
		);
	}

	/**
	 * Compare one batch of files with the index.
	 *
	 * @param list<array{path: string, size: int, mtime: int, ctime: int, inode: int, perms: int}> $files Files.
	 * @param array<string, mixed>                                                                 $state State.
	 * @param array<string, mixed>                                                                 $stats Stats.
	 */
	private function process_batch( int $check_id, array $files, array &$state, array &$stats ): void {
		if ( ! $files ) {
			return;
		}
		$hashes = array();
		foreach ( $files as $f ) {
			$hashes[] = IndexRepository::hash_path( $f['path'] );
		}
		$rows     = $this->index->get_many( $hashes );
		$seen     = array();
		$inserts  = array();
		$baseline = 'baseline' === $state['mode'];
		$now      = current_time( 'mysql', true );

		foreach ( $files as $i => $f ) {
			$ph = $hashes[ $i ];
			++$stats['files'];
			$row  = $rows[ $ph ] ?? null;
			$info = $this->scope( $state )->classify( $f['path'], $state['plugins'], $state['themes'] );

			if ( null === $row ) {
				$h = $this->hash( $f, $stats );
				if ( null === $h ) {
					continue;
				}
				$ref  = $this->reference( $f, $h, $info, $state );
				$data = $this->row_data( $ph, $f, $info, $h, $ref, $check_id );
				$this->maybe_copy( $f, $h, $ref, $state );
				if ( $baseline ) {
					$inserts[] = array_merge( $data, self::base_from_current( $data, $now, $state['user_id'] ) );
					continue;
				}
				$change = $this->record_change(
					$check_id,
					$state,
					$stats,
					array(
						'type'  => 'added',
						'path'  => $f['path'],
						'ph'    => $ph,
						'class' => $info,
						'old'   => null,
						'new'   => $data,
						'ref'   => $ref,
						'ctime' => $f['ctime'],
					)
				);
				if ( $change['trusted'] ) {
					$data = array_merge( $data, self::base_from_current( $data, $now, 0 ) );
				} else {
					$data['state']       = IndexRepository::STATE_ADDED;
					$data['open_change'] = $change['id'];
				}
				$data['change_count']   = 1;
				$data['last_change_at'] = $now;
				$this->index->insert_many( array( self::full_row( $data ) ) );
				continue;
			}

			$stat_changed = $f['size'] !== $row['cur_size'] || $f['mtime'] !== $row['cur_mtime'] || $f['ctime'] !== $row['cur_ctime'] || $f['inode'] !== $row['cur_inode'];
			$need_hash    = $stat_changed || $state['full'] || '' === $row['cur_sha256'] || IndexRepository::STATE_DELETED === $row['state'];
			$perm_changed = $f['perms'] !== $row['cur_perms'];

			if ( ! $need_hash && ! $perm_changed && ! $baseline ) {
				$seen[] = $ph;
				continue;
			}
			$h = $need_hash ? $this->hash( $f, $stats ) : (string) $row['cur_sha256'];
			if ( null === $h ) {
				$seen[] = $ph;
				continue;
			}
			$content_changed_since_last = $h !== $row['cur_sha256'];
			$ref                        = ( $content_changed_since_last || '' === $row['ref_state'] || $info['version'] !== $row['source_version'] )
				? $this->reference( $f, $h, $info, $state )
				: array(
					'state' => (string) $row['ref_state'],
					'ref'   => '',
				);
			$data                       = $this->row_data( $ph, $f, $info, $h, $ref, $check_id );
			if ( $content_changed_since_last || $baseline ) {
				$this->maybe_copy( $f, $h, $ref, $state );
			}

			if ( $baseline ) {
				if ( $row['open_change'] > 0 ) {
					$this->changes->close( $row['open_change'], ChangeRepository::TRUSTED, $state['user_id'], 'baseline_rebuilt', false );
				}
				$this->index->update( $ph, array_merge( $data, self::base_from_current( $data, $now, $state['user_id'] ), array( 'open_change' => 0 ) ) );
				continue;
			}

			$this->compare_with_baseline( $check_id, $row, $data, $f, $info, $ref, $state, $stats );
		}

		if ( $inserts ) {
			foreach ( array_chunk( $inserts, 100 ) as $chunk ) {
				$this->index->insert_many( array_map( array( self::class, 'full_row' ), $chunk ) );
			}
		}
		$this->index->mark_seen( $seen, $check_id );
	}

	/**
	 * Decide what a re-examined file means relative to its baseline.
	 *
	 * @param array<string, mixed>                                                           $row   Index row.
	 * @param array<string, mixed>                                                           $data  Current values.
	 * @param array{path: string, size: int, mtime: int, ctime: int, inode: int, perms: int} $f     File.
	 * @param array{area: string, source: string, version: string, slug: string}             $info Classification.
	 * @param array{state: string, ref: string}                                              $ref   Reference.
	 * @param array<string, mixed>                                                           $state State.
	 * @param array<string, mixed>                                                           $stats Stats.
	 */
	private function compare_with_baseline( int $check_id, array $row, array $data, array $f, array $info, array $ref, array &$state, array &$stats ): void {
		$ph   = (string) $row['path_hash'];
		$now  = current_time( 'mysql', true );
		$open = $row['open_change'] > 0 ? $this->changes->get( $row['open_change'] ) : null;
		if ( $open && ! in_array( $open['status'], ChangeRepository::UNRESOLVED, true ) ) {
			$open = null;
		}
		$h = (string) $data['cur_sha256'];

		// A file that was new (no baseline yet).
		if ( IndexRepository::STATE_ADDED === $row['state'] ) {
			if ( $open && $open['new_sha256'] === $h ) {
				if ( (int) $open['new_perms'] !== $f['perms'] ) {
					$this->changes->update( (int) $open['id'], array( 'new_perms' => $f['perms'] ) );
				}
				$this->index->update( $ph, $data );
				return;
			}
			if ( $open ) {
				$this->changes->close( (int) $open['id'], ChangeRepository::SUPERSEDED, 0, 'changed_again' );
			}
			$change = $this->record_change(
				$check_id,
				$state,
				$stats,
				array(
					'type'  => 'added',
					'path'  => $f['path'],
					'ph'    => $ph,
					'class' => $info,
					'old'   => null,
					'new'   => $data,
					'ref'   => $ref,
					'ctime' => $f['ctime'],
				)
			);
			$this->index->update( $ph, $this->after_change( $data, $row, $change, IndexRepository::STATE_ADDED, $now ) );
			return;
		}

		$content_diff = $h !== $row['base_sha256'];
		$perms_diff   = $f['perms'] !== $row['base_perms'];

		if ( ! $content_diff && ! $perms_diff ) {
			// Back to the baseline (or only timestamps changed).
			if ( $open ) {
				$this->changes->close( (int) $open['id'], ChangeRepository::REVERTED, 0, 'back_to_baseline' );
				++$stats['reverted'];
			}
			$this->index->update(
				$ph,
				array_merge(
					$data,
					array(
						'state'       => IndexRepository::STATE_OK,
						'open_change' => 0,
					)
				)
			);
			return;
		}

		$type = $content_diff ? 'modified' : 'perms';
		if ( $open && $open['new_sha256'] === $h && (int) $open['new_perms'] === $f['perms'] && $open['change_type'] === $type ) {
			// Same unresolved change as before; nothing new to report.
			$this->changes->touch( (int) $open['id'] );
			$this->index->update( $ph, $data );
			return;
		}
		if ( $open ) {
			$this->changes->close( (int) $open['id'], ChangeRepository::SUPERSEDED, 0, 'changed_again' );
		}
		$change = $this->record_change(
			$check_id,
			$state,
			$stats,
			array(
				'type'  => $type,
				'path'  => $f['path'],
				'ph'    => $ph,
				'class' => $info,
				'old'   => $row,
				'new'   => $data,
				'ref'   => $ref,
				'ctime' => $f['ctime'],
			)
		);
		$this->index->update( $ph, $this->after_change( $data, $row, $change, IndexRepository::STATE_MODIFIED, $now ) );
	}

	/**
	 * Index fields after a change was recorded.
	 *
	 * @param array<string, mixed>          $data   Current values.
	 * @param array<string, mixed>          $row    Previous row.
	 * @param array{id: int, trusted: bool} $change Recorded change.
	 * @return array<string, mixed>
	 */
	private function after_change( array $data, array $row, array $change, string $pending_state, string $now ): array {
		$out = array_merge(
			$data,
			array(
				'change_count'   => (int) $row['change_count'] + 1,
				'last_change_at' => $now,
			)
		);
		if ( $change['trusted'] ) {
			return array_merge( $out, self::base_from_current( $data, $now, 0 ), array( 'open_change' => 0 ) );
		}
		return array_merge(
			$out,
			array(
				'state'       => $pending_state,
				'open_change' => $change['id'],
			)
		);
	}

	/**
	 * Detect deleted files.
	 *
	 * @param array<string, mixed> $state State.
	 * @param array<string, mixed> $stats Stats.
	 * @return bool True when done.
	 */
	private function deletions( int $check_id, array &$state, array &$stats, Budget $budget ): bool {
		$scope    = $this->scope( $state );
		$baseline = 'baseline' === $state['mode'];
		while ( ! $budget->exhausted() ) {
			$rows = $this->index->unseen( $check_id, 300, (string) $state['del'] );
			if ( ! $rows ) {
				return true;
			}
			foreach ( $rows as $row ) {
				$state['del'] = (string) $row['path_hash'];
				$path         = (string) $row['path'];
				$ph           = (string) $row['path_hash'];

				if ( $this->under_unreadable( $path, $state['unread'] ) ) {
					// Its folder could not be read this time; keep the entry as it is.
					continue;
				}
				$exists = file_exists( $path ) || is_link( $path );
				if ( $exists || ! $scope->contains( $path ) ) {
					// Still there but no longer monitored (excluded, scope changed, now a symlink).
					if ( $row['open_change'] > 0 ) {
						$this->changes->close( (int) $row['open_change'], ChangeRepository::SUPERSEDED, 0, 'no_longer_monitored' );
					}
					$this->index->delete( $ph );
					continue;
				}
				if ( $baseline ) {
					if ( $row['open_change'] > 0 ) {
						$this->changes->close( (int) $row['open_change'], ChangeRepository::TRUSTED, $state['user_id'], 'baseline_rebuilt', false );
					}
					$this->index->delete( $ph );
					continue;
				}
				$open = $row['open_change'] > 0 ? $this->changes->get( (int) $row['open_change'] ) : null;
				if ( IndexRepository::STATE_ADDED === $row['state'] ) {
					// A new, never-accepted file disappeared again: back to the baseline.
					if ( $open ) {
						$this->changes->close( (int) $open['id'], ChangeRepository::REVERTED, 0, 'removed_again' );
						++$stats['reverted'];
					}
					$this->index->delete( $ph );
					continue;
				}
				if ( $open ) {
					$this->changes->close( (int) $open['id'], ChangeRepository::SUPERSEDED, 0, 'deleted' );
				}
				$info   = $scope->classify( $path, $state['plugins'], $state['themes'] );
				$listed = $this->official( $state )->listed( $path, $info );
				$ref    = array(
					'state' => null === $listed ? OfficialChecksums::NONE : ( $listed ? OfficialChecksums::MISMATCH : OfficialChecksums::UNLISTED ),
					'ref'   => '',
				);
				$change = $this->record_change(
					$check_id,
					$state,
					$stats,
					array(
						'type'  => 'deleted',
						'path'  => $path,
						'ph'    => $ph,
						'class' => $info,
						'old'   => $row,
						'new'   => null,
						'ref'   => $ref,
						'ctime' => 0,
					)
				);
				if ( $change['trusted'] ) {
					$this->index->delete( $ph );
					continue;
				}
				$this->index->update(
					$ph,
					array(
						'state'          => IndexRepository::STATE_DELETED,
						'open_change'    => $change['id'],
						'seen_check'     => $check_id,
						'cur_sha256'     => '',
						'cur_size'       => 0,
						'change_count'   => (int) $row['change_count'] + 1,
						'last_change_at' => current_time( 'mysql', true ),
					)
				);
			}
		}
		return false;
	}

	/**
	 * Record one change: rate it, correlate it, and accept it automatically
	 * when it is verified.
	 *
	 * @param array<string, mixed> $state State.
	 * @param array<string, mixed> $stats Stats.
	 * @param array<string, mixed> $c     Change context.
	 * @return array{id: int, trusted: bool}
	 */
	private function record_change( int $check_id, array &$state, array &$stats, array $c ): array {
		$type = (string) $c['type'];
		$info = $c['class'];
		$ref  = (string) $c['ref']['state'];
		$old  = is_array( $c['old'] ) ? $c['old'] : null;
		$new  = is_array( $c['new'] ) ? $c['new'] : null;

		$event  = UpdateEvents::match( $this->events( $state ), (string) $c['path'], $type, (int) $c['ctime'] );
		$recent = $this->changes->recent_count( (string) $c['ph'] );
		$rating = RiskAssessor::assess(
			array(
				'type'           => $type,
				'area'           => $info['area'],
				'path'           => (string) $c['path'],
				'reference'      => $ref,
				'correlated'     => null !== $event,
				'recent_changes' => $recent,
				'old_perms'      => $old ? (int) ( 'perms' === $type || 'modified' === $type ? $old['base_perms'] : 0 ) : null,
				'new_perms'      => $new ? (int) $new['cur_perms'] : null,
			)
		);

		$status = ChangeRepository::OPEN;
		$note   = '';
		if ( OfficialChecksums::MATCH === $ref ) {
			$note = 'verified_official';
		} elseif ( 'deleted' === $type && OfficialChecksums::UNLISTED === $ref ) {
			$note = 'removed_in_official_release';
		} elseif ( 'deleted' === $type && $event && 'delete' === $event['action'] ) {
			$note = 'deleted_via_wordpress';
		} elseif (
			'updates' === $state['trust'] && $event && OfficialChecksums::MISMATCH !== $ref
			&& ! array_intersect( $rating['reasons'], array( 'executable_in_uploads', 'server_config_in_uploads' ) )
		) {
			$note = 'accepted_update';
		}
		if ( '' !== $note ) {
			$status = ChangeRepository::TRUSTED;
		}

		$id = $this->changes->insert(
			array(
				'path_hash'      => (string) $c['ph'],
				'path'           => (string) $c['path'],
				'area'           => $info['area'],
				'source'         => $info['source'],
				'source_version' => $info['version'],
				'change_type'    => $type,
				'old_sha256'     => $old ? (string) $old['base_sha256'] : '',
				'new_sha256'     => $new ? (string) $new['cur_sha256'] : '',
				'old_size'       => $old ? (int) $old['base_size'] : null,
				'new_size'       => $new ? (int) $new['cur_size'] : null,
				'old_perms'      => $old ? (int) $old['base_perms'] : null,
				'new_perms'      => $new ? (int) $new['cur_perms'] : null,
				'old_mtime'      => $old ? (int) $old['base_mtime'] : null,
				'new_mtime'      => $new ? (int) $new['cur_mtime'] : null,
				'reference'      => $ref,
				'event_id'       => $event ? (string) $event['id'] : '',
				'event_label'    => $event ? UpdateEvents::label( $event ) : '',
				'risk'           => $rating['risk'],
				'reasons'        => $rating['reasons'],
				'status'         => $status,
				'auto'           => '' !== $note ? 1 : 0,
				'note'           => $note,
				'check_id'       => $check_id,
				'status_by'      => 0,
				'status_at'      => '' !== $note ? current_time( 'mysql', true ) : null,
			)
		);

		$counter           = 'perms' === $type ? 'perms' : $type;
		$stats[ $counter ] = (int) ( $stats[ $counter ] ?? 0 ) + 1;
		if ( ChangeRepository::TRUSTED === $status ) {
			++$stats['trusted'];
		} else {
			++$stats['unresolved'];
			$level                      = RiskAssessor::level_name( $rating['risk'] );
			$stats['by_risk'][ $level ] = (int) ( $stats['by_risk'][ $level ] ?? 0 ) + 1;
		}
		return array(
			'id'      => $id,
			'trusted' => ChangeRepository::TRUSTED === $status,
		);
	}

	/**
	 * @param array<string, mixed> $scan  Job row.
	 * @param array<string, mixed> $state State.
	 * @param array<string, mixed> $stats Stats.
	 */
	private function finalize( array $scan, array $state, array $stats ): void {
		$id = (int) $scan['id'];

		$stats['unreadable'] = array_map( array( SafePath::class, 'relative_to_abspath' ), (array) $state['unread'] );
		$stats['checksums']  = $this->official( $state )->status();
		$stats['indexed']    = $this->index->count();

		if ( 'baseline' === $state['mode'] ) {
			$mismatch                = $this->index->reference_mismatches( self::SAMPLE_LIMIT );
			$stats['ref_mismatches'] = array(
				'count'  => $mismatch['count'],
				'sample' => array_map( array( SafePath::class, 'relative_to_abspath' ), $mismatch['sample'] ),
			);
			update_site_option(
				self::BASELINE_OPTION,
				array(
					'status'   => 'ready',
					'built_at' => time(),
					'built_by' => (int) $scan['user_id'],
					'check_id' => $id,
				)
			);
		}
		if ( $state['full'] ) {
			update_site_option( self::FULL_OPTION, (int) $state['started'] );
		}

		$this->snapshots->prune( $this->index->table(), $this->changes->table() );
		$this->changes->prune( gmdate( 'Y-m-d H:i:s', time() - self::HISTORY_DAYS * DAY_IN_SECONDS ) );
		$stats['copies'] = array(
			'count' => $this->snapshots->count(),
			'bytes' => $this->snapshots->used(),
			'limit' => (int) $state['copies'],
		);

		$this->scans->update(
			$id,
			array(
				'status'         => 'completed',
				'phase'          => 'done',
				'cursor_state'   => null,
				'stats'          => $stats,
				'files_total'    => (int) $stats['files'],
				'files_scanned'  => (int) $stats['files'],
				'findings_count' => (int) $stats['unresolved'],
				'finished_at'    => current_time( 'mysql', true ),
				'heartbeat_at'   => current_time( 'mysql', true ),
			)
		);
		$this->dispatcher->clear( $id );

		if ( 'baseline' === $state['mode'] ) {
			$this->logger->log(
				EventTypes::INTEGRITY_BASELINE,
				array(
					'user_id'     => (int) $scan['user_id'],
					'severity'    => EventTypes::SEVERITY_INFO,
					'result'      => 'info',
					'object_type' => 'integrity',
					'object_id'   => (string) $id,
					/* translators: %d: number of files. */
					'message'     => sprintf( __( 'File integrity baseline recorded: %d files.', 'nsol-security-monitor' ), (int) $stats['indexed'] ),
					'meta'        => array(
						'files'          => (int) $stats['indexed'],
						'ref_mismatches' => (int) ( $stats['ref_mismatches']['count'] ?? 0 ),
					),
				)
			);
			return;
		}

		$this->logger->log(
			EventTypes::INTEGRITY_CHECK,
			array(
				'user_id'     => (int) $scan['user_id'],
				'severity'    => EventTypes::SEVERITY_INFO,
				'result'      => 'info',
				'object_type' => 'integrity',
				'object_id'   => (string) $id,
				/* translators: 1: files checked, 2: changes needing review, 3: changes accepted automatically. */
				'message'     => sprintf( __( 'File integrity check finished: %1$d files checked, %2$d changes to review, %3$d verified changes accepted.', 'nsol-security-monitor' ), (int) $stats['files'], (int) $stats['unresolved'], (int) $stats['trusted'] ),
				'meta'        => array(
					'files'      => (int) $stats['files'],
					'hashed'     => (int) $stats['hashed'],
					'full'       => (bool) $stats['full'],
					'unresolved' => (int) $stats['unresolved'],
					'trusted'    => (int) $stats['trusted'],
					'by_risk'    => $stats['by_risk'],
				),
			)
		);
		$by = (array) $stats['by_risk'];
		if ( ! empty( $by['critical'] ) || ! empty( $by['high'] ) || ! empty( $by['medium'] ) ) {
			$severity = ! empty( $by['critical'] ) ? EventTypes::SEVERITY_CRITICAL : ( ! empty( $by['high'] ) ? EventTypes::SEVERITY_HIGH : EventTypes::SEVERITY_WARNING );
			$notable  = (int) ( $by['critical'] ?? 0 ) + (int) ( $by['high'] ?? 0 ) + (int) ( $by['medium'] ?? 0 );
			$this->logger->log(
				EventTypes::INTEGRITY_CHANGES,
				array(
					'user_id'     => 0,
					'severity'    => $severity,
					'result'      => 'info',
					'object_type' => 'integrity',
					'object_id'   => (string) $id,
					/* translators: %d: number of changes. */
					'message'     => sprintf( _n( '%d file change of medium or higher risk needs review.', '%d file changes of medium or higher risk need review.', $notable, 'nsol-security-monitor' ), $notable ),
					'meta'        => array( 'by_risk' => $by ),
				)
			);
		}
	}

	/**
	 * @param array<string, mixed> $scan Job row.
	 */
	private function finish_cancelled( array $scan ): void {
		$id = (int) $scan['id'];
		$this->scans->update(
			$id,
			array(
				'status'       => 'cancelled',
				'cursor_state' => null,
				'finished_at'  => current_time( 'mysql', true ),
			)
		);
		$this->dispatcher->clear( $id );
		$this->logger->log(
			EventTypes::SCAN_CANCELLED,
			array(
				'user_id'     => 0,
				'result'      => 'info',
				'object_type' => 'integrity',
				'object_id'   => (string) $id,
				'message'     => __( 'File integrity check cancelled. Changes recorded before cancellation are kept; deleted files were not checked.', 'nsol-security-monitor' ),
			)
		);
	}

	/**
	 * @param array<string, mixed> $scan  Job row.
	 * @param array<string, mixed> $stats Stats.
	 */
	private function fail( array $scan, string $message, array $stats = array() ): void {
		$id = (int) $scan['id'];
		$this->scans->update(
			$id,
			array(
				'status'       => 'failed',
				'error'        => mb_substr( $message, 0, 1000 ),
				'cursor_state' => null,
				'stats'        => $stats ? $stats : ( is_array( $scan['stats'] ) ? $scan['stats'] : array() ),
				'finished_at'  => current_time( 'mysql', true ),
			)
		);
		$this->dispatcher->clear( $id );
		$this->logger->log(
			EventTypes::SCAN_FAILED,
			array(
				'user_id'     => 0,
				'severity'    => EventTypes::SEVERITY_WARNING,
				'result'      => 'failure',
				'object_type' => 'integrity',
				'object_id'   => (string) $id,
				'message'     => $message,
			)
		);
	}

	/**
	 * Hash a file; very large files get a stand-in hash of size and mtime.
	 *
	 * @param array{path: string, size: int, mtime: int, ctime: int, inode: int, perms: int} $f     File.
	 * @param array<string, mixed>                                                           $stats Stats.
	 */
	private function hash( array $f, array &$stats ): ?string {
		if ( $f['size'] > self::HASH_LIMIT ) {
			++$stats['large'];
			return hash( 'sha256', 'nsolsm-large|' . $f['size'] . '|' . $f['mtime'] );
		}
		$h = @hash_file( 'sha256', $f['path'] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable files are counted.
		if ( false === $h ) {
			++$stats['skipped']['unreadable'];
			return null;
		}
		++$stats['hashed'];
		return $h;
	}

	/**
	 * @param array{path: string, size: int, mtime: int, ctime: int, inode: int, perms: int} $f     File.
	 * @param array{area: string, source: string, version: string, slug: string}             $info Classification.
	 * @param array<string, mixed>                                                           $state State.
	 * @return array{state: string, ref: string}
	 */
	private function reference( array $f, string $h, array $info, array $state ): array {
		if ( $f['size'] > self::HASH_LIMIT ) {
			return array(
				'state' => 'large',
				'ref'   => '',
			);
		}
		return $this->official( $state )->verify( $f['path'], $h, $info );
	}

	/**
	 * Keep a copy of files without a matching public original.
	 *
	 * @param array{path: string, size: int, mtime: int, ctime: int, inode: int, perms: int} $f     File.
	 * @param array{state: string, ref: string}                                              $ref   Reference.
	 * @param array<string, mixed>                                                           $state State.
	 */
	private function maybe_copy( array $f, string $h, array $ref, array $state ): void {
		if ( (int) $state['copies'] <= 0 || OfficialChecksums::MATCH === $ref['state'] || ! SnapshotStore::eligible( $f['path'], $f['size'] ) ) {
			return;
		}
		$this->snapshots->store( $f['path'], $h, (int) $state['copies'] );
	}

	/**
	 * @param array{path: string, size: int, mtime: int, ctime: int, inode: int, perms: int} $f     File.
	 * @param array{area: string, source: string, version: string, slug: string}             $info Classification.
	 * @param array{state: string, ref: string}                                              $ref   Reference.
	 * @return array<string, mixed>
	 */
	private function row_data( string $ph, array $f, array $info, string $h, array $ref, int $check_id ): array {
		return array(
			'path_hash'      => $ph,
			'path'           => $f['path'],
			'area'           => $info['area'],
			'source'         => $info['source'],
			'source_version' => $info['version'],
			'cur_sha256'     => $h,
			'cur_size'       => $f['size'],
			'cur_perms'      => $f['perms'],
			'cur_mtime'      => $f['mtime'],
			'cur_ctime'      => $f['ctime'],
			'cur_inode'      => $f['inode'],
			'ref_state'      => $ref['state'],
			'hashed_at'      => time(),
			'seen_check'     => $check_id,
		);
	}

	/**
	 * Baseline columns equal to the current values (accepting the file).
	 *
	 * @param array<string, mixed> $data Current values.
	 * @return array<string, mixed>
	 */
	public static function base_from_current( array $data, string $now, int $user_id ): array {
		return array(
			'state'       => IndexRepository::STATE_OK,
			'base_sha256' => (string) $data['cur_sha256'],
			'base_size'   => (int) $data['cur_size'],
			'base_perms'  => (int) $data['cur_perms'],
			'base_mtime'  => (int) $data['cur_mtime'],
			'baseline_at' => $now,
			'trusted_by'  => $user_id,
		);
	}

	/**
	 * All columns for an insert, so multi-row inserts share one column list.
	 *
	 * @param array<string, mixed> $data Partial row.
	 * @return array<string, mixed>
	 */
	private static function full_row( array $data ): array {
		$defaults = array(
			'path_hash'      => '',
			'path'           => '',
			'area'           => '',
			'source'         => '',
			'source_version' => '',
			'state'          => IndexRepository::STATE_OK,
			'base_sha256'    => '',
			'base_size'      => 0,
			'base_perms'     => 0,
			'base_mtime'     => 0,
			'baseline_at'    => null,
			'trusted_by'     => 0,
			'cur_sha256'     => '',
			'cur_size'       => 0,
			'cur_perms'      => 0,
			'cur_mtime'      => 0,
			'cur_ctime'      => 0,
			'cur_inode'      => 0,
			'ref_state'      => '',
			'hashed_at'      => 0,
			'seen_check'     => 0,
			'open_change'    => 0,
			'change_count'   => 0,
			'last_change_at' => null,
		);
		return array_merge( $defaults, array_intersect_key( $data, $defaults ) );
	}

	/**
	 * @param array<string, mixed> $state State.
	 */
	private function scope( array $state ): Scope {
		if ( null === $this->scope ) {
			$this->scope = new Scope( $state['scope'] );
		}
		return $this->scope;
	}

	/**
	 * @param array<string, mixed> $state State.
	 */
	private function official( array $state ): OfficialChecksums {
		if ( null === $this->official ) {
			$core = null;
			if ( ! empty( $state['core']['ok'] ) ) {
				$core = new CoreIntegrity( (string) $state['core']['version'], (string) $state['core']['locale'] );
				if ( ! $core->load( false ) ) {
					$core = null;
				}
			}
			$this->official = new OfficialChecksums( $core, (array) $state['wporg'], true, (string) $state['scope']['dirs']['plugins'] );
		}
		return $this->official;
	}

	/**
	 * @param array<string, mixed> $state State.
	 * @return list<array<string, mixed>>
	 */
	private function events( array $state ): array {
		if ( ! $this->events ) {
			// Events from shortly before the previous check, so updates during it are covered.
			$this->events = $this->update_events->since( max( 0, (int) $state['since'] - UpdateEvents::SLACK ) );
		}
		return $this->events;
	}

	/**
	 * @param list<string> $unread Unreadable folders.
	 */
	private function under_unreadable( string $path, array $unread ): bool {
		foreach ( $unread as $dir ) {
			if ( str_starts_with( $path, $dir . '/' ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * @param array<string, mixed> $state State.
	 * @param array<string, mixed> $stats Stats.
	 */
	private function save( int $id, string $phase, array $state, array $stats ): void {
		$this->scans->update(
			$id,
			array(
				'phase'        => $phase,
				'cursor_state' => $state,
				'stats'        => $stats,
				'heartbeat_at' => current_time( 'mysql', true ),
			)
		);
	}

	private function current_status( int $id ): string {
		$scan = $this->scans->get( $id );
		return (string) ( $scan['status'] ?? '' );
	}

	/**
	 * Installed plugin versions by folder (or file, for single-file plugins).
	 *
	 * @return array<string, string>
	 */
	public static function plugin_versions(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			\NsolSecurityMonitor\Core\Paths::admin_include( 'plugin.php' );
		}
		wp_cache_delete( 'plugins', 'plugins' );
		$out = array();
		foreach ( get_plugins() as $file => $data ) {
			$key         = str_contains( $file, '/' ) ? strstr( $file, '/', true ) : $file;
			$out[ $key ] = (string) ( $data['Version'] ?? '' );
		}
		return $out;
	}

	/**
	 * @return array{status: string, built_at: int, built_by: int, check_id: int}
	 */
	public static function baseline_info(): array {
		$info = get_site_option( self::BASELINE_OPTION, array() );
		$info = is_array( $info ) ? $info : array();
		return array(
			'status'   => in_array( $info['status'] ?? '', array( 'ready', 'building' ), true ) ? (string) $info['status'] : 'none',
			'built_at' => (int) ( $info['built_at'] ?? 0 ),
			'built_by' => (int) ( $info['built_by'] ?? 0 ),
			'check_id' => (int) ( $info['check_id'] ?? 0 ),
		);
	}
}
