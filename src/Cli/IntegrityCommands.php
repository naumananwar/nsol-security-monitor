<?php
/**
 * WP-CLI commands for file integrity monitoring.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Cli;

use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Integrity\ChangeRepository;
use NsolSecurityMonitor\Integrity\IntegrityManager;
use NsolSecurityMonitor\Integrity\IntegrityRunner;
use NsolSecurityMonitor\Integrity\RiskAssessor;
use NsolSecurityMonitor\Scanner\ScanManager;
use NsolSecurityMonitor\Security\SafePath;

defined( 'ABSPATH' ) || exit;

/**
 * Check files against the integrity baseline and review changes.
 */
final class IntegrityCommands {

	public function __construct( private Container $container ) {}

	/**
	 * Run an integrity check in the foreground.
	 *
	 * The first check records the baseline.
	 *
	 * ## OPTIONS
	 *
	 * [--full]
	 * : Hash every file again instead of only files whose size, timestamps or permissions changed.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm integrity check
	 *     wp nsolsm integrity check --full
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function check( array $args, array $assoc_args ): void {
		$this->run( ! empty( $assoc_args['full'] ) ? 'full' : 'check' );
	}

	/**
	 * Rebuild the baseline: accept the current state of every file.
	 *
	 * Closes all unresolved changes as trusted. Use after you have reviewed
	 * the site, for example after restoring a clean backup.
	 *
	 * ## OPTIONS
	 *
	 * [--yes]
	 * : Do not ask for confirmation.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm integrity baseline --yes
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function baseline( array $args, array $assoc_args ): void {
		if ( 'ready' === IntegrityRunner::baseline_info()['status'] ) {
			\WP_CLI::confirm( 'Accept the current state of every monitored file as the new baseline and close all unresolved changes?', $assoc_args );
		}
		$this->run( 'baseline' );
	}

	/**
	 * List file changes.
	 *
	 * ## OPTIONS
	 *
	 * [--status=<status>]
	 * : unresolved, open, investigating, trusted, reverted, superseded or all.
	 * ---
	 * default: unresolved
	 * ---
	 *
	 * [--risk=<risk>]
	 * : Minimum risk: info, low, medium, high or critical.
	 *
	 * [--limit=<limit>]
	 * : Maximum rows.
	 * ---
	 * default: 50
	 * ---
	 *
	 * [--format=<format>]
	 * : table, csv, json or yaml.
	 * ---
	 * default: table
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm integrity changes
	 *     wp nsolsm integrity changes --risk=high --format=json
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function changes( array $args, array $assoc_args ): void {
		$status  = (string) ( $assoc_args['status'] ?? 'unresolved' );
		$filters = array( 'status' => 'all' === $status ? '' : $status );
		if ( ! empty( $assoc_args['risk'] ) ) {
			$filters['risk_min'] = RiskAssessor::level_from_name( (string) $assoc_args['risk'] );
		}
		$rows = $this->container->get( ChangeRepository::class )->query( $filters, max( 1, min( 1000, (int) ( $assoc_args['limit'] ?? 50 ) ) ) )['items'];
		$out  = array();
		foreach ( $rows as $r ) {
			$out[] = array(
				'id'       => $r['id'],
				'risk'     => RiskAssessor::level_name( (int) $r['risk'] ),
				'change'   => $r['change_type'],
				'status'   => $r['status'],
				'path'     => SafePath::relative_to_abspath( (string) $r['path'] ),
				'detected' => $r['detected_at'],
				'update'   => $r['event_label'],
			);
		}
		\WP_CLI\Utils\format_items( $assoc_args['format'] ?? 'table', $out, array( 'id', 'risk', 'change', 'status', 'path', 'detected', 'update' ) );
	}

	/**
	 * Mark changes as trusted (accepts them into the baseline).
	 *
	 * ## OPTIONS
	 *
	 * [<id>...]
	 * : Change ids.
	 *
	 * [--event=<event>]
	 * : Trust every unresolved change linked to this update event id.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm integrity trust 12 13
	 *     wp nsolsm integrity trust --event=6e5479502c55ba1c
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function trust( array $args, array $assoc_args ): void {
		$ids = array_map( 'intval', $args );
		if ( ! empty( $assoc_args['event'] ) ) {
			$ids = $this->container->get( ChangeRepository::class )->unresolved_ids( (string) $assoc_args['event'] );
		}
		if ( ! $ids ) {
			\WP_CLI::error( 'Give change ids or --event.' );
		}
		$result = $this->container->get( IntegrityManager::class )->set_status( $ids, ChangeRepository::TRUSTED, get_current_user_id() );
		if ( is_wp_error( $result ) ) {
			\WP_CLI::error( $result->get_error_message() );
		}
		\WP_CLI::success( sprintf( '%d trusted, %d skipped (not unresolved).', $result['updated'], $result['skipped'] ) );
	}

	private function run( string $mode ): void {
		$id = $this->container->get( IntegrityManager::class )->start( $mode, 'cli' );
		if ( is_wp_error( $id ) ) {
			\WP_CLI::error( $id->get_error_message() );
		}
		\WP_CLI::log( sprintf( 'Integrity check #%d started.', $id ) );
		$scans = $this->container->get( ScanManager::class );
		$last  = '';
		$job   = $scans->run_to_completion(
			$id,
			static function ( array $s ) use ( &$last ): void {
				$line = sprintf( 'Phase: %s, files checked: %d', $s['phase'], (int) $s['files_scanned'] );
				if ( $line !== $last ) {
					\WP_CLI::log( $line );
					$last = $line;
				}
			}
		);
		if ( ! $job ) {
			\WP_CLI::error( 'Check record disappeared.' );
		}
		$stats = is_array( $job['stats'] ) ? $job['stats'] : array();
		if ( 'failed' === $job['status'] ) {
			\WP_CLI::error( 'Check failed: ' . (string) $job['error'] );
		}
		if ( 'baseline' === ( $stats['mode'] ?? '' ) ) {
			\WP_CLI::success( sprintf( 'Baseline recorded: %d files (core verification: %s).', (int) ( $stats['indexed'] ?? 0 ), (string) ( $stats['core']['status'] ?? '' ) ) );
			if ( ! empty( $stats['ref_mismatches']['count'] ) ) {
				\WP_CLI::warning( sprintf( '%d files in the baseline differ from their official WordPress.org version. Run a malware scan and review them.', (int) $stats['ref_mismatches']['count'] ) );
			}
			return;
		}
		\WP_CLI::log( sprintf( 'Files checked: %d, re-hashed: %d%s.', (int) ( $stats['files'] ?? 0 ), (int) ( $stats['hashed'] ?? 0 ), ! empty( $stats['full'] ) ? ' (full check)' : '' ) );
		\WP_CLI::log( sprintf( 'Changes: %d added, %d modified, %d deleted, %d permissions; %d verified and accepted automatically.', (int) ( $stats['added'] ?? 0 ), (int) ( $stats['modified'] ?? 0 ), (int) ( $stats['deleted'] ?? 0 ), (int) ( $stats['perms'] ?? 0 ), (int) ( $stats['trusted'] ?? 0 ) ) );
		if ( ! empty( $stats['unresolved'] ) ) {
			\WP_CLI::warning( sprintf( '%d changes need review. Run: wp nsolsm integrity changes', (int) $stats['unresolved'] ) );
		} else {
			\WP_CLI::success( 'No new changes need review.' );
		}
	}
}
