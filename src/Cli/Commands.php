<?php
/**
 * WP-CLI commands. Also the documented emergency interface when the admin
 * dashboard is unavailable.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Cli;

use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Core\Diagnostics;
use NsolSecurityMonitor\Database\Migrator;
use NsolSecurityMonitor\Events\EventRepository;
use NsolSecurityMonitor\Events\Maintenance;
use NsolSecurityMonitor\Scanner\Classification;
use NsolSecurityMonitor\Scanner\FindingRepository;
use NsolSecurityMonitor\Scanner\ScanManager;
use NsolSecurityMonitor\Scanner\ScanRepository;
use NsolSecurityMonitor\Security\SafePath;

defined( 'ABSPATH' ) || exit;

/**
 * Manage NSOL Security Monitor.
 */
final class Commands {

	public function __construct( private Container $container ) {}

	/**
	 * Show plugin status and environment diagnostics.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm status
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function status( array $args, array $assoc_args ): void {
		$rows = array();
		foreach ( ( new Diagnostics( $this->container ) )->report() as $group ) {
			foreach ( $group['items'] as $item ) {
				$rows[] = array(
					'group'  => $group['group'],
					'check'  => $item['label'],
					'value'  => $item['value'],
					'status' => $item['status'],
				);
			}
		}
		\WP_CLI\Utils\format_items( $assoc_args['format'] ?? 'table', $rows, array( 'group', 'check', 'value', 'status' ) );
	}

	/**
	 * Show the security health checks, or the full status snapshot as JSON.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : table (health rules) or json (status snapshot, same as GET /nsolsm/v1/status).
	 * ---
	 * default: table
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm health
	 *     wp nsolsm health --format=json
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function health( array $args, array $assoc_args ): void {
		if ( 'json' === ( $assoc_args['format'] ?? 'table' ) ) {
			\WP_CLI::line( (string) wp_json_encode( \NsolSecurityMonitor\Dashboard\StatusSnapshot::build( $this->container ), JSON_PRETTY_PRINT ) );
			return;
		}
		$h = \NsolSecurityMonitor\Dashboard\Health::evaluate( \NsolSecurityMonitor\Dashboard\Health::facts( $this->container ) );
		\WP_CLI::line( sprintf( 'Level: %s (%d of %d evaluated checks passed)', $h['level'], $h['passed'], $h['evaluated'] ) );
		\WP_CLI\Utils\format_items( 'table', $h['rules'], array( 'id', 'severity', 'status', 'detail' ) );
	}

	/**
	 * Run pending database migrations.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm migrate
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function migrate( array $args, array $assoc_args ): void {
		$applied = $this->container->get( Migrator::class )->migrate();
		if ( $applied ) {
			\WP_CLI::success( 'Applied migrations: ' . implode( ', ', $applied ) );
		} else {
			\WP_CLI::success( 'Schema is up to date.' );
		}
	}

	/**
	 * List recent security events.
	 *
	 * ## OPTIONS
	 *
	 * [--limit=<n>]
	 * : Number of events. Default 20, max 200.
	 *
	 * [--type=<type>]
	 * : Filter by event type, e.g. auth.login_failed.
	 *
	 * [--category=<category>]
	 * : auth, users, software, site, probe, scan, integrity, vuln, quarantine or nsolsm.
	 *
	 * [--severity=<severity>]
	 * : Minimum severity: info, warning, high or critical.
	 *
	 * [--result=<result>]
	 * : success, failure, blocked or info.
	 *
	 * [--actor=<user>]
	 * : User ID, login or email address. (Not --user: WP-CLI reserves it for the user the command runs as.)
	 *
	 * [--ip=<ip>]
	 * : IP address.
	 *
	 * [--from=<date>]
	 * : Start date/time (e.g. 2026-01-31 or "-7 days").
	 *
	 * [--to=<date>]
	 * : End date/time.
	 *
	 * [--search=<text>]
	 * : Text in the description or affected object.
	 *
	 * [--format=<format>]
	 * : table, csv, json, yaml. Default table.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm events --type=auth.login_failed --limit=50
	 *     wp nsolsm events --category=users --severity=high --from="-30 days"
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function events( array $args, array $assoc_args ): void {
		$filters = \NsolSecurityMonitor\Events\EventFilters::from_array( self::event_filter_args( $assoc_args ) );
		$page    = $this->container->get( EventRepository::class )->query( $filters, (int) ( $assoc_args['limit'] ?? 20 ) );
		$rows    = array_map(
			static fn( array $e ) => array(
				'id'       => $e['id'],
				'time'     => $e['created_at'],
				'type'     => $e['type'],
				'severity' => $e['severity'],
				'result'   => $e['result'],
				'user'     => $e['user_id'],
				'ip'       => $e['ip'],
				'message'  => $e['message'],
			),
			$page['items']
		);
		\WP_CLI\Utils\format_items( $assoc_args['format'] ?? 'table', $rows, array( 'id', 'time', 'type', 'severity', 'result', 'user', 'ip', 'message' ) );
	}

	/**
	 * Export security events as CSV or JSON (all matching events, up to 100,000).
	 *
	 * Accepts the same filters as `wp nsolsm events`. The export is recorded
	 * in the activity log.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : csv or json. Default csv.
	 *
	 * [--type=<type>]
	 * : Event type.
	 *
	 * [--category=<category>]
	 * : auth, users, software, site, probe, scan, integrity, vuln, quarantine or nsolsm.
	 *
	 * [--severity=<severity>]
	 * : Minimum severity: info, warning, high or critical.
	 *
	 * [--result=<result>]
	 * : success, failure, blocked or info.
	 *
	 * [--actor=<user>]
	 * : User ID, login or email address. (Not --user: WP-CLI reserves it for the user the command runs as.)
	 *
	 * [--ip=<ip>]
	 * : IP address.
	 *
	 * [--from=<date>]
	 * : Start date/time.
	 *
	 * [--to=<date>]
	 * : End date/time.
	 *
	 * [--search=<text>]
	 * : Text in the description or affected object.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm events-export --from="-30 days" > activity.csv
	 *     wp nsolsm events-export --format=json --category=auth > logins.json
	 *
	 * @subcommand events-export
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function events_export( array $args, array $assoc_args ): void {
		$format = ( $assoc_args['format'] ?? 'csv' ) === 'json' ? 'json' : 'csv';
		$out    = fopen( 'php://stdout', 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Output goes to standard output only.
		if ( false === $out ) {
			\WP_CLI::error( 'Standard output is not available.' );
		}
		$exporter = $this->container->get( \NsolSecurityMonitor\Events\LogExporter::class );
		$filters  = \NsolSecurityMonitor\Events\EventFilters::from_array( self::event_filter_args( $assoc_args ) );
		$count    = $exporter->write( $out, $filters, $format );
		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		$exporter->log_export( $filters, $format, $count, 'cli' );
		$this->container->get( \NsolSecurityMonitor\Events\EventLogger::class )->flush();
	}

	/**
	 * Run daily maintenance now (log retention: events older than the
	 * retention periods are deleted).
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm maintenance
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function maintenance( array $args, array $assoc_args ): void {
		$deleted = $this->container->get( Maintenance::class )->run();
		\WP_CLI::success( sprintf( 'Maintenance complete. %d old events deleted.', $deleted ) );
	}

	/**
	 * Run a malware scan in this process and print the result.
	 *
	 * Runs in the foreground (no background requests needed), so it also works
	 * where WP-Cron or loopback requests are blocked.
	 *
	 * ## OPTIONS
	 *
	 * [--type=<type>]
	 * : quick, full, core, plugins, themes, uploads, custom or targeted.
	 * ---
	 * default: quick
	 * ---
	 *
	 * [--paths=<paths>]
	 * : Comma-separated paths relative to the WordPress root (custom: folders, targeted: files). (Not --path: WP-CLI reserves it for the WordPress location.)
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm scan --type=full
	 *     wp nsolsm scan --type=custom --paths=wp-content/mu-plugins
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function scan( array $args, array $assoc_args ): void {
		$manager = $this->container->get( ScanManager::class );
		$paths   = isset( $assoc_args['paths'] ) ? array_values( array_filter( array_map( 'trim', explode( ',', (string) $assoc_args['paths'] ) ) ) ) : array();
		$id      = $manager->start( (string) ( $assoc_args['type'] ?? 'quick' ), $paths, 'cli' );
		if ( is_wp_error( $id ) ) {
			\WP_CLI::error( $id->get_error_message() );
		}
		\WP_CLI::log( sprintf( 'Scan #%d started.', $id ) );
		$last = '';
		$scan = $manager->run_to_completion(
			$id,
			static function ( array $s ) use ( &$last ): void {
				$line = 'analyze' === $s['phase'] ? sprintf( 'Analyzing: %d / %d files', (int) $s['files_scanned'] + (int) $s['files_skipped'], (int) $s['files_total'] ) : 'Phase: ' . $s['phase'];
				if ( $line !== $last ) {
					\WP_CLI::log( $line );
					$last = $line;
				}
			}
		);
		if ( ! $scan ) {
			\WP_CLI::error( 'Scan record disappeared.' );
		}
		$d = $manager->describe( $scan );
		if ( 'failed' === $d['status'] ) {
			\WP_CLI::error( 'Scan failed: ' . $d['error'] );
		}
		\WP_CLI::log( sprintf( 'Status: %s. Files inspected: %d, not inspected: %d.', $d['status'], $d['files_scanned'], $d['files_skipped'] ) );
		$core = $d['stats']['core']['status'] ?? 'not_checked';
		\WP_CLI::log( 'Core verification: ' . $core );
		foreach ( (array) ( $d['stats']['skipped']['reasons'] ?? array() ) as $reason => $count ) {
			\WP_CLI::log( sprintf( '  not inspected (%s): %d', $reason, $count ) );
		}
		if ( $d['findings_count'] > 0 ) {
			\WP_CLI::warning( sprintf( '%d open findings. Run: wp nsolsm findings', $d['findings_count'] ) );
		} else {
			\WP_CLI::success( 'No open findings from this scan.' );
		}
	}

	/**
	 * List findings.
	 *
	 * ## OPTIONS
	 *
	 * [--status=<status>]
	 * : open, ignored, false_positive, resolved or all.
	 * ---
	 * default: open
	 * ---
	 *
	 * [--limit=<n>]
	 * : Maximum rows. Default 50.
	 *
	 * [--format=<format>]
	 * : table, csv, json, yaml. Default table.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm findings
	 *     wp nsolsm findings --status=all --format=json
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function findings( array $args, array $assoc_args ): void {
		$status = (string) ( $assoc_args['status'] ?? 'open' );
		if ( 'all' !== $status && ! in_array( $status, FindingRepository::STATUSES, true ) ) {
			\WP_CLI::error( 'Unknown status.' );
		}
		$page = $this->container->get( FindingRepository::class )->query( array( 'status' => 'all' === $status ? '' : $status ), (int) ( $assoc_args['limit'] ?? 50 ) );
		$rows = array_map(
			static fn( array $f ) => array(
				'id'             => $f['id'],
				'severity'       => Classification::severity_name( (int) $f['severity'] ),
				'classification' => $f['classification'],
				'rule'           => $f['rule_id'],
				'title'          => $f['title'],
				'path'           => SafePath::relative_to_abspath( (string) $f['path'] ),
				'status'         => $f['status'],
			),
			$page['items']
		);
		\WP_CLI\Utils\format_items( $assoc_args['format'] ?? 'table', $rows, array( 'id', 'severity', 'classification', 'rule', 'title', 'path', 'status' ) );
	}

	/**
	 * Cancel the running scan.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm scan-cancel
	 *
	 * @subcommand scan-cancel
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function scan_cancel( array $args, array $assoc_args ): void {
		$active = $this->container->get( ScanRepository::class )->active();
		if ( ! $active ) {
			\WP_CLI::success( 'No scan is running.' );
			return;
		}
		$result = $this->container->get( ScanManager::class )->cancel( (int) $active['id'] );
		if ( is_wp_error( $result ) ) {
			\WP_CLI::error( $result->get_error_message() );
		}
		\WP_CLI::success( sprintf( 'Cancellation requested for scan #%d.', (int) $active['id'] ) );
	}
	/**
	 * Map CLI option names to event filter keys (--actor is the user filter).
	 *
	 * @param array<string, string> $assoc_args CLI options.
	 * @return array<string, string>
	 */
	private static function event_filter_args( array $assoc_args ): array {
		if ( isset( $assoc_args['actor'] ) ) {
			$assoc_args['user'] = $assoc_args['actor'];
			unset( $assoc_args['actor'] );
		}
		return $assoc_args;
	}
}
