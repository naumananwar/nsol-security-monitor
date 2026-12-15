<?php
/**
 * WP-CLI commands for vulnerability monitoring.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Cli;

use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Vulnerabilities\Severity;
use NsolSecurityMonitor\Vulnerabilities\VulnerabilityManager;

defined( 'ABSPATH' ) || exit;

/**
 * Check installed software for known vulnerabilities.
 */
final class VulnCommands {

	public function __construct( private Container $container ) {}

	private function manager(): VulnerabilityManager {
		return $this->container->get( VulnerabilityManager::class );
	}

	/**
	 * Show data sources, freshness and open findings.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm vuln status
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function status( array $args, array $assoc_args ): void {
		$o = $this->manager()->overview();
		foreach ( $o['providers'] as $p ) {
			$state = $p['configured'] ? 'configured' : 'not configured';
			if ( $p['key_unreadable'] ) {
				$state = 'key unreadable (security keys changed?) - add the key again';
			}
			\WP_CLI::log( sprintf( '%s: %s', $p['label'], $state ) );
			if ( $p['configured'] ) {
				\WP_CLI::log( sprintf( '  Last successful update: %s, records kept: %d', $p['last_success'] ? gmdate( 'Y-m-d H:i', $p['last_success'] ) . ' UTC' : 'never', $p['records'] ) );
				if ( '' !== $p['last_error'] ) {
					\WP_CLI::warning( '  ' . $p['last_error'] );
				}
			}
		}
		if ( ! $o['plugin_database'] ) {
			\WP_CLI::warning( 'No plugin/theme vulnerability data is available (no database configured, or none downloaded yet). Only WordPress core releases, updates and WordPress.org status are checked. Add a free Wordfence Intelligence key with: wp nsolsm vuln wordfence-key' );
		}
		if ( $o['freshness']['stale'] ) {
			\WP_CLI::warning( 'Vulnerability data is more than 3 days old.' );
		}
		$c = $o['counts'];
		\WP_CLI::log( sprintf( 'Open findings: %d (critical %d, high %d, medium %d, low %d, not rated %d), ignored: %d', $c['open'], $c['by_severity']['critical'], $c['by_severity']['high'], $c['by_severity']['medium'], $c['by_severity']['low'], $c['by_severity']['unrated'], $c['ignored'] ) );
		\WP_CLI::log( sprintf( 'Updates available: %d, closed on WordPress.org: %d, not updated for %d+ years: %d', $o['health']['updates'], count( $o['health']['closed'] ), $o['abandoned_years'], count( $o['health']['abandoned'] ) ) );
		\WP_CLI::log( sprintf( 'Last check: %s', $o['last_check'] ? gmdate( 'Y-m-d H:i', $o['last_check'] ) . ' UTC' : 'never' ) );
	}

	/**
	 * Run a vulnerability check now.
	 *
	 * ## OPTIONS
	 *
	 * [--local]
	 * : Only match stored data against installed software (no downloads).
	 *
	 * [--force]
	 * : Download even if a source was contacted within its minimum interval.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm vuln check
	 *     wp nsolsm vuln check --local
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function check( array $args, array $assoc_args ): void {
		$refresh = empty( $assoc_args['local'] );
		$result  = $this->manager()->run_now( $refresh, ! empty( $assoc_args['force'] ) );
		foreach ( $this->manager()->provider_info() as $p ) {
			if ( $p['configured'] && '' !== $p['last_error'] ) {
				\WP_CLI::warning( $p['label'] . ': ' . $p['last_error'] );
			}
		}
		foreach ( (array) ( $result['notes'] ?? array() ) as $note ) {
			if ( str_ends_with( (string) $note, ':recent' ) ) {
				\WP_CLI::log( sprintf( 'Skipped %s: contacted less than an hour ago (use --force).', substr( (string) $note, 0, -7 ) ) );
			}
		}
		\WP_CLI::success( sprintf( 'Check complete: %d open, %d new, %d resolved.', (int) ( $result['open'] ?? 0 ), (int) ( $result['new'] ?? 0 ), (int) ( $result['resolved'] ?? 0 ) ) );
	}

	/**
	 * List findings.
	 *
	 * ## OPTIONS
	 *
	 * [--status=<status>]
	 * : open, ignored, resolved or active (open and ignored).
	 * ---
	 * default: open
	 * ---
	 *
	 * [--severity=<severity>]
	 * : Minimum severity: low, medium, high or critical.
	 *
	 * [--format=<format>]
	 * : table, csv, json or yaml.
	 * ---
	 * default: table
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm vuln list --severity=high
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function list( array $args, array $assoc_args ): void {
		$sev   = (string) ( $assoc_args['severity'] ?? '' );
		$items = $this->manager()->findings(
			array(
				'status'       => (string) ( $assoc_args['status'] ?? 'open' ),
				'severity_min' => '' === $sev ? 0 : Severity::from_name( $sev ),
			)
		);
		$rows  = array();
		foreach ( $items as $f ) {
			$rows[] = array(
				'id'        => $f['id'],
				'product'   => $f['software_name'],
				'installed' => $f['installed_version'],
				'severity'  => $f['severity'] . ( null !== $f['cvss_score'] ? ' (' . $f['cvss_score'] . ')' : '' ),
				'title'     => $f['title'],
				'affected'  => implode( '; ', $f['affected'] ),
				'fixed_in'  => '' !== $f['fixed_in'] ? $f['fixed_in'] : 'no fix listed',
				'cve'       => $f['cve'],
				'source'    => $f['source'],
				'status'    => $f['status'] . ( '' !== $f['resolved_label'] ? ' (' . $f['resolved_label'] . ')' : '' ),
				'reference' => $f['reference_url'],
			);
		}
		\WP_CLI\Utils\format_items( $assoc_args['format'] ?? 'table', $rows, array( 'id', 'product', 'installed', 'severity', 'title', 'affected', 'fixed_in', 'cve', 'source', 'status', 'reference' ) );
	}

	/**
	 * Ignore a finding (or reopen it with --reopen).
	 *
	 * ## OPTIONS
	 *
	 * <id>
	 * : Finding id.
	 *
	 * [--note=<note>]
	 * : Why it is ignored.
	 *
	 * [--reopen]
	 * : Mark an ignored finding as open again.
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function ignore( array $args, array $assoc_args ): void {
		$status = ! empty( $assoc_args['reopen'] ) ? 'open' : 'ignored';
		$result = $this->manager()->set_status( (int) ( $args[0] ?? 0 ), $status, (string) ( $assoc_args['note'] ?? '' ) );
		if ( is_wp_error( $result ) ) {
			\WP_CLI::error( $result->get_error_message() );
		}
		\WP_CLI::success( 'ignored' === $status ? 'Finding ignored.' : 'Finding reopened.' );
	}

	/**
	 * Set or remove your Wordfence Intelligence API key.
	 *
	 * The key is read from standard input, so it does not end up in your
	 * shell history. Create a free key in your wordfence.com account under
	 * Integrations. The key is stored encrypted and is never displayed.
	 *
	 * ## OPTIONS
	 *
	 * [--remove]
	 * : Remove the stored key.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm vuln wordfence-key < key.txt
	 *     wp nsolsm vuln wordfence-key --remove
	 *
	 * @subcommand wordfence-key
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function wordfence_key( array $args, array $assoc_args ): void {
		if ( ! empty( $assoc_args['remove'] ) ) {
			$this->manager()->remove_wordfence_key();
			\WP_CLI::success( 'Wordfence Intelligence key removed.' );
			return;
		}
		if ( function_exists( 'posix_isatty' ) && posix_isatty( STDIN ) ) {
			\WP_CLI::log( 'Paste the key and press Enter:' );
		}
		$key = trim( (string) fgets( STDIN ) );
		if ( '' === $key ) {
			\WP_CLI::error( 'No key given on standard input.' );
		}
		$result = $this->manager()->set_wordfence_key( $key );
		if ( is_wp_error( $result ) ) {
			\WP_CLI::error( $result->get_error_message() );
		}
		wp_clear_scheduled_hook( VulnerabilityManager::CRON_TICK );
		\WP_CLI::success( 'Key stored. Run "wp nsolsm vuln check" to download the data now.' );
	}
}
