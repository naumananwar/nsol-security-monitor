<?php
/**
 * WP-CLI commands for login protection and emergency access.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Cli;

use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Login\LoginManager;
use NsolSecurityMonitor\Login\SafeMode;

defined( 'ABSPATH' ) || exit;

/**
 * Review and manage login lockouts. Works without a browser, so it can
 * restore access when you are locked out.
 */
final class LoginCommands {

	public function __construct( private Container $container ) {}

	/**
	 * Show the login protection status.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm login status
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function status( array $args, array $assoc_args ): void {
		$o = $this->manager()->overview();
		$p = $o['policy'];
		if ( $o['safe_mode'] ) {
			\WP_CLI::warning( 'Safe mode is on (NSOLSM_SAFE_MODE): lockouts, throttling and two-factor checks are disabled.' );
		}
		\WP_CLI::log( sprintf( 'Brute-force protection: %s', $p['enabled'] ? 'on' : 'off' ) );
		\WP_CLI::log( sprintf( 'Lock an address after %d failed logins within %d minutes, for %d minutes (repeat offenders: %d hours).', $p['max_attempts'], (int) ( $p['window'] / 60 ), (int) ( $p['lockout'] / 60 ), (int) ( $p['long_lockout'] / 3600 ) ) );
		\WP_CLI::log( sprintf( 'Active lockouts: %d', $o['active'] ) );
		\WP_CLI::log( sprintf( 'Last 24 hours: %d failed logins, %d lockouts.', (int) ( $o['last_24h']['failed_events'] ?? 0 ), (int) ( $o['last_24h']['lockouts'] ?? 0 ) ) );
		\WP_CLI::log( sprintf( 'Administrators: %d, without two-factor: %d', $o['admins']['total'], $o['admins']['no_2fa'] ) );
		foreach ( $o['checks'] as $c ) {
			\WP_CLI::log( sprintf( '[%s] %s', $c['severity'], $c['title'] ) );
		}
	}

	/**
	 * List lockouts.
	 *
	 * ## OPTIONS
	 *
	 * [--all]
	 * : Include released and expired lockouts.
	 *
	 * [--format=<format>]
	 * : table, csv, json or yaml.
	 * ---
	 * default: table
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm login lockouts
	 *     wp nsolsm login lockouts --all --format=json
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function lockouts( array $args, array $assoc_args ): void {
		$data = $this->manager()->lockouts( 200 );
		$rows = ! empty( $assoc_args['all'] ) ? $data['history'] : $data['active'];
		\WP_CLI\Utils\format_items( $assoc_args['format'] ?? 'table', $rows, array( 'id', 'ip', 'reason', 'level', 'attempts', 'status', 'created_at', 'expires_at', 'note' ) );
	}

	/**
	 * Release lockouts.
	 *
	 * ## OPTIONS
	 *
	 * [<id>...]
	 * : Lockout ids.
	 *
	 * [--ip=<ip>]
	 * : Release the lockout of this address.
	 *
	 * [--all]
	 * : Release every active lockout.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm login unlock --ip=203.0.113.7
	 *     wp nsolsm login unlock --all
	 *     wp nsolsm login unlock 12
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function unlock( array $args, array $assoc_args ): void {
		$m = $this->manager();
		if ( ! empty( $assoc_args['all'] ) ) {
			\WP_CLI::success( sprintf( '%d lockouts released.', $m->release_all( 0 ) ) );
			return;
		}
		if ( ! empty( $assoc_args['ip'] ) ) {
			if ( $m->release_ip( (string) $assoc_args['ip'], 0 ) ) {
				\WP_CLI::success( 'Lockout released.' );
				return;
			}
			\WP_CLI::warning( 'That address has no active lockout.' );
			return;
		}
		if ( ! $args ) {
			\WP_CLI::error( 'Give lockout ids, --ip or --all.' );
		}
		foreach ( $args as $id ) {
			$r = $m->release( (int) $id, 0 );
			if ( is_wp_error( $r ) ) {
				\WP_CLI::warning( sprintf( '#%d: %s', (int) $id, $r->get_error_message() ) );
			} else {
				\WP_CLI::success( sprintf( 'Lockout #%d released.', (int) $id ) );
			}
		}
	}

	/**
	 * Block an address from logging in.
	 *
	 * ## OPTIONS
	 *
	 * <ip>
	 * : IPv4 or IPv6 address. IPv6 addresses are blocked by their /64 network.
	 *
	 * [--minutes=<minutes>]
	 * : Duration, 5 to 43200 minutes.
	 * ---
	 * default: 1440
	 * ---
	 *
	 * [--note=<note>]
	 * : Reason, shown in the lockout list.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm login block 203.0.113.7 --minutes=60 --note="Credential stuffing"
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function block( array $args, array $assoc_args ): void {
		$r = $this->manager()->block( (string) ( $args[0] ?? '' ), (int) ( $assoc_args['minutes'] ?? 1440 ), (string) ( $assoc_args['note'] ?? '' ), 0 );
		if ( is_wp_error( $r ) ) {
			\WP_CLI::error( $r->get_error_message() );
		}
		\WP_CLI::success( sprintf( 'Blocked %s until %s (lockout #%d).', $r['ip'], $r['expires_at'], $r['id'] ) );
	}

	/**
	 * List failed logins grouped by address.
	 *
	 * ## OPTIONS
	 *
	 * [--hours=<hours>]
	 * : Look back this many hours (max 48: attempts are kept for two days).
	 * ---
	 * default: 24
	 * ---
	 *
	 * [--format=<format>]
	 * : table, csv, json or yaml.
	 * ---
	 * default: table
	 * ---
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function attempts( array $args, array $assoc_args ): void {
		$rows = $this->manager()->attempts_by_address( max( 1, min( 48, (int) ( $assoc_args['hours'] ?? 24 ) ) ) );
		foreach ( $rows as &$r ) {
			$r['known_users'] = implode( ', ', $r['known_users'] );
			$r['locked']      = $r['locked'] ? 'yes' : '';
			$r['kinds']       = implode( ', ', $r['kinds'] );
		}
		unset( $r );
		\WP_CLI\Utils\format_items( $assoc_args['format'] ?? 'table', $rows, array( 'ip', 'failures', 'usernames', 'known_users', 'kinds', 'last', 'locked' ) );
	}

	private function manager(): LoginManager {
		return $this->container->get( LoginManager::class );
	}
}
