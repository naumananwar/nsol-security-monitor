<?php
/**
 * WP-CLI commands for quarantine and recovery.
 *
 * These work without the WordPress admin, which makes them the primary
 * emergency recovery path. If a broken plugin or theme stops WordPress from
 * loading, skip it: wp --skip-plugins=broken-plugin --skip-themes nsolsm quarantine restore Q-1A2B3C4D
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Cli;

use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Quarantine\QuarantineManager;
use NsolSecurityMonitor\Quarantine\QuarantineRepository;
use NsolSecurityMonitor\Quarantine\Vault;
use NsolSecurityMonitor\Scanner\FindingRepository;

defined( 'ABSPATH' ) || exit;

/**
 * Quarantine files, restore them, and inspect the quarantine folder.
 */
final class QuarantineCommands {

	public function __construct( private Container $container ) {}

	private function manager(): QuarantineManager {
		return $this->container->get( QuarantineManager::class );
	}

	private function repo(): QuarantineRepository {
		return $this->container->get( QuarantineRepository::class );
	}

	/**
	 * @return array<string, mixed>
	 */
	private function record( string $code ): array {
		$record = $this->repo()->get_by_code( $code );
		if ( ! $record || 'cancelled' === $record['status'] ) {
			\WP_CLI::error( sprintf( 'No quarantine record "%s". Use the code (Q-XXXXXXXX) or ID from `wp nsolsm quarantine list`.', $code ) );
		}
		return (array) $record;
	}

	/**
	 * List quarantined files.
	 *
	 * ## OPTIONS
	 *
	 * [--status=<status>]
	 * : quarantined, restored, deleted or all.
	 * ---
	 * default: quarantined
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
	 *     wp nsolsm quarantine list
	 *     wp nsolsm quarantine list --status=all --format=json
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function list( array $args, array $assoc_args ): void {
		$status = (string) ( $assoc_args['status'] ?? 'quarantined' );
		$rows   = array();
		foreach ( $this->repo()->query( array( 'status' => 'all' === $status ? '' : $status ), 200 )['items'] as $r ) {
			$p      = $this->manager()->present( $r );
			$rows[] = array(
				'id'          => $p['id'],
				'code'        => $p['code'],
				'status'      => $p['status'],
				'path'        => $p['path'],
				'size'        => size_format( (int) $p['size'] ),
				'detection'   => '' !== $p['rule_id'] ? $p['rule_id'] . ' (' . $p['classification'] . ')' : '-',
				'reason'      => $p['reason'],
				'quarantined' => gmdate( 'Y-m-d H:i', (int) strtotime( (string) $p['created_at'] ) ) . ' UTC',
			);
		}
		if ( ! $rows ) {
			\WP_CLI::log( 'No files.' );
			return;
		}
		\WP_CLI\Utils\format_items( (string) ( $assoc_args['format'] ?? 'table' ), $rows, array_keys( $rows[0] ) );
	}

	/**
	 * Show one quarantined file and its recovery history.
	 *
	 * ## OPTIONS
	 *
	 * <code>
	 * : Quarantine code (Q-XXXXXXXX) or ID.
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function show( array $args, array $assoc_args ): void {
		$record = $this->record( (string) ( $args[0] ?? '' ) );
		$p      = $this->manager()->present( $record );
		foreach ( array( 'code', 'status', 'path', 'sha256', 'size', 'perms', 'classification', 'rule_id', 'reason', 'note', 'created_at', 'created_by', 'restored_at', 'deleted_at' ) as $k ) {
			if ( null !== $p[ $k ] && '' !== $p[ $k ] ) {
				\WP_CLI::log( str_pad( $k . ':', 16 ) . ( is_scalar( $p[ $k ] ) ? (string) $p[ $k ] : '' ) );
			}
		}
		if ( 'quarantined' === $record['status'] ) {
			$check = $this->manager()->restore_preflight( $record );
			\WP_CLI::log( '' );
			\WP_CLI::log( $check['allowed'] ? 'Restore: possible' . ( $check['warnings'] ? ' (needs confirmation)' : '' ) : 'Restore: not possible' );
			foreach ( $check['blockers'] as $b ) {
				\WP_CLI::log( '  - ' . $b['message'] );
			}
			foreach ( $check['warnings'] as $w ) {
				\WP_CLI::log( '  ! ' . $w['message'] );
			}
		}
		\WP_CLI::log( '' );
		\WP_CLI::log( 'History:' );
		foreach ( $this->repo()->history( array( 'quarantine_id' => (int) $record['id'] ), 50 )['items'] as $h ) {
			\WP_CLI::log( sprintf( '  %s  %-13s %-8s %s', gmdate( 'Y-m-d H:i', (int) $h['created_at'] ), $h['action'], $h['result'], $h['message'] ) );
		}
	}

	/**
	 * Quarantine a file.
	 *
	 * ## OPTIONS
	 *
	 * <path>
	 * : Path relative to the WordPress folder, or absolute.
	 *
	 * [--finding=<id>]
	 * : Link the quarantine to a scan finding (its path is used).
	 *
	 * [--note=<note>]
	 * : Note stored with the record.
	 *
	 * [--yes]
	 * : Confirm warnings (file loaded on every request, plugin or theme main file, changed since scan).
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm quarantine add wp-content/uploads/2024/01/shell.php
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function add( array $args, array $assoc_args ): void {
		$finding = null;
		if ( ! empty( $assoc_args['finding'] ) ) {
			$finding = $this->container->get( FindingRepository::class )->get( (int) $assoc_args['finding'] );
			if ( ! $finding ) {
				\WP_CLI::error( 'Finding not found.' );
			}
			$path = (string) $finding['path'];
		} else {
			$path = $this->manager()->resolve_input( (string) ( $args[0] ?? '' ) );
			if ( null === $path ) {
				\WP_CLI::error( 'No regular file at that path inside the WordPress folder.' );
			}
		}
		$check = $this->manager()->preflight( $path, $finding );
		foreach ( $check['blockers'] as $b ) {
			\WP_CLI::warning( $b['message'] );
		}
		if ( ! $check['allowed'] ) {
			\WP_CLI::error( 'The file was not quarantined.' );
		}
		$confirm = array();
		foreach ( $check['warnings'] as $w ) {
			\WP_CLI::log( '! ' . $w['message'] );
			if ( $w['confirm'] ) {
				$confirm[] = $w['code'];
			}
		}
		if ( $confirm && empty( $assoc_args['yes'] ) ) {
			\WP_CLI::confirm( 'Quarantine this file anyway?' );
		}
		$result = $this->manager()->quarantine(
			$path,
			$finding,
			array(
				'confirm' => $confirm,
				'note'    => (string) ( $assoc_args['note'] ?? '' ),
			)
		);
		if ( is_wp_error( $result ) ) {
			\WP_CLI::error( $result->get_error_message() );
		}
		if ( $result['rolled_back'] ) {
			\WP_CLI::warning( (string) $result['message'] );
			return;
		}
		\WP_CLI::success( sprintf( '%s Code: %s', $result['message'], $result['record']['code'] ) );
	}

	/**
	 * Restore a quarantined file to its original location.
	 *
	 * ## OPTIONS
	 *
	 * <code>
	 * : Quarantine code (Q-XXXXXXXX) or ID.
	 *
	 * [--overwrite]
	 * : If a different file now exists at the location, quarantine it and restore anyway.
	 *
	 * [--malware-override]
	 * : Restore a file that matched a known malware signature.
	 *
	 * [--false-positive]
	 * : Mark the finding as a false positive for this exact file.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm quarantine restore Q-1A2B3C4D
	 *     wp --skip-plugins --skip-themes nsolsm quarantine restore Q-1A2B3C4D
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function restore( array $args, array $assoc_args ): void {
		$record  = $this->record( (string) ( $args[0] ?? '' ) );
		$confirm = array();
		if ( ! empty( $assoc_args['overwrite'] ) ) {
			$confirm[] = QuarantineManager::CONFIRM_REPLACE;
		}
		if ( ! empty( $assoc_args['malware-override'] ) ) {
			$confirm[] = QuarantineManager::CONFIRM_MALWARE;
		}
		$result = $this->manager()->restore(
			(int) $record['id'],
			array(
				'confirm'        => $confirm,
				'false_positive' => ! empty( $assoc_args['false-positive'] ),
				'user_id'        => get_current_user_id(),
			)
		);
		if ( is_wp_error( $result ) ) {
			$data = (array) $result->get_error_data();
			foreach ( (array) ( $data['confirm'] ?? array() ) as $code ) {
				\WP_CLI::log( QuarantineManager::CONFIRM_REPLACE === $code ? 'A different file exists at the original location: add --overwrite (it is quarantined first).' : 'This file matched known malware: add --malware-override only if the detection is wrong.' );
			}
			\WP_CLI::error( $result->get_error_message() );
		}
		\WP_CLI::success( (string) $result['message'] );
	}

	/**
	 * Permanently delete the quarantined copy of a file. Cannot be undone.
	 *
	 * ## OPTIONS
	 *
	 * <code>
	 * : Quarantine code (Q-XXXXXXXX) or ID.
	 *
	 * [--yes]
	 * : Skip the confirmation.
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function delete( array $args, array $assoc_args ): void {
		$record = $this->record( (string) ( $args[0] ?? '' ) );
		\WP_CLI::confirm( sprintf( 'Permanently delete the quarantined copy of %s? This cannot be undone.', $this->manager()->present( $record )['path'] ), $assoc_args );
		$result = $this->manager()->delete( (int) $record['id'], get_current_user_id() );
		if ( is_wp_error( $result ) ) {
			\WP_CLI::error( $result->get_error_message() );
		}
		\WP_CLI::success( 'Deleted. The record is kept in the history.' );
	}

	/**
	 * Verify quarantined copies (present, unchanged, decryptable, matching the original hash).
	 *
	 * ## OPTIONS
	 *
	 * [<code>]
	 * : Quarantine code or ID. Default: every file in quarantine.
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function verify( array $args, array $assoc_args ): void {
		$records = isset( $args[0] ) ? array( $this->record( (string) $args[0] ) ) : $this->repo()->query( array( 'status' => 'quarantined' ), 200 )['items'];
		$bad     = 0;
		foreach ( $records as $r ) {
			$res = $this->manager()->verify( (int) $r['id'], get_current_user_id() );
			$ok  = ! is_wp_error( $res ) && $res['ok'];
			$bad = $ok ? $bad : $bad + 1;
			\WP_CLI::log( sprintf( '%s %s: %s', QuarantineManager::code( $r ), $ok ? 'OK' : 'FAILED', is_wp_error( $res ) ? $res->get_error_message() : $res['message'] ) );
		}
		if ( $bad ) {
			\WP_CLI::error( sprintf( '%d of %d copies failed verification.', $bad, count( $records ) ) );
		}
		\WP_CLI::success( sprintf( '%d copies verified.', count( $records ) ) );
	}

	/**
	 * Show where the quarantine folder is and how it is protected.
	 *
	 * ## OPTIONS
	 *
	 * [--self-test]
	 * : Request a probe file over HTTP to confirm the web server refuses it.
	 *
	 * [--reindex]
	 * : Recreate missing records from the quarantine folder (after a database restore).
	 *
	 * [--repair]
	 * : Finish or roll back interrupted operations now.
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function vault( array $args, array $assoc_args ): void {
		$info = $this->container->get( Vault::class )->info();
		if ( ! $info['exists'] ) {
			\WP_CLI::log( 'The quarantine folder has not been created yet; it is created on first use.' );
		} else {
			\WP_CLI::log( 'Location:  ' . $info['location'] . ( $info['outside_webroot'] ? ' (outside the web root)' : ' (inside the web root, protected by server rules and encryption)' ) );
			\WP_CLI::log( 'Writable:  ' . ( $info['writable'] ? 'yes' : 'NO' ) );
			\WP_CLI::log( 'Key file:  ' . ( $info['key_ok'] ? 'OK' : 'MISSING OR DAMAGED' ) );
			\WP_CLI::log( sprintf( 'Contents:  %d files, %s', $info['files'], size_format( $info['bytes'] ) ) );
		}
		if ( ! empty( $assoc_args['repair'] ) ) {
			\WP_CLI::log( sprintf( 'Interrupted operations repaired: %d', $this->manager()->reconcile( 0 ) ) );
		}
		if ( ! empty( $assoc_args['reindex'] ) ) {
			$r = $this->manager()->reindex( get_current_user_id() );
			\WP_CLI::log( sprintf( 'Records recreated: %d, unreadable files: %d', $r['added'], $r['unreadable'] ) );
		}
		if ( ! empty( $assoc_args['self-test'] ) ) {
			$t = $this->manager()->self_test();
			$m = array(
				'blocked' => 'The web server refuses files in the quarantine folder.',
				'exposed' => 'WARNING: the web server serves files from the quarantine folder. They are encrypted and cannot run, but add server rules to deny access (see the readme).',
				'outside' => 'The folder is outside the web root and cannot be requested over HTTP.',
				'unknown' => 'The test could not be completed (loopback requests may be blocked).',
			);
			\WP_CLI::log( 'Self-test: ' . ( $m[ $t['result'] ] ?? $t['result'] ) . ( $t['status'] ? ' (HTTP ' . $t['status'] . ')' : '' ) );
		}
	}
}
