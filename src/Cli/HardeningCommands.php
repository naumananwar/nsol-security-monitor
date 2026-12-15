<?php
/**
 * WP-CLI commands for the hardening checklist.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Cli;

use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Hardening\HardeningManager;

defined( 'ABSPATH' ) || exit;

/**
 * Run hardening checks and switch opt-in measures on or off.
 */
final class HardeningCommands {

	public function __construct( private Container $container ) {}

	private function manager(): HardeningManager {
		return $this->container->get( HardeningManager::class );
	}

	/**
	 * Run the hardening checks.
	 *
	 * ## OPTIONS
	 *
	 * [--local]
	 * : Skip checks that request the site over HTTP.
	 *
	 * [--format=<format>]
	 * : table, csv, json or yaml.
	 * ---
	 * default: table
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm hardening check
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function check( array $args, array $assoc_args ): void {
		$data = $this->manager()->run( empty( $assoc_args['local'] ) );
		$rows = array();
		foreach ( $data['results'] as $r ) {
			$rows[] = array(
				'id'      => $r['id'],
				'status'  => $r['status'],
				'summary' => $r['summary'],
			);
		}
		\WP_CLI\Utils\format_items( (string) ( $assoc_args['format'] ?? 'table' ), $rows, array( 'id', 'status', 'summary' ) );
	}

	/**
	 * Turn an opt-in hardening measure on or off.
	 *
	 * ## OPTIONS
	 *
	 * <policy>
	 * : disable_file_editor, security_headers, hsts, hide_generator, restrict_rest_users or block_author_scans.
	 *
	 * <state>
	 * : on or off.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm hardening policy disable_file_editor on
	 *
	 * @param list<string> $args Positional args.
	 */
	public function policy( array $args ): void {
		$state = (string) ( $args[1] ?? '' );
		if ( ! in_array( $state, array( 'on', 'off' ), true ) ) {
			\WP_CLI::error( 'State must be "on" or "off".' );
		}
		$res = $this->manager()->set_policy( (string) ( $args[0] ?? '' ), 'on' === $state );
		if ( is_wp_error( $res ) ) {
			\WP_CLI::error( $res->get_error_message() );
		}
		\WP_CLI::success( sprintf( '%s: %s.', HardeningManager::policy_label( (string) $args[0] ), $state ) );
	}

	/**
	 * Add or remove a server (.htaccess) rule.
	 *
	 * The site is tested right after a rule is added; the rule is removed
	 * automatically if the site returns server errors.
	 *
	 * ## OPTIONS
	 *
	 * <rule>
	 * : uploads_php or directory_listing.
	 *
	 * <action>
	 * : apply or revert.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm hardening rule uploads_php apply
	 *
	 * @param list<string> $args Positional args.
	 */
	public function rule( array $args ): void {
		$rule   = (string) ( $args[0] ?? '' );
		$action = (string) ( $args[1] ?? '' );
		if ( 'apply' === $action ) {
			$res = $this->manager()->apply_rule( $rule, 0 );
			if ( is_wp_error( $res ) ) {
				\WP_CLI::error( $res->get_error_message() );
			}
			$res['applied'] ? \WP_CLI::success( $res['message'] ) : \WP_CLI::warning( $res['message'] );
			return;
		}
		if ( 'revert' === $action ) {
			$res = $this->manager()->revert_rule( $rule );
			if ( is_wp_error( $res ) ) {
				\WP_CLI::error( $res->get_error_message() );
			}
			\WP_CLI::success( 'Rule removed.' );
			return;
		}
		\WP_CLI::error( 'Action must be "apply" or "revert".' );
	}
}
