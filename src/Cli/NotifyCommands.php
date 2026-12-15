<?php
/**
 * WP-CLI commands for notifications.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Cli;

use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Notifications\NotificationCenter;
use NsolSecurityMonitor\Notifications\NotificationRepository;

defined( 'ABSPATH' ) || exit;

/**
 * List notifications, send test notifications and deliver pending ones.
 */
final class NotifyCommands {

	public function __construct( private Container $container ) {}

	/**
	 * List recent notifications and their delivery state.
	 *
	 * ## OPTIONS
	 *
	 * [--status=<status>]
	 * : unread, read, dismissed or all.
	 * ---
	 * default: all
	 * ---
	 *
	 * [--limit=<limit>]
	 * : Number of notifications.
	 * ---
	 * default: 20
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
	 *     wp nsolsm notify list --status=unread
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function list( array $args, array $assoc_args ): void {
		$status = (string) ( $assoc_args['status'] ?? 'all' );
		$limit  = max( 1, min( 500, (int) ( $assoc_args['limit'] ?? 20 ) ) );
		$items  = $this->container->get( NotificationRepository::class )->query( array( 'status' => 'all' === $status ? '' : $status ), $limit )['items'];
		$rows   = array();
		foreach ( $items as $n ) {
			$channels = array();
			foreach ( (array) $n['channels'] as $c => $s ) {
				$channels[] = $c . ':' . ( $s['status'] ?? '?' );
			}
			$rows[] = array(
				'id'       => $n['id'],
				'time'     => gmdate( 'Y-m-d H:i', $n['created_at'] ),
				'severity' => EventTypes::severity_name( $n['severity'] ),
				'type'     => $n['type'],
				'title'    => $n['title'],
				'repeats'  => $n['repeats'],
				'status'   => $n['status'],
				'channels' => implode( ' ', $channels ),
			);
		}
		\WP_CLI\Utils\format_items( (string) ( $assoc_args['format'] ?? 'table' ), $rows, array( 'id', 'time', 'severity', 'type', 'title', 'repeats', 'status', 'channels' ) );
	}

	/**
	 * Send a test notification over one channel.
	 *
	 * ## OPTIONS
	 *
	 * <channel>
	 * : email, slack or webhook.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm notify test email
	 *
	 * @param list<string> $args Positional args.
	 */
	public function test( array $args ): void {
		$res = $this->container->get( NotificationCenter::class )->send_test( (string) ( $args[0] ?? '' ) );
		if ( is_wp_error( $res ) ) {
			\WP_CLI::error( $res->get_error_message() );
		}
		\WP_CLI::success( 'Test notification sent.' );
	}

	/**
	 * Deliver notifications that are waiting or due for a retry now.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm notify deliver
	 */
	public function deliver(): void {
		$n = $this->container->get( NotificationCenter::class )->deliver_due();
		\WP_CLI::success( sprintf( '%d deliveries attempted.', $n ) );
	}

	/**
	 * Mark all notifications as read.
	 *
	 * @subcommand mark-read
	 */
	public function mark_read(): void {
		$n = $this->container->get( NotificationRepository::class )->set_status( array(), 'read' );
		\WP_CLI::success( sprintf( '%d notifications marked as read.', $n ) );
	}
}
