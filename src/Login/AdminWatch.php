<?php
/**
 * Detects administrator accounts that appear or disappear without going
 * through WordPress (for example inserted directly into the database by
 * malware).
 *
 * The list of administrators is remembered and refreshed after every user
 * change WordPress reports. A periodic comparison (at most every ten minutes
 * while administrators use the dashboard, and daily by cron) reports any
 * difference nobody explained.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Login;

use NsolSecurityMonitor\Core\Plugin;
use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;

defined( 'ABSPATH' ) || exit;

final class AdminWatch {

	public const OPTION = 'nsolsm_admin_snapshot';

	private const THROTTLE = 'nsolsm_admin_watch';

	private bool $dirty = false;

	public function __construct( private EventLogger $logger ) {}

	public function register(): void {
		foreach ( array( 'set_user_role', 'add_user_role', 'remove_user_role', 'user_register', 'deleted_user', 'granted_super_admin', 'revoked_super_admin', 'remove_user_from_blog', 'add_user_to_blog' ) as $hook ) {
			add_action( $hook, array( $this, 'mark_dirty' ) );
		}
		add_action( 'shutdown', array( $this, 'refresh_if_dirty' ) );
		add_action( 'admin_init', array( $this, 'maybe_check' ) );
		add_action( Plugin::CRON_DAILY, array( $this, 'scheduled_check' ) );
	}

	public function scheduled_check(): void {
		$this->check();
	}

	public function mark_dirty(): void {
		$this->dirty = true;
	}

	public function refresh_if_dirty(): void {
		if ( $this->dirty ) {
			$this->save( self::current() );
			$this->dirty = false;
		}
	}

	public function maybe_check(): void {
		if ( get_site_transient( self::THROTTLE ) ) {
			return;
		}
		set_site_transient( self::THROTTLE, 1, 10 * MINUTE_IN_SECONDS );
		$this->check();
	}

	/**
	 * @return array{added: list<int>, removed: list<int>}
	 */
	public function check(): array {
		if ( $this->dirty ) {
			// A change is in progress in this request; it will be saved at shutdown.
			return array(
				'added'   => array(),
				'removed' => array(),
			);
		}
		$current = self::current();
		$stored  = get_site_option( self::OPTION, null );
		if ( ! is_array( $stored ) || ! isset( $stored['ids'] ) ) {
			$this->save( $current );
			return array(
				'added'   => array(),
				'removed' => array(),
			);
		}
		$before  = array_map( 'intval', (array) $stored['ids'] );
		$added   = array_values( array_diff( $current, $before ) );
		$removed = array_values( array_diff( $before, $current ) );
		foreach ( $added as $id ) {
			$user = get_userdata( $id );
			$this->logger->log(
				EventTypes::USER_ADMIN_UNEXPLAINED,
				array(
					'user_id'     => 0,
					'severity'    => EventTypes::SEVERITY_CRITICAL,
					'object_type' => 'user',
					'object_id'   => (string) $id,
					/* translators: %s: username */
					'message'     => sprintf( __( '%s became an administrator without any WordPress user action that NSOL Security Monitor saw. This happens when accounts are changed directly in the database (a common malware technique) or while NSOL Security Monitor was inactive. Check who created this account.', 'nsol-security-monitor' ), $user ? $user->user_login : '#' . $id ),
					'meta'        => array(
						'change'     => 'added',
						'registered' => $user ? $user->user_registered : '',
					),
				)
			);
		}
		foreach ( $removed as $id ) {
			$user = get_userdata( $id );
			$this->logger->log(
				EventTypes::USER_ADMIN_UNEXPLAINED,
				array(
					'user_id'     => 0,
					'severity'    => EventTypes::SEVERITY_WARNING,
					'object_type' => 'user',
					'object_id'   => (string) $id,
					/* translators: %s: username or user id */
					'message'     => sprintf( __( '%s is no longer an administrator, and NSOL Security Monitor did not see this happen through WordPress.', 'nsol-security-monitor' ), $user ? $user->user_login : '#' . $id ),
					'meta'        => array( 'change' => 'removed' ),
				)
			);
		}
		if ( $added || $removed ) {
			$this->save( $current );
		}
		return array(
			'added'   => $added,
			'removed' => $removed,
		);
	}

	/**
	 * Administrator user ids (super admins on multisite).
	 *
	 * @return list<int>
	 */
	public static function current(): array {
		if ( is_multisite() ) {
			$ids = array();
			foreach ( get_super_admins() as $login ) {
				$user = get_user_by( 'login', $login );
				if ( $user ) {
					$ids[] = (int) $user->ID;
				}
			}
		} else {
			$ids = array_map(
				'intval',
				get_users(
					array(
						'role'   => 'administrator',
						'fields' => 'ID',
					)
				)
			);
		}
		sort( $ids );
		return array_values( array_unique( $ids ) );
	}

	/**
	 * @param list<int> $ids Ids.
	 */
	private function save( array $ids ): void {
		update_site_option(
			self::OPTION,
			array(
				'ids' => $ids,
				'at'  => time(),
			)
		);
	}
}
