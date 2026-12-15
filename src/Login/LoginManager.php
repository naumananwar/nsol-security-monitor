<?php
/**
 * Read models and administrator actions for the Login Security screen,
 * REST API and WP-CLI.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Login;

use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventRepository;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Login\TwoFactor\TwoFactorManager;
use NsolSecurityMonitor\Security\Cidr;
use NsolSecurityMonitor\Security\IpResolver;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class LoginManager {

	public function __construct(
		private AttemptRepository $attempts,
		private LockoutRepository $lockouts,
		private TwoFactorManager $twofa,
		private IpResolver $ip,
		private Settings $settings,
		private EventLogger $logger,
		private EventRepository $events
	) {}

	public function policy(): LoginPolicy {
		return LoginPolicy::from_settings( $this->settings );
	}

	/**
	 * @return array<string, mixed>
	 */
	public function overview(): array {
		$since  = time() - DAY_IN_SECONDS;
		$policy = $this->policy();
		$ip     = $this->ip->client_ip();
		$s      = $this->settings->section( 'login' );
		$admins = $this->privileged_users( 500 );
		$no2fa  = array_values( array_filter( $admins, fn( \WP_User $u ) => $u->has_cap( 'manage_options' ) && ! $this->twofa->is_enabled( $u->ID ) ) );
		return array(
			'safe_mode' => SafeMode::active(),
			'policy'    => array(
				'enabled'        => $policy->enabled,
				'max_attempts'   => $policy->max_attempts,
				'window'         => $policy->window,
				'lockout'        => $policy->lockout,
				'long_lockout'   => $policy->long_lockout,
				'user_threshold' => $policy->user_threshold,
				'allowlist'      => count( $policy->allowlist ),
				'xmlrpc'         => (string) ( $s['xmlrpc'] ?? 'default' ),
				'app_passwords'  => (string) ( $s['app_passwords'] ?? 'allow' ),
				'twofa_roles'    => $this->twofa->required_roles(),
				'alert_new'      => (string) ( $s['alert_new_login'] ?? 'privileged' ),
			),
			'you'       => array(
				'ip'          => $ip,
				'allowlisted' => $policy->is_allowlisted( $ip ),
				'locked'      => '' !== $ip && null !== $this->lockouts->active( LoginPolicy::ip_key( $ip ) ),
			),
			'last_24h'  => array_merge(
				$this->attempts->summary( $since ),
				$this->lockouts->summary( $since ),
				// From the activity log: attempt rows are cleared when an address logs in successfully.
				array( 'failed_events' => $this->events->count_type_since( EventTypes::AUTH_LOGIN_FAILED, gmdate( 'Y-m-d H:i:s', $since ) ) )
			),
			'active'    => $this->lockouts->count_active(),
			'admins'    => array(
				'total'    => count( array_filter( $admins, static fn( \WP_User $u ) => $u->has_cap( 'manage_options' ) ) ),
				'no_2fa'   => count( $no2fa ),
				'with_2fa' => count( array_filter( $admins, fn( \WP_User $u ) => $this->twofa->is_enabled( $u->ID ) ) ),
			),
			'targeted'  => array_map(
				static function ( $t ) {
					$u = get_userdata( $t['user_id'] );
					return array(
						'user_id'   => $t['user_id'],
						'login'     => $u ? $u->user_login : '#' . $t['user_id'],
						'failures'  => $t['failures'],
						'addresses' => $t['addresses'],
						'last'      => gmdate( 'c', $t['last'] ),
					);
				},
				$this->attempts->targeted_users( $since )
			),
			'checks'    => $this->checks( $admins ),
		);
	}

	/**
	 * Security notices about accounts and login settings.
	 *
	 * @param list<\WP_User> $privileged Privileged users.
	 * @return list<array{id: string, severity: string, title: string, detail: string, users: list<string>}>
	 */
	public function checks( array $privileged ): array {
		$out    = array();
		$admins = array_values( array_filter( $privileged, static fn( \WP_User $u ) => $u->has_cap( 'manage_options' ) ) );
		$policy = $this->policy();

		if ( SafeMode::active() ) {
			$out[] = self::check( 'safe_mode', 'high', __( 'Safe mode is on', 'nsol-security-monitor' ), __( 'NSOLSM_SAFE_MODE in wp-config.php turns off lockouts and two-factor authentication for everyone. Remove it once you have access again.', 'nsol-security-monitor' ) );
		}
		if ( ! $policy->enabled ) {
			$out[] = self::check( 'protection_off', 'high', __( 'Failed login limits are off', 'nsol-security-monitor' ), __( 'Passwords can be guessed without limit. Turn on "Limit failed login attempts" in the settings.', 'nsol-security-monitor' ) );
		}
		$no2fa = array_values( array_filter( $admins, fn( \WP_User $u ) => ! $this->twofa->is_enabled( $u->ID ) ) );
		if ( $no2fa ) {
			$out[] = self::check(
				'admins_without_2fa',
				in_array( 'administrator', $this->twofa->required_roles(), true ) ? 'medium' : 'high',
				__( 'Administrators without two-factor authentication', 'nsol-security-monitor' ),
				__( 'A stolen or guessed password is enough to take over these accounts. Ask them to set it up, or require it for the Administrator role.', 'nsol-security-monitor' ),
				array_map( static fn( \WP_User $u ) => $u->user_login, $no2fa )
			);
		}
		$named_admin = array_values( array_filter( $admins, static fn( \WP_User $u ) => in_array( strtolower( $u->user_login ), array( 'admin', 'administrator', 'root', 'webmaster' ), true ) ) );
		if ( $named_admin ) {
			$out[] = self::check(
				'guessable_username',
				'medium',
				__( 'Administrator with an easily guessed username', 'nsol-security-monitor' ),
				__( 'Attackers try these usernames first. Create a new administrator with a different username, log in with it, and delete this account (assigning its content to the new one).', 'nsol-security-monitor' ),
				array_map( static fn( \WP_User $u ) => $u->user_login, $named_admin )
			);
		}
		$stale = array();
		foreach ( $admins as $u ) {
			$last = (int) get_user_meta( $u->ID, LoginMonitor::META_LAST_LOGIN, true );
			$reg  = (int) strtotime( $u->user_registered . ' UTC' );
			if ( ( $last > 0 && $last < time() - 90 * DAY_IN_SECONDS ) || ( 0 === $last && $reg < time() - 90 * DAY_IN_SECONDS && $this->tracking_since() < time() - 90 * DAY_IN_SECONDS ) ) {
				$stale[] = $u->user_login;
			}
		}
		if ( $stale ) {
			$out[] = self::check( 'inactive_admins', 'low', __( 'Administrators who have not logged in for 90 days', 'nsol-security-monitor' ), __( 'Unused administrator accounts are an easy target. Remove the accounts or lower their role if they are no longer needed.', 'nsol-security-monitor' ), $stale );
		}
		$sessions = array();
		foreach ( $admins as $u ) {
			$count = count( \WP_Session_Tokens::get_instance( $u->ID )->get_all() );
			if ( $count > 5 ) {
				$sessions[] = sprintf( '%s (%d)', $u->user_login, $count );
			}
		}
		if ( $sessions ) {
			$out[] = self::check( 'many_sessions', 'low', __( 'Administrators logged in on many devices', 'nsol-security-monitor' ), __( 'Each login stays valid for up to two weeks ("Remember me") or until logout. Log these users out everywhere if some sessions are not theirs.', 'nsol-security-monitor' ), $sessions );
		}
		foreach ( $policy->allowlist as $range ) {
			if ( preg_match( '#/(\d+)$#', $range, $m ) && ( ( str_contains( $range, ':' ) && (int) $m[1] < 48 ) || ( ! str_contains( $range, ':' ) && (int) $m[1] < 16 ) ) ) {
				$out[] = self::check( 'broad_allowlist', 'medium', __( 'Very large range in the allow-list', 'nsol-security-monitor' ), __( 'Addresses in the allow-list are never locked out. A range this large lets many people guess passwords without limit.', 'nsol-security-monitor' ), array( $range ) );
				break;
			}
		}
		if ( 'default' === (string) $this->settings->get( 'login', 'xmlrpc', 'default' ) ) {
			$out[] = self::check( 'xmlrpc_open', 'info', __( 'XML-RPC logins are allowed', 'nsol-security-monitor' ), __( 'If no app or service on your site needs XML-RPC, refuse logins through it in the settings. Failed attempts through XML-RPC are limited like any other.', 'nsol-security-monitor' ) );
		}
		return $out;
	}

	/**
	 * @param list<string> $users Users.
	 * @return array{id: string, severity: string, title: string, detail: string, users: list<string>}
	 */
	private static function check( string $id, string $severity, string $title, string $detail, array $users = array() ): array {
		return array(
			'id'       => $id,
			'severity' => $severity,
			'title'    => $title,
			'detail'   => $detail,
			'users'    => $users,
		);
	}

	/**
	 * When last-login tracking started (plugin activation), so accounts are
	 * not called inactive before there was a chance to see them log in.
	 */
	private function tracking_since(): int {
		return (int) get_site_option( 'nsolsm_login_tracking_since', time() );
	}

	/**
	 * @return list<\WP_User>
	 */
	public function privileged_users( int $limit = 200 ): array {
		$users = get_users(
			array(
				'number'         => $limit,
				'capability__in' => array( 'manage_options', 'edit_users', 'activate_plugins', 'edit_others_posts', 'manage_woocommerce' ),
				'orderby'        => 'login',
				'blog_id'        => get_current_blog_id(),
			)
		);
		if ( is_multisite() ) {
			foreach ( get_super_admins() as $login ) {
				$u = get_user_by( 'login', $login );
				if ( $u && ! in_array( $u->ID, wp_list_pluck( $users, 'ID' ), true ) ) {
					$users[] = $u;
				}
			}
		}
		return array_values( $users );
	}

	/**
	 * Users for the account table: privileged users plus everyone with
	 * two-factor authentication on, or a search.
	 *
	 * @return array{items: list<array<string, mixed>>, total: int}
	 */
	public function users( string $search = '', int $page = 1, int $per_page = 50 ): array {
		$args = array(
			'number'  => $per_page,
			'paged'   => max( 1, $page ),
			'orderby' => 'login',
			'blog_id' => get_current_blog_id(),
		);
		if ( '' !== $search ) {
			$args['search']         = '*' . $search . '*';
			$args['search_columns'] = array( 'user_login', 'user_email', 'display_name' );
		} else {
			$args['meta_query'] = array( // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query -- Bounded, paginated admin list.
				'relation' => 'OR',
				array(
					'key'     => TwoFactorManager::META_SECRET,
					'compare' => 'EXISTS',
				),
				array(
					'key'     => $GLOBALS['wpdb']->get_blog_prefix() . 'capabilities',
					'value'   => '"(administrator|editor|shop_manager)"',
					'compare' => 'REGEXP',
				),
			);
		}
		$query = new \WP_User_Query( $args );
		$items = array();
		foreach ( (array) $query->get_results() as $u ) {
			if ( $u instanceof \WP_User ) {
				$items[] = $this->user_row( $u );
			}
		}
		return array(
			'items' => $items,
			'total' => (int) $query->get_total(),
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function user_row( \WP_User $u ): array {
		$status = $this->twofa->status( $u );
		$last   = (int) get_user_meta( $u->ID, LoginMonitor::META_LAST_LOGIN, true );
		return array(
			'id'          => $u->ID,
			'login'       => $u->user_login,
			'name'        => $u->display_name,
			'roles'       => array_values( array_map( 'translate_user_role', array_intersect_key( wp_roles()->get_names(), array_flip( (array) $u->roles ) ) ) ),
			'privileged'  => LoginMonitor::is_privileged( $u ),
			'twofa'       => $status['enabled'],
			'backup_left' => $status['backup_left'],
			'required'    => $status['required'],
			'overdue'     => $status['overdue'],
			'deadline'    => $status['deadline'] ? gmdate( 'c', (int) $status['deadline'] ) : null,
			'last_login'  => $last ? gmdate( 'c', $last ) : null,
			'sessions'    => count( \WP_Session_Tokens::get_instance( $u->ID )->get_all() ),
			'edit_url'    => get_edit_user_link( $u->ID ),
		);
	}

	/**
	 * @return array{active: list<array<string, mixed>>, history: list<array<string, mixed>>}
	 */
	public function lockouts( int $history_limit = 50 ): array {
		return array(
			'active'  => array_map( array( $this, 'lockout_row' ), $this->lockouts->list_active() ),
			'history' => array_map( array( $this, 'lockout_row' ), $this->lockouts->history( $history_limit ) ),
		);
	}

	/**
	 * @param array<string, mixed> $l Lockout.
	 * @return array<string, mixed>
	 */
	public function lockout_row( array $l ): array {
		$now    = time();
		$by     = $l['created_by'] ? get_userdata( (int) $l['created_by'] ) : false;
		$freed  = $l['released_by'] ? get_userdata( (int) $l['released_by'] ) : false;
		$status = $l['released_at'] > 0 ? 'released' : ( $l['expires_at'] > $now ? 'active' : 'expired' );
		return array(
			'id'          => $l['id'],
			'ip'          => (string) $l['ip_key'],
			'level'       => $l['level'],
			'reason'      => (string) $l['reason'],
			'attempts'    => $l['attempts'],
			'usernames'   => $l['usernames'],
			'blocked'     => $l['blocked'],
			'note'        => (string) $l['note'],
			'status'      => $status,
			'created_at'  => gmdate( 'c', $l['created_at'] ),
			'expires_at'  => gmdate( 'c', $l['expires_at'] ),
			'released_at' => $l['released_at'] ? gmdate( 'c', $l['released_at'] ) : null,
			'created_by'  => $by ? $by->user_login : '',
			'released_by' => $freed ? $freed->user_login : ( $l['released_at'] && ! $l['released_by'] ? 'WP-CLI' : '' ),
		);
	}

	/**
	 * @return list<array<string, mixed>>
	 */
	public function attempts_by_address( int $hours = 24 ): array {
		$policy = $this->policy();
		$out    = array();
		foreach ( $this->attempts->by_address( time() - $hours * HOUR_IN_SECONDS ) as $row ) {
			$lock  = $this->lockouts->active( $row['ip_key'] );
			$users = array();
			foreach ( array_slice( $row['known_users'], 0, 5 ) as $id ) {
				$u = get_userdata( $id );
				if ( $u ) {
					$users[] = $u->user_login;
				}
			}
			$out[] = array(
				'ip'          => $row['ip_key'],
				'failures'    => $row['failures'],
				'usernames'   => $row['usernames'],
				'known_users' => $users,
				'kinds'       => $row['kinds'],
				'first'       => gmdate( 'c', $row['first'] ),
				'last'        => gmdate( 'c', $row['last'] ),
				'locked'      => null !== $lock,
				'allowlisted' => ! str_contains( $row['ip_key'], '/' ) && $policy->is_allowlisted( $row['ip_key'] ),
			);
		}
		return $out;
	}

	/**
	 * Block an address manually.
	 *
	 * @return array<string, mixed>|\WP_Error The lockout.
	 */
	public function block( string $ip, int $minutes, string $note, int $user_id ) {
		$ip = trim( $ip );
		if ( ! Cidr::is_ip( $ip ) ) {
			return new \WP_Error( 'nsolsm_invalid_ip', __( 'Enter a single valid IPv4 or IPv6 address.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		$key = LoginPolicy::ip_key( $ip );
		// Over WP-CLI there is no browser session to protect (and WP-CLI can release the block).
		$mine = ( defined( 'WP_CLI' ) && WP_CLI ) ? '' : LoginPolicy::ip_key( $this->ip->client_ip() );
		if ( '' !== $mine && $key === $mine ) {
			return new \WP_Error( 'nsolsm_own_ip', __( 'This is your own address (or your IPv6 network). Blocking it would lock you out.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		if ( $this->policy()->is_allowlisted( $ip ) ) {
			return new \WP_Error( 'nsolsm_allowlisted', __( 'This address is in the allow-list. Remove it from the allow-list first.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		if ( $this->lockouts->active( $key ) ) {
			return new \WP_Error( 'nsolsm_already_locked', __( 'This address is already locked out.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		$minutes = max( 5, min( 30 * 24 * 60, $minutes ) );
		$now     = time();
		$id      = $this->lockouts->insert(
			array(
				'ip_key'     => $key,
				'level'      => 1,
				'reason'     => 'manual',
				'note'       => mb_substr( sanitize_text_field( $note ), 0, 191 ),
				'created_by' => $user_id,
				'created_at' => $now,
				'expires_at' => $now + $minutes * MINUTE_IN_SECONDS,
			)
		);
		$this->logger->log(
			EventTypes::AUTH_IP_BLOCKED,
			array(
				'user_id'     => $user_id,
				'severity'    => EventTypes::SEVERITY_WARNING,
				'object_type' => 'lockout',
				'object_id'   => (string) $id,
				/* translators: 1: address, 2: duration */
				'message'     => sprintf( __( 'Address %1$s blocked from logging in for %2$s.', 'nsol-security-monitor' ), $key, human_time_diff( $now, $now + $minutes * MINUTE_IN_SECONDS ) ),
				'meta'        => array(
					'ip'      => $key,
					'minutes' => $minutes,
				),
			)
		);
		$row = $this->lockouts->get( $id );
		return $row ? $this->lockout_row( $row ) : new \WP_Error( 'nsolsm_db', __( 'The block could not be saved.', 'nsol-security-monitor' ), array( 'status' => 500 ) );
	}

	/**
	 * @return true|\WP_Error
	 */
	public function release( int $id, int $user_id ) {
		$row = $this->lockouts->get( $id );
		if ( ! $row || ! $this->lockouts->release( $id, $user_id ) ) {
			return new \WP_Error( 'nsolsm_not_active', __( 'This lockout is not active.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		// Attempts are kept for the statistics; failures before the release no longer count (see LockoutRepository::last_end).
		$this->logger->log(
			EventTypes::AUTH_LOCKOUT_RELEASED,
			array(
				'user_id'     => $user_id,
				'object_type' => 'lockout',
				'object_id'   => (string) $id,
				/* translators: %s: address */
				'message'     => sprintf( __( 'Lockout of %s released.', 'nsol-security-monitor' ), (string) $row['ip_key'] ),
				'meta'        => array( 'ip' => (string) $row['ip_key'] ),
			)
		);
		return true;
	}

	/**
	 * Release the lockout of one address (WP-CLI).
	 */
	public function release_ip( string $ip, int $user_id ): bool {
		$key = Cidr::is_ip( $ip ) ? LoginPolicy::ip_key( $ip ) : $ip;
		$row = $this->lockouts->active( $key );
		return $row && true === $this->release( (int) $row['id'], $user_id );
	}

	public function release_all( int $user_id ): int {
		$count = $this->lockouts->release_all( $user_id );
		if ( $count > 0 ) {
			$this->logger->log(
				EventTypes::AUTH_LOCKOUT_RELEASED,
				array(
					'user_id' => $user_id,
					/* translators: %d: number of lockouts */
					'message' => sprintf( __( 'All %d active lockouts released.', 'nsol-security-monitor' ), $count ),
					'meta'    => array( 'count' => $count ),
				)
			);
		}
		return $count;
	}

	/**
	 * Log a user out of every device.
	 */
	public function destroy_sessions( \WP_User $user, int $actor_id ): int {
		$tokens = \WP_Session_Tokens::get_instance( $user->ID );
		$count  = count( $tokens->get_all() );
		$tokens->destroy_all();
		$this->logger->log(
			EventTypes::AUTH_SESSIONS_ENDED,
			array(
				'user_id'     => $actor_id,
				'severity'    => EventTypes::SEVERITY_WARNING,
				'object_type' => 'user',
				'object_id'   => (string) $user->ID,
				/* translators: 1: username, 2: number of sessions */
				'message'     => sprintf( __( '%1$s was logged out everywhere (%2$d sessions ended).', 'nsol-security-monitor' ), $user->user_login, $count ),
				'meta'        => array( 'sessions' => $count ),
			)
		);
		return $count;
	}

	public function purge(): void {
		$this->attempts->purge();
		$this->lockouts->purge();
	}
}
