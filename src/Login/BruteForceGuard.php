<?php
/**
 * Brute-force protection for every WordPress authentication path.
 *
 * - Failed attempts are recorded per address (IPv6 per /64) and per
 *   username fingerprint.
 * - Too many failures from one address lock that address out for a while;
 *   repeated lockouts within 24 hours last longer.
 * - Usernames are never locked. Attempts on a username that keeps failing
 *   from many addresses are slowed down instead (a short, growing wait
 *   between attempts), so an attacker cannot lock the real owner out.
 * - Allow-listed addresses are never restricted, and NSOLSM_SAFE_MODE
 *   turns all restrictions off.
 *
 * Covered: wp-login.php, any form using wp_signon()/wp_authenticate()
 * (WooCommerce and most themes), XML-RPC and application passwords.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Login;

use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Security\IpResolver;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class BruteForceGuard {

	public const ERROR_LOCKED    = 'nsolsm_locked';
	public const ERROR_THROTTLED = 'nsolsm_throttled';

	private ?LoginPolicy $policy = null;

	public function __construct(
		private AttemptRepository $attempts,
		private LockoutRepository $lockouts,
		private IpResolver $ip,
		private Settings $settings,
		private EventLogger $logger
	) {}

	public function register(): void {
		$s = $this->settings->section( 'login' );

		if ( ! empty( $s['generic_errors'] ) ) {
			add_filter( 'authenticate', array( $this, 'generic_errors' ), 98, 3 );
		}

		// XML-RPC and application password policies apply even in safe mode.
		if ( 'block_auth' === ( $s['xmlrpc'] ?? '' ) || 'disable' === ( $s['xmlrpc'] ?? '' ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'authenticate', array( $this, 'refuse_xmlrpc' ), 97 );
		}
		if ( 'disable' === ( $s['xmlrpc'] ?? '' ) ) {
			add_filter( 'xmlrpc_methods', '__return_empty_array' );
			add_filter( 'wp_headers', array( $this, 'remove_pingback_header' ) );
		}
		if ( 'disable' === ( $s['app_passwords'] ?? '' ) ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false' );
		}

		if ( SafeMode::active() ) {
			return;
		}
		// Lockouts (including manual blocks) are always enforced; failures are
		// counted, and addresses locked automatically, only with protection on.
		add_filter( 'authenticate', array( $this, 'enforce' ), 99, 3 );
		add_action( 'wp_login_failed', array( $this, 'on_failed' ), 5, 2 );
		add_action( 'wp_login', array( $this, 'on_success' ), 5, 2 );
		add_action( 'wp_authenticate_application_password_errors', array( $this, 'enforce_app_password' ), 10, 2 );
		add_action( 'application_password_failed_authentication', array( $this, 'on_app_password_failed' ) );
	}

	public function policy(): LoginPolicy {
		if ( null === $this->policy ) {
			$this->policy = LoginPolicy::from_settings( $this->settings );
		}
		return $this->policy;
	}

	/**
	 * Replace "unknown username" / "wrong password" messages with one message.
	 *
	 * @param \WP_User|\WP_Error|null $user     Result so far.
	 * @param string                  $username Username.
	 * @param string                  $password Password.
	 * @return \WP_User|\WP_Error|null
	 */
	public function generic_errors( $user, $username = '', $password = '' ) {
		if ( ! $user instanceof \WP_Error ) {
			return $user;
		}
		$code = (string) $user->get_error_code();
		if ( ! in_array( $code, array( 'invalid_username', 'invalid_email', 'incorrect_password' ), true ) ) {
			return $user;
		}
		return new \WP_Error(
			$code,
			sprintf(
				/* translators: %s: lost password URL */
				__( '<strong>Error:</strong> The username or password you entered is incorrect. <a href="%s">Lost your password?</a>', 'nsol-security-monitor' ),
				esc_url( wp_lostpassword_url() )
			)
		);
	}

	/**
	 * @param \WP_User|\WP_Error|null $user Result so far.
	 * @return \WP_User|\WP_Error|null
	 */
	public function refuse_xmlrpc( $user ) {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && null !== $user ) {
			return new \WP_Error( 'nsolsm_xmlrpc_disabled', __( 'Logging in through XML-RPC is turned off on this site.', 'nsol-security-monitor' ) );
		}
		return $user;
	}

	/**
	 * @param array<string, string> $headers Headers.
	 * @return array<string, string>
	 */
	public function remove_pingback_header( array $headers ): array {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	/**
	 * Refuse authentication from locked-out addresses and slow down attacks
	 * on one username. Runs after WordPress checked the password, so the
	 * result does not reveal whether the password was right.
	 *
	 * @param \WP_User|\WP_Error|null $user     Result so far.
	 * @param string                  $username Username.
	 * @param string                  $password Password.
	 * @return \WP_User|\WP_Error|null
	 */
	public function enforce( $user, $username = '', $password = '' ) {
		if ( null === $user || ( '' === (string) $username && ! $user instanceof \WP_User ) ) {
			// Nothing was submitted (e.g. a plain visit to the login page).
			return $user;
		}
		$block = $this->check( (string) $username );
		return $block ?? $user;
	}

	/**
	 * The restriction that applies to an attempt right now, if any.
	 */
	public function check( string $username = '' ): ?\WP_Error {
		$ip     = $this->ip->client_ip();
		$key    = LoginPolicy::ip_key( $ip );
		$policy = $this->policy();
		if ( '' === $key || $policy->is_allowlisted( $ip ) ) {
			return null;
		}
		$lock = $this->lockouts->active( $key );
		if ( $lock ) {
			return new \WP_Error(
				self::ERROR_LOCKED,
				sprintf(
					'manual' === $lock['reason']
						/* translators: %s: time until the restriction ends, e.g. "15 mins" */
						? __( '<strong>Error:</strong> Logging in from your network has been blocked by the site administrator. The block ends in %s.', 'nsol-security-monitor' )
						/* translators: %s: time until the restriction ends, e.g. "15 mins" */
						: __( '<strong>Error:</strong> Too many failed login attempts from your network. Please try again in %s.', 'nsol-security-monitor' ),
					human_time_diff( time(), (int) $lock['expires_at'] )
				),
				array( 'lockout_id' => (int) $lock['id'] )
			);
		}
		if ( '' !== $username && $policy->enabled ) {
			$hash     = AttemptRepository::user_hash( $username );
			$failures = $this->attempts->user_failures( $hash, time() - $policy->window );
			$delay    = $policy->user_delay( $failures['count'] );
			$wait     = $failures['last'] + $delay - time();
			if ( $delay > 0 && $wait > 0 ) {
				return new \WP_Error(
					self::ERROR_THROTTLED,
					sprintf(
						/* translators: %d: seconds */
						_n( '<strong>Error:</strong> There were many failed attempts to log in to this account. Please wait %d second and try again.', '<strong>Error:</strong> There were many failed attempts to log in to this account. Please wait %d seconds and try again.', $wait, 'nsol-security-monitor' ),
						$wait
					)
				);
			}
		}
		return null;
	}

	/**
	 * @param string         $username Username.
	 * @param \WP_Error|null $error    Error.
	 */
	public function on_failed( $username, $error = null ): void {
		$code = $error instanceof \WP_Error ? (string) $error->get_error_code() : '';
		if ( self::ERROR_LOCKED === $code ) {
			$data = $error instanceof \WP_Error ? $error->get_error_data() : null;
			if ( is_array( $data ) && ! empty( $data['lockout_id'] ) ) {
				$this->lockouts->add_blocked( (int) $data['lockout_id'] );
			}
			return;
		}
		// Refused before the password was checked, or with a correct password (two-factor account on XML-RPC/REST): not a guess.
		if ( in_array( $code, array( self::ERROR_THROTTLED, 'nsolsm_xmlrpc_disabled', 'nsolsm_2fa_required' ), true ) ) {
			return;
		}
		$user = get_user_by( 'login', (string) $username );
		if ( ! $user && is_email( (string) $username ) ) {
			$user = get_user_by( 'email', (string) $username );
		}
		$this->record_failure( (string) $username, $user ? (int) $user->ID : 0, self::request_kind() );
	}

	/**
	 * Record a failed attempt and lock the address out when the limit is reached.
	 */
	public function record_failure( string $username, int $user_id, string $kind ): void {
		$ip     = $this->ip->client_ip();
		$key    = LoginPolicy::ip_key( $ip );
		$policy = $this->policy();
		if ( ! $policy->enabled || '' === $key || $policy->is_allowlisted( $ip ) ) {
			return;
		}
		$now = time();
		$this->attempts->add( $key, AttemptRepository::user_hash( $username ), $user_id, $kind, $now );
		if ( wp_rand( 1, 50 ) === 1 ) {
			$this->attempts->purge();
		}

		$since = max( $now - $policy->window, $this->lockouts->last_end( $key ) );
		$count = $this->attempts->count_ip( $key, $since );
		if ( $count < $policy->max_attempts || $this->lockouts->active( $key ) ) {
			return;
		}
		$this->lock( $key, $count, $this->attempts->distinct_users_ip( $key, $since ) );
	}

	private function lock( string $key, int $attempts, int $usernames ): void {
		$policy = $this->policy();
		$now    = time();
		$level  = LoginPolicy::level_for( $this->lockouts->count_recent( $key, $now - LoginPolicy::ESCALATION_WINDOW ) );
		$length = $policy->duration( $level );
		$id     = $this->lockouts->insert(
			array(
				'ip_key'     => $key,
				'level'      => $level,
				'reason'     => 'brute_force',
				'attempts'   => $attempts,
				'usernames'  => $usernames,
				'created_at' => $now,
				'expires_at' => $now + $length,
			)
		);
		$this->logger->log(
			EventTypes::AUTH_LOCKOUT,
			array(
				'user_id'     => 0,
				'severity'    => $level >= 3 ? EventTypes::SEVERITY_HIGH : EventTypes::SEVERITY_WARNING,
				'result'      => 'blocked',
				'object_type' => 'lockout',
				'object_id'   => (string) $id,
				'message'     => $level >= 3
					/* translators: 1: number of failures, 2: duration */
					? sprintf( __( 'Repeated attack: address locked out again after %1$d failed logins, for %2$s.', 'nsol-security-monitor' ), $attempts, human_time_diff( $now, $now + $length ) )
					/* translators: 1: number of failures, 2: duration */
					: sprintf( __( 'Address locked out after %1$d failed logins, for %2$s.', 'nsol-security-monitor' ), $attempts, human_time_diff( $now, $now + $length ) ),
				'meta'        => array(
					'level'     => $level,
					'attempts'  => $attempts,
					'usernames' => $usernames,
					'minutes'   => (int) round( $length / 60 ),
				),
			)
		);
	}

	/**
	 * After a successful login: flag it if the account had many recent
	 * failures, then forget the address's failures.
	 *
	 * @param string   $login Username.
	 * @param \WP_User $user  User.
	 */
	public function on_success( $login, $user ): void {
		if ( ! $user instanceof \WP_User ) {
			return;
		}
		$policy   = $this->policy();
		$failures = $this->attempts->user_failures( AttemptRepository::user_hash( $user->user_login ), time() - HOUR_IN_SECONDS );
		if ( is_email( $user->user_email ) ) {
			$by_email           = $this->attempts->user_failures( AttemptRepository::user_hash( $user->user_email ), time() - HOUR_IN_SECONDS );
			$failures['count'] += $by_email['count'];
		}
		if ( $failures['count'] >= $policy->max_attempts ) {
			$this->logger->log(
				EventTypes::AUTH_AFTER_FAILURES,
				array(
					'user_id'     => $user->ID,
					'severity'    => EventTypes::SEVERITY_HIGH,
					'object_type' => 'user',
					'object_id'   => (string) $user->ID,
					/* translators: 1: username, 2: number of failures */
					'message'     => sprintf( __( '%1$s logged in after %2$d failed attempts on this account in the last hour. If this was not the account owner, the password may have been guessed.', 'nsol-security-monitor' ), $user->user_login, $failures['count'] ),
					'meta'        => array( 'failures' => $failures['count'] ),
				)
			);
		}
		$key = LoginPolicy::ip_key( $this->ip->client_ip() );
		if ( '' !== $key ) {
			$this->attempts->clear_ip( $key );
		}
	}

	/**
	 * Application passwords: refuse locked-out addresses even with a valid password.
	 *
	 * @param \WP_Error $error Error collector.
	 * @param \WP_User  $user  User.
	 */
	public function enforce_app_password( $error, $user ): void {
		if ( ! $error instanceof \WP_Error ) {
			return;
		}
		$block = $this->check( $user instanceof \WP_User ? $user->user_login : '' );
		if ( $block ) {
			$error->add( $block->get_error_code(), wp_strip_all_tags( $block->get_error_message() ) );
		}
	}

	/**
	 * @param \WP_Error $error Error.
	 */
	public function on_app_password_failed( $error ): void {
		$code = $error instanceof \WP_Error ? (string) $error->get_error_code() : '';
		if ( in_array( $code, array( self::ERROR_LOCKED, self::ERROR_THROTTLED ), true ) ) {
			return;
		}
		$login = isset( $_SERVER['PHP_AUTH_USER'] ) && is_string( $_SERVER['PHP_AUTH_USER'] ) ? sanitize_user( wp_unslash( $_SERVER['PHP_AUTH_USER'] ) ) : '';
		$user  = '' !== $login ? get_user_by( 'login', $login ) : false;
		$this->record_failure( $login, $user ? (int) $user->ID : 0, 'app_password' );
	}

	private static function request_kind(): string {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return 'xmlrpc';
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return 'rest';
		}
		return 'password';
	}
}
