<?php
/**
 * Suspicious login detection and alerts.
 *
 * - Remembers the networks (IPv4 /16, IPv6 /32) and browser/OS combinations
 *   each account has logged in from, as keyed fingerprints, and reports a
 *   login from a new one. The account owner can be emailed.
 * - Records the last login time per user (used by the account checks).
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

final class LoginMonitor {

	public const META_LAST_LOGIN = 'nsolsm_last_login';
	public const META_KNOWN      = 'nsolsm_known_logins';

	private const MAX_NETWORKS = 20;
	private const MAX_DEVICES  = 10;

	/** @var list<array{user: \WP_User, network: bool, device: bool, ip: string, agent: string}> */
	private array $pending_mail = array();

	public function __construct( private IpResolver $ip, private Settings $settings, private EventLogger $logger ) {}

	public function register(): void {
		add_action( 'wp_login', array( $this, 'on_login' ), 20, 2 );
		add_action( 'shutdown', array( $this, 'send_mail' ) );
	}

	/**
	 * @param string   $login Username.
	 * @param \WP_User $user  User.
	 */
	public function on_login( $login, $user ): void {
		if ( ! $user instanceof \WP_User ) {
			return;
		}
		update_user_meta( $user->ID, self::META_LAST_LOGIN, time() );

		$ip     = $this->ip->client_ip();
		$agent  = self::user_agent();
		$device = self::device_label( $agent );
		$net    = self::network( $ip );
		$known  = self::known( $user->ID );
		$first  = ! $known['networks'] && ! $known['devices'];

		$net_hash = '' !== $net ? self::fingerprint( 'net|' . $net ) : '';
		// Fingerprint the untranslated browser and OS so a language change does not look like a new device.
		$dev_hash = self::fingerprint( 'dev|' . implode( '|', self::device_parts( $agent ) ) );
		$new_net  = '' !== $net_hash && ! in_array( $net_hash, $known['networks'], true );
		$new_dev  = ! in_array( $dev_hash, $known['devices'], true );

		$known['networks'] = self::remember( $known['networks'], $net_hash, self::MAX_NETWORKS );
		$known['devices']  = self::remember( $known['devices'], $dev_hash, self::MAX_DEVICES );
		update_user_meta( $user->ID, self::META_KNOWN, $known );

		if ( $first || ( ! $new_net && ! $new_dev ) ) {
			return;
		}
		$privileged = self::is_privileged( $user );
		$what       = $new_net && $new_dev
			? __( 'a new network and a new browser', 'nsol-security-monitor' )
			: ( $new_net ? __( 'a new network', 'nsol-security-monitor' ) : __( 'a new browser or device', 'nsol-security-monitor' ) );
		$this->logger->log(
			EventTypes::AUTH_NEW_DEVICE,
			array(
				'user_id'     => $user->ID,
				'severity'    => $privileged ? EventTypes::SEVERITY_WARNING : EventTypes::SEVERITY_INFO,
				'object_type' => 'user',
				'object_id'   => (string) $user->ID,
				/* translators: 1: username, 2: "a new network" etc., 3: browser and OS */
				'message'     => sprintf( __( '%1$s logged in from %2$s (%3$s).', 'nsol-security-monitor' ), $user->user_login, $what, $device ),
				'meta'        => array(
					'new_network' => $new_net,
					'new_device'  => $new_dev,
					'device'      => $device,
				),
			)
		);

		$mode = (string) $this->settings->get( 'login', 'alert_new_login', 'privileged' );
		if ( 'all' === $mode || ( 'privileged' === $mode && $privileged ) ) {
			$this->pending_mail[] = array(
				'user'    => $user,
				'network' => $new_net,
				'device'  => $new_dev,
				'ip'      => $ip,
				'agent'   => $device,
			);
		}
	}

	/**
	 * Emails are sent at the end of the request so they never slow down the login.
	 */
	public function send_mail(): void {
		if ( ! $this->pending_mail ) {
			return;
		}
		$show_ip = 'none' !== (string) $this->settings->get( 'logging', 'ip_storage', 'full' );
		foreach ( $this->pending_mail as $item ) {
			$user = $item['user'];
			if ( ! is_email( $user->user_email ) ) {
				continue;
			}
			$site  = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
			$lines = array(
				/* translators: %s: display name */
				sprintf( __( 'Hello %s,', 'nsol-security-monitor' ), $user->display_name ),
				'',
				/* translators: 1: site name, 2: site URL */
				sprintf( __( 'Your account on %1$s (%2$s) was just used to log in from a network or browser it has not been used from before.', 'nsol-security-monitor' ), $site, home_url() ),
				'',
				/* translators: %s: username */
				sprintf( __( 'Account: %s', 'nsol-security-monitor' ), $user->user_login ),
				/* translators: %s: date and time */
				sprintf( __( 'Time: %s', 'nsol-security-monitor' ), wp_date( (string) get_option( 'date_format' ) . ' ' . (string) get_option( 'time_format' ) ) ),
				/* translators: %s: browser and operating system */
				sprintf( __( 'Browser: %s', 'nsol-security-monitor' ), $item['agent'] ),
			);
			if ( $show_ip && '' !== $item['ip'] ) {
				/* translators: %s: IP address */
				$lines[] = sprintf( __( 'IP address: %s', 'nsol-security-monitor' ), $item['ip'] );
			}
			$lines[] = '';
			$lines[] = __( 'If this was you, you can ignore this email.', 'nsol-security-monitor' );
			/* translators: %s: password reset URL */
			$lines[] = sprintf( __( 'If it was not you, reset your password now at %s and tell the site administrator.', 'nsol-security-monitor' ), wp_lostpassword_url() );
			wp_mail(
				$user->user_email,
				/* translators: %s: site name */
				sprintf( __( '[%s] New login to your account', 'nsol-security-monitor' ), $site ),
				implode( "\n", $lines )
			);
		}
		$this->pending_mail = array();
	}

	/**
	 * @return array{networks: list<string>, devices: list<string>}
	 */
	private static function known( int $user_id ): array {
		$raw = get_user_meta( $user_id, self::META_KNOWN, true );
		$raw = is_array( $raw ) ? $raw : array();
		return array(
			'networks' => array_values( array_filter( (array) ( $raw['networks'] ?? array() ), 'is_string' ) ),
			'devices'  => array_values( array_filter( (array) ( $raw['devices'] ?? array() ), 'is_string' ) ),
		);
	}

	/**
	 * Move a fingerprint to the front of the list, keeping at most $max.
	 *
	 * @param list<string> $items Known fingerprints.
	 * @return list<string>
	 */
	public static function remember( array $items, string $hash, int $max ): array {
		if ( '' === $hash ) {
			return $items;
		}
		$items = array_values( array_diff( $items, array( $hash ) ) );
		array_unshift( $items, $hash );
		return array_slice( $items, 0, $max );
	}

	private static function fingerprint( string $value ): string {
		$key = function_exists( 'wp_salt' ) ? wp_salt( 'auth' ) : 'nsolsm';
		return substr( hash_hmac( 'sha256', $value, $key ), 0, 16 );
	}

	/**
	 * Coarse network of an address: IPv4 /16, IPv6 /32.
	 */
	public static function network( string $ip ): string {
		$packed = '' !== $ip ? @inet_pton( $ip ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Invalid input returns false.
		if ( false === $packed ) {
			return '';
		}
		if ( 4 === strlen( $packed ) ) {
			return ord( $packed[0] ) . '.' . ord( $packed[1] ) . '.0.0/16';
		}
		return bin2hex( substr( $packed, 0, 4 ) ) . '::/32';
	}

	/**
	 * "Firefox on Windows" style label from a user agent.
	 */
	public static function device_label( string $agent ): string {
		[ $browser, $os ] = self::device_parts( $agent );
		/* translators: 1: browser, 2: operating system */
		return '' !== $os ? sprintf( __( '%1$s on %2$s', 'nsol-security-monitor' ), $browser, $os ) : $browser;
	}

	/**
	 * Browser and operating system names (untranslated product names).
	 *
	 * @return array{0: string, 1: string}
	 */
	public static function device_parts( string $agent ): array {
		$browser = 'Unknown browser';
		foreach (
			array(
				'Edg/'            => 'Edge',
				'OPR/'            => 'Opera',
				'Firefox/'        => 'Firefox',
				'SamsungBrowser/' => 'Samsung Internet',
				'Chrome/'         => 'Chrome',
				'CriOS/'          => 'Chrome',
				'FxiOS/'          => 'Firefox',
				'Safari/'         => 'Safari',
				'WordPress'       => 'WordPress app',
				'curl/'           => 'curl',
				'python'          => 'Python script',
			) as $needle => $name
		) {
			if ( false !== stripos( $agent, $needle ) ) {
				$browser = $name;
				break;
			}
		}
		$os = '';
		foreach (
			array(
				'Windows'   => 'Windows',
				'iPhone'    => 'iOS',
				'iPad'      => 'iPadOS',
				'Android'   => 'Android',
				'Mac OS X'  => 'macOS',
				'Macintosh' => 'macOS',
				'CrOS'      => 'ChromeOS',
				'Linux'     => 'Linux',
			) as $needle => $name
		) {
			if ( false !== stripos( $agent, $needle ) ) {
				$os = $name;
				break;
			}
		}
		return array( $browser, $os );
	}

	public static function is_privileged( \WP_User $user ): bool {
		foreach ( array( 'manage_options', 'edit_users', 'activate_plugins', 'edit_others_posts', 'manage_woocommerce' ) as $cap ) {
			if ( $user->has_cap( $cap ) ) {
				return true;
			}
		}
		return is_multisite() && is_super_admin( $user->ID );
	}

	private static function user_agent(): string {
		return isset( $_SERVER['HTTP_USER_AGENT'] ) && is_string( $_SERVER['HTTP_USER_AGENT'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 512 ) : '';
	}
}
