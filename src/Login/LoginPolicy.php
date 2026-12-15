<?php
/**
 * Brute-force policy: thresholds, lockout durations and address keys.
 *
 * Pure logic with no WordPress calls apart from reading settings in
 * from_settings(), so it can be unit tested.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Login;

use NsolSecurityMonitor\Security\Cidr;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class LoginPolicy {

	/** Longest delay between attempts on one username, in seconds. */
	public const MAX_USER_DELAY = 60;

	/** Lockouts of the same address within this period escalate. */
	public const ESCALATION_WINDOW = 86400;

	/**
	 * @param list<string> $allowlist IPs and CIDR ranges that are never restricted.
	 */
	public function __construct(
		public readonly bool $enabled = true,
		public readonly int $max_attempts = 5,
		public readonly int $window = 900,
		public readonly int $lockout = 900,
		public readonly int $long_lockout = 86400,
		public readonly int $user_threshold = 5,
		public readonly array $allowlist = array()
	) {}

	public static function from_settings( Settings $settings ): self {
		$s = $settings->section( 'login' );
		return new self(
			(bool) ( $s['protection'] ?? true ),
			max( 2, (int) ( $s['max_attempts'] ?? 5 ) ),
			max( 1, (int) ( $s['window_minutes'] ?? 15 ) ) * 60,
			max( 1, (int) ( $s['lockout_minutes'] ?? 15 ) ) * 60,
			max( 1, (int) ( $s['long_lockout_hours'] ?? 24 ) ) * 3600,
			max( 2, (int) ( $s['username_threshold'] ?? 5 ) ),
			array_values( array_filter( (array) ( $s['allowlist'] ?? array() ), 'is_string' ) )
		);
	}

	/**
	 * Key under which attempts and lockouts of an address are grouped:
	 * the address for IPv4, the /64 network for IPv6.
	 */
	public static function ip_key( string $ip ): string {
		if ( ! Cidr::is_ip( $ip ) ) {
			return '';
		}
		if ( ! str_contains( $ip, ':' ) ) {
			return $ip;
		}
		$packed = inet_pton( $ip );
		if ( false === $packed || 16 !== strlen( $packed ) ) {
			return '';
		}
		// IPv4-mapped IPv6 (::ffff:1.2.3.4) is really IPv4.
		if ( str_starts_with( $packed, str_repeat( "\0", 10 ) . "\xff\xff" ) ) {
			return (string) inet_ntop( substr( $packed, 12 ) );
		}
		$prefix = substr( $packed, 0, 8 ) . str_repeat( "\0", 8 );
		return inet_ntop( $prefix ) . '/64';
	}

	public function is_allowlisted( string $ip ): bool {
		return '' !== $ip && Cidr::in_any( $this->allowlist, $ip );
	}

	/**
	 * Lockout level for a new lockout, given how many lockouts the address
	 * already had within the escalation window.
	 */
	public static function level_for( int $recent_lockouts ): int {
		return min( 3, max( 1, $recent_lockouts + 1 ) );
	}

	/**
	 * Lockout duration in seconds for a level.
	 */
	public function duration( int $level ): int {
		if ( $level <= 1 ) {
			return $this->lockout;
		}
		if ( 2 === $level ) {
			return min( $this->lockout * 4, max( $this->lockout, $this->long_lockout ) );
		}
		return max( $this->lockout, $this->long_lockout );
	}

	/**
	 * Required wait, in seconds, between attempts on one username after
	 * $failures failures in the window. 0 means no wait.
	 */
	public function user_delay( int $failures ): int {
		if ( $failures < $this->user_threshold ) {
			return 0;
		}
		$exp = min( 6, $failures - $this->user_threshold + 1 );
		return min( self::MAX_USER_DELAY, 2 ** $exp );
	}
}
