<?php
/**
 * IPv4/IPv6 address and CIDR helpers. Pure functions, no WordPress dependency.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Security;

defined( 'ABSPATH' ) || exit;

final class Cidr {

	public static function is_ip( string $ip ): bool {
		return false !== filter_var( $ip, FILTER_VALIDATE_IP );
	}

	/**
	 * Accepts a single IP or a CIDR range.
	 */
	public static function is_valid( string $entry ): bool {
		if ( self::is_ip( $entry ) ) {
			return true;
		}
		$parts = explode( '/', $entry );
		if ( 2 !== count( $parts ) || ! self::is_ip( $parts[0] ) || ! ctype_digit( $parts[1] ) ) {
			return false;
		}
		$max = str_contains( $parts[0], ':' ) ? 128 : 32;
		return (int) $parts[1] >= 0 && (int) $parts[1] <= $max;
	}

	/**
	 * Does $ip fall within $range (IP or CIDR)? Mixed families never match.
	 */
	public static function contains( string $range, string $ip ): bool {
		$ip_bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Invalid input is expected and handled.
		if ( false === $ip_bin ) {
			return false;
		}
		if ( ! str_contains( $range, '/' ) ) {
			$range_bin = @inet_pton( $range ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			return false !== $range_bin && $range_bin === $ip_bin;
		}
		[ $subnet, $bits ] = explode( '/', $range, 2 );
		$subnet_bin        = @inet_pton( $subnet ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $subnet_bin || strlen( $subnet_bin ) !== strlen( $ip_bin ) || ! ctype_digit( $bits ) ) {
			return false;
		}
		$bits = (int) $bits;
		if ( $bits > strlen( $ip_bin ) * 8 ) {
			return false;
		}
		$full_bytes = intdiv( $bits, 8 );
		$remainder  = $bits % 8;
		if ( 0 !== strncmp( $ip_bin, $subnet_bin, $full_bytes ) ) {
			return false;
		}
		if ( 0 === $remainder ) {
			return true;
		}
		$mask = ( 0xFF << ( 8 - $remainder ) ) & 0xFF;
		return ( ord( $ip_bin[ $full_bytes ] ) & $mask ) === ( ord( $subnet_bin[ $full_bytes ] ) & $mask );
	}

	/**
	 * @param string[] $ranges Ranges.
	 */
	public static function in_any( array $ranges, string $ip ): bool {
		foreach ( $ranges as $range ) {
			if ( self::contains( $range, $ip ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Remove the host part: last octet for IPv4, last 80 bits for IPv6.
	 */
	public static function anonymize( string $ip ): string {
		$bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $bin ) {
			return '';
		}
		if ( 4 === strlen( $bin ) ) {
			$bin[3] = "\0";
		} else {
			$bin = substr( $bin, 0, 6 ) . str_repeat( "\0", 10 );
		}
		return (string) inet_ntop( $bin );
	}
}
