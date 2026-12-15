<?php
/**
 * Version parsing and range matching for vulnerability records.
 *
 * WordPress plugin versions are not strict semver ("1.2", "1.2.0",
 * "2.0-beta1", "v3.1"). Numeric parts are padded before comparing, so
 * "1.2" equals "1.2.0", and a pre-release sorts before its release
 * ("2.0-beta1" < "2.0"). A version that cannot be parsed never matches
 * and never counts as safe: callers get null and report "unknown".
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Vulnerabilities;

defined( 'ABSPATH' ) || exit;

final class Version {

	/** Any version (Wordfence range notation). */
	public const ANY = '*';

	/**
	 * Normalized version, or null when it is not a version number.
	 */
	public static function normalize( string $version ): ?string {
		$v = trim( $version );
		if ( '' !== $v && ( 'v' === $v[0] || 'V' === $v[0] ) ) {
			$v = substr( $v, 1 );
		}
		if ( ! preg_match( '/^\d+(?:\.\d+)*(?:[-+._]?[0-9A-Za-z][0-9A-Za-z.+-]*)?$/', $v ) ) {
			return null;
		}
		return strtolower( $v );
	}

	/**
	 * Compare two versions: -1, 0 or 1, or null when one cannot be parsed.
	 */
	public static function compare( string $a, string $b ): ?int {
		$a = self::normalize( $a );
		$b = self::normalize( $b );
		if ( null === $a || null === $b ) {
			return null;
		}
		[ $a_num, $a_rest ] = self::split( $a );
		[ $b_num, $b_rest ] = self::split( $b );
		$len                = max( count( $a_num ), count( $b_num ) );
		for ( $i = 0; $i < $len; $i++ ) {
			$x = (int) ( $a_num[ $i ] ?? 0 );
			$y = (int) ( $b_num[ $i ] ?? 0 );
			if ( $x !== $y ) {
				return $x < $y ? -1 : 1;
			}
		}
		if ( $a_rest === $b_rest ) {
			return 0;
		}
		// A release is newer than its pre-release ("2.0" > "2.0-beta1").
		if ( '' === $a_rest ) {
			return 1;
		}
		if ( '' === $b_rest ) {
			return -1;
		}
		return version_compare( '0-' . $a_rest, '0-' . $b_rest ) <=> 0;
	}

	/**
	 * Whether a version is inside a range. Null when it cannot be decided.
	 */
	public static function in_range( string $version, string $from, bool $from_inclusive, string $to, bool $to_inclusive ): ?bool {
		if ( null === self::normalize( $version ) ) {
			return null;
		}
		if ( self::ANY !== trim( $from ) ) {
			$c = self::compare( $version, $from );
			if ( null === $c ) {
				return null;
			}
			if ( $c < 0 || ( 0 === $c && ! $from_inclusive ) ) {
				return false;
			}
		}
		if ( self::ANY !== trim( $to ) ) {
			$c = self::compare( $version, $to );
			if ( null === $c ) {
				return null;
			}
			if ( $c > 0 || ( 0 === $c && ! $to_inclusive ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Whether a version is affected by any of the ranges.
	 *
	 * @param list<array{from: string, from_inclusive: bool, to: string, to_inclusive: bool}> $ranges Ranges.
	 * @return bool|null True if inside a range, false if outside all, null if a decision was impossible and no range matched.
	 */
	public static function affected( string $version, array $ranges ): ?bool {
		$unknown = false;
		foreach ( $ranges as $r ) {
			$in = self::in_range( $version, $r['from'], $r['from_inclusive'], $r['to'], $r['to_inclusive'] );
			if ( true === $in ) {
				return true;
			}
			if ( null === $in ) {
				$unknown = true;
			}
		}
		return $unknown ? null : false;
	}

	/**
	 * The lowest listed fixed version newer than the installed one.
	 *
	 * @param list<string> $patched Patched versions.
	 */
	public static function recommended_fix( string $installed, array $patched ): string {
		$best = '';
		foreach ( $patched as $p ) {
			if ( ! is_string( $p ) || null === self::normalize( $p ) ) {
				continue;
			}
			$newer = self::compare( $p, $installed );
			if ( null !== $newer && $newer <= 0 ) {
				continue;
			}
			if ( '' === $best || -1 === self::compare( $p, $best ) ) {
				$best = $p;
			}
		}
		return $best;
	}

	/**
	 * Human form of a range, for display.
	 *
	 * @param array{from: string, from_inclusive: bool, to: string, to_inclusive: bool} $r Range.
	 */
	public static function describe( array $r ): string {
		$from = self::ANY === $r['from'] ? '' : $r['from'];
		$to   = self::ANY === $r['to'] ? '' : $r['to'];
		if ( '' === $from && '' === $to ) {
			return '*';
		}
		if ( '' !== $from && $from === $to ) {
			return $from;
		}
		if ( '' === $from ) {
			return ( $r['to_inclusive'] ? '<= ' : '< ' ) . $to;
		}
		if ( '' === $to ) {
			return ( $r['from_inclusive'] ? '>= ' : '> ' ) . $from;
		}
		return ( $r['from_inclusive'] ? '>= ' : '> ' ) . $from . ', ' . ( $r['to_inclusive'] ? '<= ' : '< ' ) . $to;
	}

	/**
	 * @return array{0: list<string>, 1: string} Numeric parts and the rest.
	 */
	private static function split( string $v ): array {
		preg_match( '/^(\d+(?:\.\d+)*)(.*)$/', $v, $m );
		$rest = ltrim( (string) ( $m[2] ?? '' ), '-+._' );
		return array( explode( '.', (string) ( $m[1] ?? '0' ) ), $rest );
	}
}
