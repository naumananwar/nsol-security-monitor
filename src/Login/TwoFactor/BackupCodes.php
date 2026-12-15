<?php
/**
 * One-time backup codes for when the authenticator app is not available.
 *
 * Ten codes of ten characters (about 50 bits each) are shown once. Only a
 * slow salted hash (PBKDF2-SHA256) of each code is stored, and a code is
 * removed when used. The hashes do not depend on the WordPress security
 * keys, so backup codes keep working when those keys are changed.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Login\TwoFactor;

defined( 'ABSPATH' ) || exit;

final class BackupCodes {

	public const COUNT = 10;

	public const ITERATIONS = 10000;

	/** No 0/O, 1/I/L, so codes are easy to read and type. */
	private const ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';

	/**
	 * @return list<string> Codes formatted as "xxxxx-xxxxx".
	 */
	public static function generate( int $count = self::COUNT ): array {
		$out = array();
		$max = strlen( self::ALPHABET ) - 1;
		for ( $n = 0; $n < $count; $n++ ) {
			$code = '';
			for ( $i = 0; $i < 10; $i++ ) {
				$code .= self::ALPHABET[ random_int( 0, $max ) ];
			}
			$out[] = substr( $code, 0, 5 ) . '-' . substr( $code, 5 );
		}
		return array_values( array_unique( $out ) );
	}

	public static function normalize( string $code ): string {
		return strtolower( (string) preg_replace( '/[^A-Za-z0-9]/', '', $code ) );
	}

	public static function new_salt(): string {
		return bin2hex( random_bytes( 16 ) );
	}

	public static function hash( string $code, string $salt ): string {
		return hash_pbkdf2( 'sha256', self::normalize( $code ), $salt, self::ITERATIONS, 64 );
	}

	/**
	 * Index of the matching stored hash, or null.
	 *
	 * @param list<string> $hashes Stored hashes.
	 */
	public static function find( array $hashes, string $code, string $salt ): ?int {
		$normalized = self::normalize( $code );
		if ( 10 !== strlen( $normalized ) ) {
			return null;
		}
		$candidate = self::hash( $normalized, $salt );
		$found     = null;
		foreach ( $hashes as $i => $hash ) {
			// Compare against every entry so timing does not reveal the position.
			if ( is_string( $hash ) && hash_equals( $hash, $candidate ) && null === $found ) {
				$found = (int) $i;
			}
		}
		return $found;
	}
}
