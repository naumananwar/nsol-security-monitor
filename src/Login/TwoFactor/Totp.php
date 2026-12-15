<?php
/**
 * Time-based one-time passwords (RFC 6238, HMAC-SHA1, 6 digits, 30 s),
 * compatible with Google Authenticator, Microsoft Authenticator, Authy,
 * 1Password, Bitwarden and similar apps.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Login\TwoFactor;

defined( 'ABSPATH' ) || exit;

final class Totp {

	public const PERIOD = 30;
	public const DIGITS = 6;

	/** Accepted clock drift, in periods, on each side. */
	public const WINDOW = 1;

	private const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	public static function new_secret(): string {
		return random_bytes( 20 );
	}

	public static function code( string $secret, int $counter ): string {
		$hash   = hash_hmac( 'sha1', pack( 'J', $counter ), $secret, true );
		$offset = ord( $hash[19] ) & 0x0f;
		$value  = ( ( ord( $hash[ $offset ] ) & 0x7f ) << 24 )
			| ( ord( $hash[ $offset + 1 ] ) << 16 )
			| ( ord( $hash[ $offset + 2 ] ) << 8 )
			| ord( $hash[ $offset + 3 ] );
		return str_pad( (string) ( $value % ( 10 ** self::DIGITS ) ), self::DIGITS, '0', STR_PAD_LEFT );
	}

	public static function counter( int $time ): int {
		return intdiv( $time, self::PERIOD );
	}

	/**
	 * Verify a code. Returns the matched counter, or null.
	 *
	 * Codes at or before $last_counter are refused, so an observed code
	 * cannot be used a second time.
	 */
	public static function verify( string $secret, string $code, int $time, int $last_counter = 0 ): ?int {
		$code = preg_replace( '/\s+/', '', $code ) ?? '';
		if ( ! preg_match( '/^\d{' . self::DIGITS . '}$/', $code ) ) {
			return null;
		}
		$now = self::counter( $time );
		for ( $i = -self::WINDOW; $i <= self::WINDOW; $i++ ) {
			$counter = $now + $i;
			if ( $counter <= $last_counter ) {
				continue;
			}
			if ( hash_equals( self::code( $secret, $counter ), $code ) ) {
				return $counter;
			}
		}
		return null;
	}

	public static function base32_encode( string $bytes ): string {
		$bits = '';
		foreach ( str_split( $bytes ) as $char ) {
			$bits .= str_pad( decbin( ord( $char ) ), 8, '0', STR_PAD_LEFT );
		}
		$out = '';
		foreach ( str_split( $bits, 5 ) as $chunk ) {
			$out .= self::ALPHABET[ bindec( str_pad( $chunk, 5, '0' ) ) ];
		}
		return $out;
	}

	public static function base32_decode( string $text ): ?string {
		$text = strtoupper( (string) preg_replace( '/[\s=-]+/', '', $text ) );
		if ( '' === $text || strspn( $text, self::ALPHABET ) !== strlen( $text ) ) {
			return null;
		}
		$bits = '';
		foreach ( str_split( $text ) as $char ) {
			$bits .= str_pad( decbin( (int) strpos( self::ALPHABET, $char ) ), 5, '0', STR_PAD_LEFT );
		}
		$out = '';
		foreach ( str_split( $bits, 8 ) as $byte ) {
			if ( 8 === strlen( $byte ) ) {
				$out .= chr( (int) bindec( $byte ) );
			}
		}
		return $out;
	}

	/**
	 * The otpauth:// URI understood by authenticator apps (and encoded in the QR code).
	 */
	public static function uri( string $secret, string $account, string $issuer ): string {
		$issuer  = trim( str_replace( ':', '', $issuer ) );
		$account = trim( str_replace( ':', '', $account ) );
		return 'otpauth://totp/' . rawurlencode( $issuer ) . ':' . rawurlencode( $account )
			. '?secret=' . self::base32_encode( $secret )
			. '&issuer=' . rawurlencode( $issuer )
			. '&algorithm=SHA1&digits=' . self::DIGITS . '&period=' . self::PERIOD;
	}
}
