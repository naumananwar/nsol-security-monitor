<?php
/**
 * Strips secrets and bounds the size of structured metadata before it is
 * persisted or sent anywhere.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Security;

defined( 'ABSPATH' ) || exit;

final class Redactor {

	private const SENSITIVE_KEY = '/(pass(word)?|pwd|secret|token|api[_-]?key|auth|cookie|nonce|session|salt|private|otp|totp|backup[_-]?code|credential)/i';

	private const MAX_DEPTH = 4;

	private const MAX_ITEMS = 50;

	private const MAX_STRING = 1000;

	/**
	 * @param array<mixed> $data Arbitrary metadata.
	 * @return array<mixed>
	 */
	public static function clean( array $data, int $depth = 0 ): array {
		$out   = array();
		$count = 0;
		foreach ( $data as $key => $value ) {
			if ( ++$count > self::MAX_ITEMS ) {
				$out['_truncated'] = true;
				break;
			}
			if ( is_string( $key ) && preg_match( self::SENSITIVE_KEY, $key ) ) {
				$out[ $key ] = '[redacted]';
				continue;
			}
			if ( is_array( $value ) ) {
				$out[ $key ] = $depth + 1 >= self::MAX_DEPTH ? '[nested]' : self::clean( $value, $depth + 1 );
			} elseif ( is_string( $value ) ) {
				$out[ $key ] = mb_substr( $value, 0, self::MAX_STRING );
			} elseif ( is_scalar( $value ) || null === $value ) {
				$out[ $key ] = $value;
			} else {
				$out[ $key ] = '[' . get_debug_type( $value ) . ']';
			}
		}
		return $out;
	}
}
