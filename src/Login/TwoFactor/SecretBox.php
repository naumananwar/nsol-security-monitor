<?php
/**
 * Encrypts two-factor secrets before they are stored in the database.
 *
 * The key comes from the NSOLSM_ENCRYPTION_KEY constant if defined, else
 * from the WordPress security keys in wp-config.php. A database leak alone
 * (for example through SQL injection) therefore does not reveal the
 * secrets. Changing the security keys makes stored secrets unreadable; users
 * then log in with a backup code and set two-factor authentication up again.
 *
 * Uses libsodium secretbox (XSalsa20-Poly1305); WordPress ships a polyfill
 * where the PHP extension is missing.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Login\TwoFactor;

defined( 'ABSPATH' ) || exit;

final class SecretBox {

	private string $key;

	public function __construct( ?string $key = null ) {
		$this->key = $key ?? self::site_key();
	}

	public static function site_key(): string {
		if ( defined( 'NSOLSM_ENCRYPTION_KEY' ) && is_string( constant( 'NSOLSM_ENCRYPTION_KEY' ) ) && strlen( (string) constant( 'NSOLSM_ENCRYPTION_KEY' ) ) >= 32 ) {
			return hash( 'sha256', 'nsolsm-2fa|' . (string) constant( 'NSOLSM_ENCRYPTION_KEY' ), true );
		}
		$salt = function_exists( 'wp_salt' ) ? wp_salt( 'secure_auth' ) : '';
		return hash_hmac( 'sha256', 'nsolsm-2fa', $salt, true );
	}

	/**
	 * Short identifier of the key, stored with each secret so a key change
	 * can be told apart from corruption.
	 */
	public function fingerprint(): string {
		return substr( hash( 'sha256', 'kf|' . $this->key ), 0, 8 );
	}

	/**
	 * @return array{v: int, kf: string, n: string, c: string}
	 */
	public function seal( string $plain ): array {
		$nonce = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		return array(
			'v'  => 1,
			'kf' => $this->fingerprint(),
			'n'  => base64_encode( $nonce ), // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Binary ciphertext storage.
			'c'  => base64_encode( sodium_crypto_secretbox( $plain, $nonce, $this->key ) ), // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Binary ciphertext storage.
		);
	}

	/**
	 * @param mixed $box Stored value.
	 * @return string|null Plain text, or null when it cannot be decrypted.
	 */
	public function open( mixed $box ): ?string {
		if ( ! is_array( $box ) || ! isset( $box['n'], $box['c'] ) || ! is_string( $box['n'] ) || ! is_string( $box['c'] ) ) {
			return null;
		}
		$nonce  = base64_decode( $box['n'], true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Binary ciphertext storage.
		$cipher = base64_decode( $box['c'], true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Binary ciphertext storage.
		if ( false === $nonce || false === $cipher || SODIUM_CRYPTO_SECRETBOX_NONCEBYTES !== strlen( $nonce ) ) {
			return null;
		}
		try {
			$plain = sodium_crypto_secretbox_open( $cipher, $nonce, $this->key );
		} catch ( \SodiumException $e ) {
			return null;
		}
		return false === $plain ? null : $plain;
	}

	/**
	 * @param mixed $box Stored value.
	 */
	public function key_changed( mixed $box ): bool {
		return is_array( $box ) && isset( $box['kf'] ) && $box['kf'] !== $this->fingerprint();
	}
}
