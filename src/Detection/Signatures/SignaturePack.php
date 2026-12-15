<?php
/**
 * Loads and verifies the signature pack.
 *
 * The pack is a JSON document with a detached Ed25519 signature. It is
 * data only: patterns, metadata and prefilters. It is verified before every
 * use; a pack that fails verification is never used, so an attacker who can
 * write files cannot silently blind the scanner by editing its rules.
 *
 * Every pattern is re-validated on load: only "/" delimiters, only imsxuU
 * flags (the code-executing /e modifier can never get through), and it must
 * compile.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Detection\Signatures;

defined( 'ABSPATH' ) || exit;

final class SignaturePack {

	public const ENGINE_VERSION = 1;

	/** @var list<Signature> */
	private array $signatures = array();

	private string $version = '';

	private string $created_at = '';

	private ?string $error = null;

	/** @var list<string> Ids of signatures rejected during validation. */
	private array $rejected = array();

	private function __construct() {}

	/**
	 * Load the pack from disk.
	 *
	 * @param string      $pack_file Path to signatures.json.
	 * @param string      $sig_file  Path to signatures.json.sig.
	 * @param string|null $public_key Base64 Ed25519 public key (defaults to the bundled key).
	 */
	public static function load( string $pack_file, string $sig_file, ?string $public_key = null ): self {
		$pack = new self();
		if ( ! is_readable( $pack_file ) || ! is_readable( $sig_file ) ) {
			$pack->error = 'missing';
			return $pack;
		}
		$raw = (string) file_get_contents( $pack_file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		$sig = base64_decode( trim( (string) file_get_contents( $sig_file ) ), true ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Detached signature is stored base64-encoded.
		$key = base64_decode( $public_key ?? PublicKey::ED25519, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Public key encoding.

		return self::from_bytes( $raw, false === $sig ? '' : $sig, false === $key ? '' : $key, $pack );
	}

	/**
	 * Verify and parse raw bytes (also used by tests and future updates).
	 */
	public static function from_bytes( string $raw, string $signature, string $public_key, ?self $pack = null ): self {
		$pack ??= new self();

		if ( SODIUM_CRYPTO_SIGN_BYTES !== strlen( $signature ) || SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES !== strlen( $public_key ) ) {
			$pack->error = 'bad_signature_format';
			return $pack;
		}
		try {
			$valid = sodium_crypto_sign_verify_detached( $signature, $raw, $public_key );
		} catch ( \Throwable $e ) {
			$valid = false;
		}
		if ( ! $valid ) {
			$pack->error = 'signature_invalid';
			return $pack;
		}

		$data = json_decode( $raw, true );
		if ( ! is_array( $data ) || ! isset( $data['signatures'] ) || ! is_array( $data['signatures'] ) ) {
			$pack->error = 'corrupt';
			return $pack;
		}
		if ( (int) ( $data['engine_min'] ?? 99 ) > self::ENGINE_VERSION ) {
			$pack->error = 'engine_too_old';
			return $pack;
		}

		$pack->version    = is_string( $data['version'] ?? null ) ? $data['version'] : '';
		$pack->created_at = is_string( $data['created_at'] ?? null ) ? $data['created_at'] : '';
		foreach ( $data['signatures'] as $raw ) {
			$sig = is_array( $raw ) ? Signature::from_array( $raw ) : null;
			if ( null === $sig ) {
				$pack->rejected[] = is_array( $raw ) && is_string( $raw['id'] ?? null ) ? substr( $raw['id'], 0, 40 ) : '?';
				continue;
			}
			$pack->signatures[] = $sig;
		}
		return $pack;
	}

	/**
	 * Load the bundled pack shipped with the plugin.
	 */
	public static function bundled(): self {
		return self::load( NSOLSM_DIR . 'data/signatures.json', NSOLSM_DIR . 'data/signatures.json.sig' );
	}

	public function is_valid(): bool {
		return null === $this->error;
	}

	public function error(): ?string {
		return $this->error;
	}

	/**
	 * @return list<Signature>
	 */
	public function signatures(): array {
		return $this->signatures;
	}

	public function version(): string {
		return $this->version;
	}

	public function created_at(): string {
		return $this->created_at;
	}

	/**
	 * @return list<string>
	 */
	public function rejected(): array {
		return $this->rejected;
	}
}
