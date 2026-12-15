<?php
/**
 * Licence state reported by an add-on's licence provider.
 *
 * A value object only: NSOL Security Monitor core never decides anything based on it.
 * The licence key itself is never part of this object; at most its last
 * four characters are kept as a hint.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Licensing;

defined( 'ABSPATH' ) || exit;

final class LicenseStatus {

	public const VALID    = 'valid';
	public const EXPIRED  = 'expired';
	public const INVALID  = 'invalid';
	public const INACTIVE = 'inactive';
	public const UNKNOWN  = 'unknown';

	public const STATES = array( self::VALID, self::EXPIRED, self::INVALID, self::INACTIVE, self::UNKNOWN );

	/**
	 * @param string   $state      One of STATES.
	 * @param string   $plan       Plan name shown to the user (for example "Pro, 5 sites").
	 * @param int|null $expires_at Unix time the licence ends, null for lifetime or unknown.
	 * @param int|null $sites_used Activations used, when the provider knows.
	 * @param int|null $sites_max  Activation limit, when the provider knows.
	 * @param string   $key_hint   Last characters of the key (never the key).
	 * @param string   $message    Plain-text explanation from the provider.
	 * @param int      $checked_at Unix time of the last successful check, 0 if never.
	 */
	public function __construct(
		public readonly string $state,
		public readonly string $plan = '',
		public readonly ?int $expires_at = null,
		public readonly ?int $sites_used = null,
		public readonly ?int $sites_max = null,
		public readonly string $key_hint = '',
		public readonly string $message = '',
		public readonly int $checked_at = 0
	) {}

	public static function inactive( string $message = '' ): self {
		return new self( self::INACTIVE, '', null, null, null, '', $message );
	}

	/**
	 * Builds a hint from a key without keeping the key.
	 */
	public static function hint( string $key ): string {
		$key = preg_replace( '/[^A-Za-z0-9]/', '', $key ) ?? '';
		return strlen( $key ) >= 8 ? '…' . substr( $key, -4 ) : '';
	}

	/**
	 * Sanitized array for the REST API and diagnostics.
	 *
	 * @return array{state: string, plan: string, expires_at: int|null, sites_used: int|null, sites_max: int|null, key_hint: string, message: string, checked_at: int}
	 */
	public function to_array(): array {
		$hint = preg_match( '/^…?[A-Za-z0-9]{0,4}$/u', $this->key_hint ) ? $this->key_hint : '';
		return array(
			'state'      => in_array( $this->state, self::STATES, true ) ? $this->state : self::UNKNOWN,
			'plan'       => mb_substr( sanitize_text_field( $this->plan ), 0, 80 ),
			'expires_at' => null === $this->expires_at ? null : max( 0, $this->expires_at ),
			'sites_used' => null === $this->sites_used ? null : max( 0, $this->sites_used ),
			'sites_max'  => null === $this->sites_max ? null : max( 0, $this->sites_max ),
			'key_hint'   => $hint,
			'message'    => mb_substr( sanitize_text_field( $this->message ), 0, 300 ),
			'checked_at' => max( 0, $this->checked_at ),
		);
	}
}
