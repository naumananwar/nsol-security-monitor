<?php
/**
 * One validated detection signature.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Detection\Signatures;

use NsolSecurityMonitor\Scanner\Classification;

defined( 'ABSPATH' ) || exit;

final class Signature {

	private const CLASSIFICATIONS = array( Classification::KNOWN_MALWARE, Classification::SUSPICIOUS_STRONG, Classification::SUSPICIOUS_WEAK );

	/**
	 * @param list<string> $prefilter     Lowercase literals that must all appear.
	 * @param list<string> $prefilter_any Lowercase literals of which at least one must appear.
	 * @param list<string> $file_types    Extensions, or "any".
	 */
	private function __construct(
		public readonly string $id,
		public readonly string $name,
		public readonly string $category,
		public readonly int $severity,
		public readonly int $confidence,
		public readonly string $classification,
		public readonly array $prefilter,
		public readonly array $prefilter_any,
		public readonly string $pattern,
		public readonly array $file_types,
		public readonly string $description,
		public readonly string $false_positives,
		public readonly string $recommended_action,
		public readonly int $version
	) {}

	/**
	 * Strictly validate untrusted pack data. Returns null when anything is off.
	 *
	 * @param array<mixed> $raw Raw signature data.
	 */
	public static function from_array( array $raw ): ?self {
		foreach ( array( 'id', 'name', 'category', 'severity', 'classification', 'pattern', 'description', 'recommended_action' ) as $key ) {
			if ( ! isset( $raw[ $key ] ) || ! is_string( $raw[ $key ] ) || '' === $raw[ $key ] ) {
				return null;
			}
		}
		if ( ! preg_match( '/^NSM-[A-Z]+-\d{4}$/', $raw['id'] ) ) {
			return null;
		}
		$severity = Classification::severity_from_name( $raw['severity'] );
		if ( null === $severity || ! in_array( $raw['classification'], self::CLASSIFICATIONS, true ) ) {
			return null;
		}
		// Only "/" delimiters and harmless flags. Never allow "e".
		if ( strlen( $raw['pattern'] ) > 2000 || ! preg_match( '#^/.+/[imsxuU]*$#s', $raw['pattern'] ) ) {
			return null;
		}
		if ( false === @preg_match( $raw['pattern'], '' ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Validating untrusted pattern.
			return null;
		}

		$confidence = isset( $raw['confidence'] ) && is_int( $raw['confidence'] ) ? max( 0, min( 100, $raw['confidence'] ) ) : 50;
		// A "known malware" claim requires high confidence; otherwise downgrade.
		$classification = $raw['classification'];
		if ( Classification::KNOWN_MALWARE === $classification && $confidence < 90 ) {
			$classification = Classification::SUSPICIOUS_STRONG;
		}

		return new self(
			$raw['id'],
			mb_substr( $raw['name'], 0, 120 ),
			mb_substr( $raw['category'], 0, 40 ),
			$severity,
			$confidence,
			$classification,
			self::strings( $raw['prefilter'] ?? array() ),
			self::strings( $raw['prefilter_any'] ?? array() ),
			$raw['pattern'],
			self::strings( $raw['file_types'] ?? array( 'any' ) ),
			mb_substr( $raw['description'], 0, 1000 ),
			is_string( $raw['false_positives'] ?? null ) ? mb_substr( $raw['false_positives'], 0, 500 ) : '',
			mb_substr( $raw['recommended_action'], 0, 500 ),
			isset( $raw['version'] ) && is_int( $raw['version'] ) ? $raw['version'] : 1
		);
	}

	public function applies_to( string $extension ): bool {
		return in_array( 'any', $this->file_types, true ) || in_array( $extension, $this->file_types, true );
	}

	/**
	 * Cheap literal check on lowercased content before running the regex.
	 */
	public function prefilter_passes( string $lower ): bool {
		foreach ( $this->prefilter as $needle ) {
			if ( '' !== $needle && ! str_contains( $lower, $needle ) ) {
				return false;
			}
		}
		if ( $this->prefilter_any ) {
			foreach ( $this->prefilter_any as $needle ) {
				if ( '' !== $needle && str_contains( $lower, $needle ) ) {
					return true;
				}
			}
			return false;
		}
		return true;
	}

	/**
	 * @param list<mixed>|mixed $value Value.
	 * @return list<string>
	 */
	private static function strings( mixed $value ): array {
		if ( ! is_array( $value ) ) {
			return array();
		}
		$out = array();
		foreach ( $value as $v ) {
			if ( is_string( $v ) && '' !== $v && strlen( $v ) <= 100 ) {
				$out[] = strtolower( $v );
			}
		}
		return array_slice( $out, 0, 10 );
	}
}
