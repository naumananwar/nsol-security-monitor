<?php
/**
 * Severity levels of vulnerability records, taken from the source's CVSS
 * rating. Records without a rating stay "not rated"; NSOL Security Monitor never
 * guesses a severity.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Vulnerabilities;

defined( 'ABSPATH' ) || exit;

final class Severity {

	public const UNRATED  = 0;
	public const LOW      = 1;
	public const MEDIUM   = 2;
	public const HIGH     = 3;
	public const CRITICAL = 4;

	private const NAMES = array(
		self::UNRATED  => 'unrated',
		self::LOW      => 'low',
		self::MEDIUM   => 'medium',
		self::HIGH     => 'high',
		self::CRITICAL => 'critical',
	);

	/**
	 * From a CVSS rating word, falling back to the CVSS v3 score bands.
	 */
	public static function from_cvss( string $rating, ?float $score ): int {
		$by_name = array_flip( self::NAMES );
		$rating  = strtolower( trim( $rating ) );
		if ( isset( $by_name[ $rating ] ) && 'unrated' !== $rating ) {
			return $by_name[ $rating ];
		}
		if ( null === $score || $score <= 0.0 ) {
			return self::UNRATED;
		}
		if ( $score >= 9.0 ) {
			return self::CRITICAL;
		}
		if ( $score >= 7.0 ) {
			return self::HIGH;
		}
		return $score >= 4.0 ? self::MEDIUM : self::LOW;
	}

	public static function name( int $level ): string {
		return self::NAMES[ $level ] ?? 'unrated';
	}

	public static function from_name( string $name ): int {
		$by_name = array_flip( self::NAMES );
		return $by_name[ strtolower( $name ) ] ?? self::UNRATED;
	}
}
