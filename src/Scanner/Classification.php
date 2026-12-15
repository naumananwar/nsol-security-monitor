<?php
/**
 * Finding classifications and severities.
 *
 * Classification answers "how sure are we and what kind of problem is it";
 * severity answers "how bad would it be if true". A file is only ever called
 * known malware when a high-confidence signature matched.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Scanner;

defined( 'ABSPATH' ) || exit;

final class Classification {

	/** Matched a high-confidence known malware signature. */
	public const KNOWN_MALWARE = 'known_malware';

	/** Several strong indicators, or one indicator that is very rarely legitimate. */
	public const SUSPICIOUS_STRONG = 'suspicious_strong';

	/** Indicators worth a look; legitimate code sometimes matches. */
	public const SUSPICIOUS_WEAK = 'suspicious_weak';

	/** Differs from an official reference copy (e.g. a modified core file). */
	public const INTEGRITY_MISMATCH = 'integrity_mismatch';

	/** A file that should not normally exist where it is. */
	public const UNKNOWN_FILE = 'unknown_file';

	public const INFORMATIONAL = 'informational';

	public const SEVERITY_INFO     = 1;
	public const SEVERITY_LOW      = 2;
	public const SEVERITY_MEDIUM   = 3;
	public const SEVERITY_HIGH     = 4;
	public const SEVERITY_CRITICAL = 5;

	/**
	 * @return list<string>
	 */
	public static function all(): array {
		return array( self::KNOWN_MALWARE, self::SUSPICIOUS_STRONG, self::SUSPICIOUS_WEAK, self::INTEGRITY_MISMATCH, self::UNKNOWN_FILE, self::INFORMATIONAL );
	}

	/**
	 * @return array<int, string>
	 */
	public static function severities(): array {
		return array(
			self::SEVERITY_INFO     => 'info',
			self::SEVERITY_LOW      => 'low',
			self::SEVERITY_MEDIUM   => 'medium',
			self::SEVERITY_HIGH     => 'high',
			self::SEVERITY_CRITICAL => 'critical',
		);
	}

	public static function severity_name( int $level ): string {
		return self::severities()[ $level ] ?? 'info';
	}

	public static function severity_from_name( string $name ): ?int {
		$flip = array_flip( self::severities() );
		return $flip[ $name ] ?? null;
	}
}
