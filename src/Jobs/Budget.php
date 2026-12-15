<?php
/**
 * Time and memory budget for one background request.
 *
 * Each request does a bounded amount of work and then hands over to the next
 * one, so scans never hit PHP's max_execution_time or memory_limit on shared
 * hosting.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Jobs;

defined( 'ABSPATH' ) || exit;

final class Budget {

	private float $deadline;

	private int $memory_cap;

	private bool $checked = false;

	public function __construct( float $seconds, float $memory_ratio = 0.75 ) {
		$this->deadline   = microtime( true ) + max( 1.0, $seconds );
		$limit            = wp_convert_hr_to_bytes( (string) ini_get( 'memory_limit' ) );
		$this->memory_cap = self::memory_cap( $limit, memory_get_usage( true ), $memory_ratio );
	}

	/**
	 * Memory use at which a request stops and hands over to the next one.
	 *
	 * Normally a share of memory_limit. On heavy sites WordPress and other
	 * plugins may already use more than that before NSOL Security Monitor starts; the cap
	 * then allows some headroom above the current use (never more than 90%
	 * of the limit), so jobs still make progress instead of stopping at once
	 * on every request.
	 *
	 * @param int   $limit   memory_limit in bytes (0 or less: unlimited).
	 * @param int   $current Current memory use in bytes.
	 * @param float $ratio   Normal share of the limit.
	 */
	public static function memory_cap( int $limit, int $current, float $ratio = 0.75 ): int {
		if ( $limit <= 0 ) {
			return PHP_INT_MAX;
		}
		$cap = (int) ( $limit * $ratio );
		if ( $current >= $cap ) {
			$cap = (int) min( $limit * 0.9, $current + 32 * MB_IN_BYTES );
		}
		return $cap;
	}

	/**
	 * Budget for a background request: at most 20 s, and at most half of
	 * max_execution_time when one is set.
	 */
	public static function background(): self {
		$max = (int) ini_get( 'max_execution_time' );
		$sec = 20.0;
		if ( $max > 0 ) {
			$sec = min( $sec, $max / 2 );
		}
		return new self( $sec );
	}

	/**
	 * Budget for a request made while an administrator watches (REST tick).
	 */
	public static function interactive(): self {
		return new self( 8.0 );
	}

	/**
	 * Depends on the clock and memory use, so it changes between calls.
	 *
	 * @phpstan-impure
	 */
	public function exhausted(): bool {
		if ( ! $this->checked ) {
			// The first check only looks at the clock, so every request does at
			// least one unit of work and a job cannot stall without progress.
			$this->checked = true;
			return microtime( true ) >= $this->deadline;
		}
		return microtime( true ) >= $this->deadline || memory_get_usage( true ) >= $this->memory_cap;
	}

	public function remaining(): float {
		return max( 0.0, $this->deadline - microtime( true ) );
	}
}
