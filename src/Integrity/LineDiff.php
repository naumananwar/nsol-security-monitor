<?php
/**
 * Line-based diff (Myers' O(ND) algorithm) producing unified-style hunks.
 *
 * Common leading and trailing lines are trimmed first, so typical edits are
 * cheap. The number of differences is capped; beyond the cap the files are
 * reported as too different to compare line by line.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Integrity;

defined( 'ABSPATH' ) || exit;

final class LineDiff {

	public const MAX_EDITS = 800;

	private const MAX_LINE = 2000;

	/**
	 * @return array{too_different: bool, added: int, removed: int, hunks: list<array{old_start: int, new_start: int, lines: list<array{t: string, s: string}>}>}
	 */
	public static function compare( string $old_text, string $new_text, int $context = 3, int $max_edits = self::MAX_EDITS ): array {
		$a = self::lines( $old_text );
		$b = self::lines( $new_text );

		$prefix = 0;
		$max    = min( count( $a ), count( $b ) );
		while ( $prefix < $max && $a[ $prefix ] === $b[ $prefix ] ) {
			++$prefix;
		}
		$suffix = 0;
		$last_a = count( $a ) - 1;
		$last_b = count( $b ) - 1;
		while ( $suffix < $max - $prefix && $a[ $last_a - $suffix ] === $b[ $last_b - $suffix ] ) {
			++$suffix;
		}
		$a_mid = array_slice( $a, $prefix, count( $a ) - $prefix - $suffix );
		$b_mid = array_slice( $b, $prefix, count( $b ) - $prefix - $suffix );

		$ops = self::myers( $a_mid, $b_mid, $max_edits );
		if ( null === $ops ) {
			return array(
				'too_different' => true,
				'added'         => count( $b ),
				'removed'       => count( $a ),
				'hunks'         => array(),
			);
		}

		// Full edit script over the whole files: ' ' equal, '-' removed, '+' added.
		$script = array();
		for ( $i = 0; $i < $prefix; $i++ ) {
			$script[] = array( ' ', $i, $i );
		}
		foreach ( $ops as $op ) {
			$script[] = array( $op[0], $op[1] + $prefix, $op[2] + $prefix );
		}
		$tail_a = count( $a ) - $suffix;
		$tail_b = count( $b ) - $suffix;
		for ( $i = 0; $i < $suffix; $i++ ) {
			$script[] = array( ' ', $tail_a + $i, $tail_b + $i );
		}

		$added   = 0;
		$removed = 0;
		foreach ( $script as $s ) {
			if ( '+' === $s[0] ) {
				++$added;
			} elseif ( '-' === $s[0] ) {
				++$removed;
			}
		}
		return array(
			'too_different' => false,
			'added'         => $added,
			'removed'       => $removed,
			'hunks'         => self::hunks( $script, $a, $b, $context ),
		);
	}

	/**
	 * Show a whole file as added lines (no earlier version available).
	 *
	 * @return list<array{t: string, s: string}>
	 */
	public static function as_lines( string $content, int $limit = 5000 ): array {
		$out = array();
		foreach ( array_slice( self::lines( $content ), 0, $limit ) as $line ) {
			$out[] = array(
				't' => ' ',
				's' => $line,
			);
		}
		return $out;
	}

	/**
	 * @return list<string>
	 */
	private static function lines( string $text ): array {
		if ( '' === $text ) {
			return array();
		}
		$lines = preg_split( "/\r\n|\n|\r/", $text );
		if ( false === $lines ) {
			return array();
		}
		if ( '' === end( $lines ) ) {
			array_pop( $lines );
		}
		return array_map( static fn( $l ) => strlen( $l ) > self::MAX_LINE ? substr( $l, 0, self::MAX_LINE ) . ' [...]' : $l, $lines );
	}

	/**
	 * Myers' greedy algorithm with trace for backtracking.
	 *
	 * @param list<string> $a Old lines.
	 * @param list<string> $b New lines.
	 * @return list<array{0: string, 1: int, 2: int}>|null Ops (type, old index, new index) or null when over the cap.
	 */
	private static function myers( array $a, array $b, int $max_edits ): ?array {
		$n = count( $a );
		$m = count( $b );
		if ( 0 === $n && 0 === $m ) {
			return array();
		}
		$max   = min( $n + $m, $max_edits );
		$v     = array( 1 => 0 );
		$trace = array();
		$found = false;
		for ( $d = 0; $d <= $max; $d++ ) {
			$trace[] = $v;
			for ( $k = -$d; $k <= $d; $k += 2 ) {
				if ( -$d === $k || ( $k !== $d && ( $v[ $k - 1 ] ?? -1 ) < ( $v[ $k + 1 ] ?? -1 ) ) ) {
					$x = $v[ $k + 1 ] ?? 0;
				} else {
					$x = ( $v[ $k - 1 ] ?? 0 ) + 1;
				}
				$y = $x - $k;
				while ( $x < $n && $y < $m && $a[ $x ] === $b[ $y ] ) {
					++$x;
					++$y;
				}
				$v[ $k ] = $x;
				if ( $x >= $n && $y >= $m ) {
					$found = true;
					break 2;
				}
			}
		}
		if ( ! $found ) {
			return null;
		}

		// Backtrack.
		$ops = array();
		$x   = $n;
		$y   = $m;
		for ( $d = count( $trace ) - 1; $d >= 0; $d-- ) {
			$v = $trace[ $d ];
			$k = $x - $y;
			if ( -$d === $k || ( $k !== $d && ( $v[ $k - 1 ] ?? -1 ) < ( $v[ $k + 1 ] ?? -1 ) ) ) {
				$prev_k = $k + 1;
			} else {
				$prev_k = $k - 1;
			}
			$prev_x = $v[ $prev_k ] ?? 0;
			$prev_y = $prev_x - $prev_k;
			while ( $x > $prev_x && $y > $prev_y ) {
				--$x;
				--$y;
				$ops[] = array( ' ', $x, $y );
			}
			if ( $d > 0 ) {
				if ( $x === $prev_x ) {
					--$y;
					$ops[] = array( '+', $x, $y );
				} else {
					--$x;
					$ops[] = array( '-', $x, $y );
				}
			}
		}
		return array_reverse( $ops );
	}

	/**
	 * @param list<array{0: string, 1: int, 2: int}> $script Edit script.
	 * @param list<string>                           $a      Old lines.
	 * @param list<string>                           $b      New lines.
	 * @return list<array{old_start: int, new_start: int, lines: list<array{t: string, s: string}>}>
	 */
	private static function hunks( array $script, array $a, array $b, int $context ): array {
		$changed = array();
		foreach ( $script as $i => $s ) {
			if ( ' ' !== $s[0] ) {
				$changed[] = $i;
			}
		}
		if ( ! $changed ) {
			return array();
		}
		$hunks = array();
		$total = count( $script );
		$start = max( 0, $changed[0] - $context );
		$end   = min( $total - 1, $changed[0] + $context );
		foreach ( array_slice( $changed, 1 ) as $i ) {
			if ( $i - $context <= $end + 1 ) {
				$end = min( $total - 1, $i + $context );
				continue;
			}
			$hunks[] = array( $start, $end );
			$start   = max( 0, $i - $context );
			$end     = min( $total - 1, $i + $context );
		}
		$hunks[] = array( $start, $end );

		$out = array();
		foreach ( $hunks as [ $from, $to ] ) {
			$lines = array();
			for ( $i = $from; $i <= $to; $i++ ) {
				[ $t, $ai, $bi ] = $script[ $i ];
				$lines[]         = array(
					't' => $t,
					's' => '+' === $t ? $b[ $bi ] : $a[ $ai ],
				);
			}
			$out[] = array(
				'old_start' => $script[ $from ][1] + 1,
				'new_start' => $script[ $from ][2] + 1,
				'lines'     => $lines,
			);
		}
		return $out;
	}
}
