<?php
/**
 * Text helpers for evidence: line numbers, safe excerpts, entropy.
 *
 * Excerpts are stored and displayed as plain text only. They are cut short,
 * stripped of control characters and never rendered as HTML.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Detection;

defined( 'ABSPATH' ) || exit;

final class Text {

	/**
	 * 1-based line number of a byte offset.
	 */
	public static function line_at( string $content, int $offset ): int {
		return substr_count( $content, "\n", 0, max( 0, min( $offset, strlen( $content ) ) ) ) + 1;
	}

	/**
	 * A short, single-line excerpt around a byte offset.
	 */
	public static function excerpt( string $content, int $offset, int $length = 0, int $max = 200 ): string {
		$start = strrpos( substr( $content, 0, $offset ), "\n" );
		$start = false === $start ? 0 : $start + 1;
		$end   = strpos( $content, "\n", $offset + $length );
		$end   = false === $end ? strlen( $content ) : $end;
		$line  = substr( $content, $start, $end - $start );

		// Centre long lines on the match.
		if ( strlen( $line ) > $max ) {
			$rel  = $offset - $start;
			$from = max( 0, $rel - (int) ( $max / 3 ) );
			$line = ( $from > 0 ? '…' : '' ) . substr( $line, $from, $max ) . ( $from + $max < strlen( $line ) ? '…' : '' );
		}
		return self::clean( $line );
	}

	/**
	 * Remove control characters and invalid UTF-8 so evidence is always safe,
	 * printable text.
	 */
	public static function clean( string $text, int $max = 400 ): string {
		$text = mb_convert_encoding( $text, 'UTF-8', 'UTF-8' );
		$text = (string) preg_replace( '/[\x00-\x08\x0B-\x1F\x7F]/u', '', $text );
		$text = trim( str_replace( "\t", '  ', $text ) );
		return mb_substr( $text, 0, $max );
	}

	/**
	 * Shannon entropy in bits per byte (0-8).
	 */
	public static function entropy( string $data ): float {
		$len = strlen( $data );
		if ( 0 === $len ) {
			return 0.0;
		}
		$entropy = 0.0;
		foreach ( count_chars( $data, 1 ) as $count ) {
			$p        = $count / $len;
			$entropy -= $p * log( $p, 2 );
		}
		return $entropy;
	}
}
