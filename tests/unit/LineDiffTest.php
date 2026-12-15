<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Integrity\LineDiff;

final class LineDiffTest extends TestCase {

	private static function text( int $from, int $to ): string {
		return implode( "\n", array_map( static fn( $i ) => "line $i", range( $from, $to ) ) ) . "\n";
	}

	public function test_identical(): void {
		$out = LineDiff::compare( "a\nb\n", "a\nb\n" );
		$this->assertFalse( $out['too_different'] );
		$this->assertSame( 0, $out['added'] );
		$this->assertSame( 0, $out['removed'] );
		$this->assertSame( array(), $out['hunks'] );
	}

	public function test_single_insert_with_context_and_line_numbers(): void {
		$old = self::text( 1, 20 );
		$new = str_replace( "line 10\n", "line 10\ninserted\n", $old );
		$out = LineDiff::compare( $old, $new, 3 );
		$this->assertSame( 1, $out['added'] );
		$this->assertSame( 0, $out['removed'] );
		$this->assertCount( 1, $out['hunks'] );
		$hunk = $out['hunks'][0];
		$this->assertSame( 8, $hunk['old_start'] );
		$this->assertSame( 8, $hunk['new_start'] );
		$this->assertSame( array( ' ', ' ', ' ', '+', ' ', ' ', ' ' ), array_column( $hunk['lines'], 't' ) );
		$this->assertSame( 'inserted', $hunk['lines'][3]['s'] );
	}

	public function test_replacement_and_separate_hunks(): void {
		$old = self::text( 1, 40 );
		$new = str_replace( array( "line 2\n", "line 35\n" ), array( "changed 2\n", "changed 35\n" ), $old );
		$out = LineDiff::compare( $old, $new, 2 );
		$this->assertSame( 2, $out['added'] );
		$this->assertSame( 2, $out['removed'] );
		$this->assertCount( 2, $out['hunks'] );
	}

	public function test_crlf_and_missing_final_newline_are_equal_lines(): void {
		$out = LineDiff::compare( "a\r\nb\r\n", "a\nb" );
		$this->assertSame( 0, $out['added'] + $out['removed'] );
	}

	public function test_too_different_is_reported_not_computed(): void {
		$out = LineDiff::compare( self::text( 1, 300 ), str_replace( 'line', 'other', self::text( 1, 300 ) ), 3, 50 );
		$this->assertTrue( $out['too_different'] );
		$this->assertSame( array(), $out['hunks'] );
	}

	public function test_as_lines(): void {
		$this->assertSame( array( 'a', 'b' ), array_column( LineDiff::as_lines( "a\nb\n" ), 's' ) );
		$this->assertCount( 2, LineDiff::as_lines( self::text( 1, 10 ), 2 ) );
	}
}
