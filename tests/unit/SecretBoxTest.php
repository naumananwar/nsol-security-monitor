<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Login\TwoFactor\SecretBox;

final class SecretBoxTest extends TestCase {

	public function test_round_trip_with_random_nonce(): void {
		$box = new SecretBox( str_repeat( 'k', 32 ) );
		$a   = $box->seal( 'secret-bytes' );
		$b   = $box->seal( 'secret-bytes' );
		$this->assertNotSame( $a['c'], $b['c'] );
		$this->assertSame( 'secret-bytes', $box->open( $a ) );
		$this->assertStringNotContainsString( 'secret', $a['c'] );
		$this->assertFalse( $box->key_changed( $a ) );
	}

	public function test_other_key_cannot_open_and_is_detected(): void {
		$sealed = ( new SecretBox( str_repeat( 'a', 32 ) ) )->seal( 'x' );
		$other  = new SecretBox( str_repeat( 'b', 32 ) );
		$this->assertNull( $other->open( $sealed ) );
		$this->assertTrue( $other->key_changed( $sealed ) );
	}

	public function test_tampering_and_garbage(): void {
		$box    = new SecretBox( str_repeat( 'k', 32 ) );
		$sealed = $box->seal( 'payload' );
		$raw    = (string) base64_decode( $sealed['c'], true );
		$raw[0] = chr( ord( $raw[0] ) ^ 1 );
		$sealed['c'] = base64_encode( $raw );
		$this->assertNull( $box->open( $sealed ) );
		$this->assertNull( $box->open( 'string' ) );
		$this->assertNull( $box->open( array( 'n' => 'short', 'c' => 'x' ) ) );
		$this->assertNull( $box->open( null ) );
	}
}
