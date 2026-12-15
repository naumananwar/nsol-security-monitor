<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Login\TwoFactor\Totp;

final class TotpTest extends TestCase {

	private const RFC_SECRET = '12345678901234567890';

	/**
	 * RFC 6238 appendix B (SHA1), last 6 of the 8 published digits.
	 *
	 * @return array<string, array{int, string}>
	 */
	public static function rfc_vectors(): array {
		return array(
			'59'          => array( 59, '287082' ),
			'1111111109'  => array( 1111111109, '081804' ),
			'1111111111'  => array( 1111111111, '050471' ),
			'1234567890'  => array( 1234567890, '005924' ),
			'2000000000'  => array( 2000000000, '279037' ),
			'20000000000' => array( 20000000000, '353130' ),
		);
	}

	/**
	 * @dataProvider rfc_vectors
	 */
	public function test_rfc6238_vectors( int $time, string $expected ): void {
		$this->assertSame( $expected, Totp::code( self::RFC_SECRET, Totp::counter( $time ) ) );
	}

	public function test_verify_accepts_one_step_drift_only(): void {
		$t    = 1111111111;
		$prev = Totp::code( self::RFC_SECRET, Totp::counter( $t ) - 1 );
		$next = Totp::code( self::RFC_SECRET, Totp::counter( $t ) + 1 );
		$old  = Totp::code( self::RFC_SECRET, Totp::counter( $t ) - 2 );
		$this->assertSame( Totp::counter( $t ) - 1, Totp::verify( self::RFC_SECRET, $prev, $t ) );
		$this->assertSame( Totp::counter( $t ) + 1, Totp::verify( self::RFC_SECRET, $next, $t ) );
		if ( $old !== $prev && $old !== $next && $old !== Totp::code( self::RFC_SECRET, Totp::counter( $t ) ) ) {
			$this->assertNull( Totp::verify( self::RFC_SECRET, $old, $t ) );
		}
	}

	public function test_replay_is_refused(): void {
		$t       = 1234567890;
		$code    = Totp::code( self::RFC_SECRET, Totp::counter( $t ) );
		$counter = Totp::verify( self::RFC_SECRET, $code, $t );
		$this->assertSame( Totp::counter( $t ), $counter );
		$this->assertNull( Totp::verify( self::RFC_SECRET, $code, $t, (int) $counter ) );
		$this->assertNull( Totp::verify( self::RFC_SECRET, $code, $t + 30, (int) $counter ) );
	}

	public function test_format_checks(): void {
		$t    = 59;
		$code = '287082';
		$this->assertNotNull( Totp::verify( self::RFC_SECRET, '287 082', $t ) );
		$this->assertNull( Totp::verify( self::RFC_SECRET, '28708', $t ) );
		$this->assertNull( Totp::verify( self::RFC_SECRET, '2870820', $t ) );
		$this->assertNull( Totp::verify( self::RFC_SECRET, 'abcdef', $t ) );
		$this->assertNull( Totp::verify( 'another secret 12345', $code, $t ) );
	}

	public function test_base32_round_trip_and_rfc4648_vector(): void {
		$this->assertSame( 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', Totp::base32_encode( self::RFC_SECRET ) );
		$this->assertSame( 'MZXW6YTBOI', Totp::base32_encode( 'foobar' ) );
		for ( $i = 0; $i < 20; $i++ ) {
			$bytes = random_bytes( 20 );
			$this->assertSame( $bytes, Totp::base32_decode( Totp::base32_encode( $bytes ) ) );
		}
		$this->assertSame( self::RFC_SECRET, Totp::base32_decode( 'gezd gnbv gy3t qojq gezd gnbv gy3t qojq' ) );
		$this->assertNull( Totp::base32_decode( 'not base32!' ) );
		$this->assertNull( Totp::base32_decode( '' ) );
	}

	public function test_uri(): void {
		$uri = Totp::uri( self::RFC_SECRET, 'jane', 'My: Site' );
		$this->assertSame( 'otpauth://totp/My%20Site:jane?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=My%20Site&algorithm=SHA1&digits=6&period=30', $uri );
	}
}
