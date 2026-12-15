<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Security\Cidr;

final class CidrTest extends TestCase {

	/** @return array<string, array{string, bool}> */
	public static function validity(): array {
		return array(
			'ipv4'            => array( '192.168.1.10', true ),
			'ipv4 cidr'       => array( '10.0.0.0/8', true ),
			'ipv4 /32'        => array( '1.2.3.4/32', true ),
			'ipv4 /33'        => array( '1.2.3.4/33', false ),
			'ipv6'            => array( '2001:db8::1', true ),
			'ipv6 cidr'       => array( '2001:db8::/32', true ),
			'ipv6 /129'       => array( '2001:db8::/129', false ),
			'negative prefix' => array( '10.0.0.0/-1', false ),
			'garbage'         => array( 'bad/ip', false ),
			'hostname'        => array( 'example.com', false ),
			'empty'           => array( '', false ),
			'injection'       => array( "10.0.0.0/8'; DROP", false ),
		);
	}

	#[DataProvider( 'validity' )]
	public function test_is_valid( string $entry, bool $expected ): void {
		$this->assertSame( $expected, Cidr::is_valid( $entry ) );
	}

	/** @return array<string, array{string, string, bool}> */
	public static function containment(): array {
		return array(
			'inside /8'          => array( '10.0.0.0/8', '10.200.3.4', true ),
			'outside /8'         => array( '10.0.0.0/8', '11.0.0.1', false ),
			'inside /20 partial' => array( '172.16.16.0/20', '172.16.31.255', true ),
			'outside /20 partial'=> array( '172.16.16.0/20', '172.16.32.0', false ),
			'/0 matches all v4'  => array( '0.0.0.0/0', '8.8.8.8', true ),
			'exact ip'           => array( '1.2.3.4', '1.2.3.4', true ),
			'exact ip miss'      => array( '1.2.3.4', '1.2.3.5', false ),
			'ipv6 inside'        => array( '2001:db8::/32', '2001:db8:ffff::1', true ),
			'ipv6 outside'       => array( '2001:db8::/32', '2001:db9::1', false ),
			'mixed families'     => array( '10.0.0.0/8', '::ffff:10.0.0.1', false ),
			'invalid ip'         => array( '10.0.0.0/8', 'nope', false ),
		);
	}

	#[DataProvider( 'containment' )]
	public function test_contains( string $range, string $ip, bool $expected ): void {
		$this->assertSame( $expected, Cidr::contains( $range, $ip ) );
	}

	public function test_anonymize(): void {
		$this->assertSame( '203.0.113.0', Cidr::anonymize( '203.0.113.77' ) );
		$this->assertSame( '2001:db8:abcd::', Cidr::anonymize( '2001:db8:abcd:12:34:56:78:9' ) );
		$this->assertSame( '', Cidr::anonymize( 'invalid' ) );
	}
}
