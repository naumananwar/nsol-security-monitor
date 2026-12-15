<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Security\IpResolver;

/**
 * The IP resolver is a security boundary: spoofed headers must never be
 * trusted unless the TCP peer is a configured proxy.
 */
final class IpResolverTest extends TestCase {

	public function test_default_ignores_forwarded_headers(): void {
		$r = new IpResolver();
		$this->assertSame(
			'198.51.100.9',
			$r->resolve(
				array(
					'REMOTE_ADDR'          => '198.51.100.9',
					'HTTP_X_FORWARDED_FOR' => '1.1.1.1',
				)
			)
		);
	}

	public function test_untrusted_peer_cannot_spoof(): void {
		$r = new IpResolver( 'x_forwarded_for', array( '10.0.0.0/8' ) );
		$this->assertSame(
			'198.51.100.9',
			$r->resolve(
				array(
					'REMOTE_ADDR'          => '198.51.100.9',
					'HTTP_X_FORWARDED_FOR' => '1.1.1.1',
				)
			)
		);
	}

	public function test_xff_rightmost_untrusted_is_selected(): void {
		$r = new IpResolver( 'x_forwarded_for', array( '10.0.0.0/8' ) );
		// Client forged "6.6.6.6" at the left; real client is 203.0.113.5, then two internal proxies.
		$this->assertSame(
			'203.0.113.5',
			$r->resolve(
				array(
					'REMOTE_ADDR'          => '10.0.0.2',
					'HTTP_X_FORWARDED_FOR' => '6.6.6.6, 203.0.113.5, 10.0.0.7',
				)
			)
		);
	}

	public function test_malformed_chain_falls_back_to_peer(): void {
		$r = new IpResolver( 'x_forwarded_for', array( '10.0.0.0/8' ) );
		$this->assertSame(
			'10.0.0.2',
			$r->resolve(
				array(
					'REMOTE_ADDR'          => '10.0.0.2',
					'HTTP_X_FORWARDED_FOR' => '203.0.113.5, <script>',
				)
			)
		);
	}

	public function test_cloudflare_header_from_trusted_peer(): void {
		$r = new IpResolver( 'cloudflare', array( '173.245.48.0/20' ) );
		$this->assertSame(
			'2001:db8::5',
			$r->resolve(
				array(
					'REMOTE_ADDR'           => '173.245.48.10',
					'HTTP_CF_CONNECTING_IP' => '2001:db8::5',
				)
			)
		);
	}

	public function test_port_suffixes_are_stripped(): void {
		$r = new IpResolver( 'x_real_ip', array( '127.0.0.1' ) );
		$this->assertSame(
			'203.0.113.5',
			$r->resolve(
				array(
					'REMOTE_ADDR'    => '127.0.0.1',
					'HTTP_X_REAL_IP' => '203.0.113.5:4433',
				)
			)
		);
	}

	public function test_invalid_remote_addr_returns_empty(): void {
		$this->assertSame( '', ( new IpResolver() )->resolve( array( 'REMOTE_ADDR' => 'garbage' ) ) );
		$this->assertSame( '', ( new IpResolver() )->resolve( array() ) );
	}
}
