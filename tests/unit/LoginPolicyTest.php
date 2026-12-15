<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use Brain\Monkey;
use Brain\Monkey\Functions;
use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Login\LoginMonitor;
use NsolSecurityMonitor\Login\LoginPolicy;

final class LoginPolicyTest extends TestCase {

	protected function setUp(): void {
		parent::setUp();
		Monkey\setUp();
		Functions\stubTranslationFunctions();
	}

	protected function tearDown(): void {
		Monkey\tearDown();
		parent::tearDown();
	}

	public function test_ip_key(): void {
		$this->assertSame( '203.0.113.7', LoginPolicy::ip_key( '203.0.113.7' ) );
		$this->assertSame( '2001:db8:1:2::/64', LoginPolicy::ip_key( '2001:db8:1:2:aaaa:bbbb:cccc:dddd' ) );
		$this->assertSame( LoginPolicy::ip_key( '2001:db8:1:2::1' ), LoginPolicy::ip_key( '2001:db8:1:2:ffff::9' ) );
		$this->assertNotSame( LoginPolicy::ip_key( '2001:db8:1:2::1' ), LoginPolicy::ip_key( '2001:db8:1:3::1' ) );
		$this->assertSame( '198.51.100.4', LoginPolicy::ip_key( '::ffff:198.51.100.4' ) );
		$this->assertSame( '', LoginPolicy::ip_key( 'not-an-ip' ) );
		$this->assertSame( '', LoginPolicy::ip_key( '' ) );
	}

	public function test_escalating_durations(): void {
		$p = new LoginPolicy( true, 5, 900, 900, 86400 );
		$this->assertSame( 1, LoginPolicy::level_for( 0 ) );
		$this->assertSame( 2, LoginPolicy::level_for( 1 ) );
		$this->assertSame( 3, LoginPolicy::level_for( 2 ) );
		$this->assertSame( 3, LoginPolicy::level_for( 9 ) );
		$this->assertSame( 900, $p->duration( 1 ) );
		$this->assertSame( 3600, $p->duration( 2 ) );
		$this->assertSame( 86400, $p->duration( 3 ) );
		// A "long" lockout shorter than the normal one never shortens it.
		$odd = new LoginPolicy( true, 5, 900, 7200, 3600 );
		$this->assertSame( 7200, $odd->duration( 2 ) );
		$this->assertSame( 7200, $odd->duration( 3 ) );
	}

	public function test_username_delay_is_capped(): void {
		$p = new LoginPolicy( true, 5, 900, 900, 86400, 5 );
		$this->assertSame( 0, $p->user_delay( 4 ) );
		$this->assertSame( 2, $p->user_delay( 5 ) );
		$this->assertSame( 4, $p->user_delay( 6 ) );
		$this->assertSame( 32, $p->user_delay( 9 ) );
		$this->assertSame( LoginPolicy::MAX_USER_DELAY, $p->user_delay( 10 ) );
		$this->assertSame( LoginPolicy::MAX_USER_DELAY, $p->user_delay( 500 ) );
	}

	public function test_allowlist(): void {
		$p = new LoginPolicy( true, 5, 900, 900, 86400, 5, array( '10.0.0.0/8', '2001:db8::/32', '192.0.2.1' ) );
		$this->assertTrue( $p->is_allowlisted( '10.20.30.40' ) );
		$this->assertTrue( $p->is_allowlisted( '192.0.2.1' ) );
		$this->assertTrue( $p->is_allowlisted( '2001:db8:ffff::1' ) );
		$this->assertFalse( $p->is_allowlisted( '192.0.2.2' ) );
		$this->assertFalse( $p->is_allowlisted( '' ) );
	}

	public function test_monitor_helpers(): void {
		$this->assertSame( '203.0.0.0/16', LoginMonitor::network( '203.0.113.7' ) );
		$this->assertSame( '20010db8::/32', LoginMonitor::network( '2001:db8:1::1' ) );
		$this->assertSame( '', LoginMonitor::network( 'bogus' ) );
		$this->assertSame( array( 'c', 'a', 'b' ), LoginMonitor::remember( array( 'a', 'b', 'c' ), 'c', 5 ) );
		$this->assertSame( array( 'd', 'a' ), LoginMonitor::remember( array( 'a', 'b', 'c' ), 'd', 2 ) );
		$this->assertSame( array( 'a' ), LoginMonitor::remember( array( 'a' ), '', 2 ) );
		$this->assertSame( array( 'Firefox', 'Windows' ), LoginMonitor::device_parts( 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0' ) );
		$this->assertSame( 'Firefox on Windows', LoginMonitor::device_label( 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0' ) );
		$this->assertSame( 'Chrome on macOS', LoginMonitor::device_label( 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36' ) );
		$this->assertSame( 'Safari on iOS', LoginMonitor::device_label( 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1' ) );
		$this->assertSame( 'Edge on Windows', LoginMonitor::device_label( 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36 Edg/130.0' ) );
	}
}
