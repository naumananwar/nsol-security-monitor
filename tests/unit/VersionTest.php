<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Vulnerabilities\Version;

final class VersionTest extends TestCase {

	public function test_normalize(): void {
		$this->assertSame( '1.2.3', Version::normalize( 'v1.2.3' ) );
		$this->assertSame( '6.4-beta1', Version::normalize( '6.4-Beta1' ) );
		$this->assertSame( '2', Version::normalize( ' 2 ' ) );
		$this->assertNull( Version::normalize( '' ) );
		$this->assertNull( Version::normalize( 'trunk' ) );
		$this->assertNull( Version::normalize( 'dev-main' ) );
		$this->assertNull( Version::normalize( '1.2 beta' ) );
	}

	public function test_compare(): void {
		$this->assertSame( 0, Version::compare( '1.2', '1.2.0' ) );
		$this->assertSame( -1, Version::compare( '1.2.9', '1.2.10' ) );
		$this->assertSame( 1, Version::compare( '10.0', '9.9.9' ) );
		$this->assertSame( 1, Version::compare( '2.0', '2.0-beta1' ) );
		$this->assertSame( -1, Version::compare( '2.0-beta1', '2.0-rc1' ) );
		$this->assertSame( -1, Version::compare( '4.4.2', '4.4.2.1' ) );
		$this->assertNull( Version::compare( '1.0', 'trunk' ) );
	}

	public function test_in_range_bounds(): void {
		// <= 4.4.2
		$this->assertTrue( Version::in_range( '4.4.2', '*', true, '4.4.2', true ) );
		$this->assertFalse( Version::in_range( '4.4.3', '*', true, '4.4.2', true ) );
		// < 4.4.2 (exclusive): the fixed version itself is not affected.
		$this->assertFalse( Version::in_range( '4.4.2', '*', true, '4.4.2', false ) );
		$this->assertTrue( Version::in_range( '4.4.1', '*', true, '4.4.2', false ) );
		// >= 2.0, < 3.0
		$this->assertFalse( Version::in_range( '1.9', '2.0', true, '3.0', false ) );
		$this->assertTrue( Version::in_range( '2.0', '2.0', true, '3.0', false ) );
		$this->assertFalse( Version::in_range( '2.0', '2.0', false, '3.0', false ) );
		// Any version.
		$this->assertTrue( Version::in_range( '99.1', '*', true, '*', true ) );
		// Pre-release of the fixed version is still affected.
		$this->assertTrue( Version::in_range( '3.0-rc1', '*', true, '3.0', false ) );
	}

	public function test_unknown_versions_are_never_safe(): void {
		$this->assertNull( Version::in_range( 'trunk', '*', true, '2.0', true ) );
		$this->assertNull( Version::in_range( '1.0', 'dev-trunk', true, '2.0', true ) );
		$ranges = array(
			array( 'from' => 'dev-trunk', 'from_inclusive' => true, 'to' => '2.0', 'to_inclusive' => false ),
			array( 'from' => '5.0', 'from_inclusive' => true, 'to' => '6.0', 'to_inclusive' => false ),
		);
		$this->assertNull( Version::affected( '1.0', $ranges ), 'Undecidable and outside the decidable range: unknown, not safe.' );
		$this->assertTrue( Version::affected( '5.5', $ranges ), 'A decidable match wins.' );
		$this->assertNull( Version::affected( 'custom-build', $ranges ) );
	}

	public function test_affected_and_fixed(): void {
		$ranges = array(
			array( 'from' => '5.0', 'from_inclusive' => true, 'to' => '5.40', 'to_inclusive' => true ),
			array( 'from' => '5.45', 'from_inclusive' => true, 'to' => '5.47.0', 'to_inclusive' => true ),
		);
		$this->assertTrue( Version::affected( '5.47.0', $ranges ) );
		$this->assertFalse( Version::affected( '5.42', $ranges ) );
		$this->assertFalse( Version::affected( '5.47.1', $ranges ) );
		$this->assertFalse( Version::affected( '4.9', $ranges ) );
		$this->assertFalse( Version::affected( '1.0', array() ) );
	}

	public function test_recommended_fix(): void {
		$this->assertSame( '5.47.1', Version::recommended_fix( '5.47.0', array( '5.41', '5.47.1', '6.0' ) ) );
		$this->assertSame( '5.41', Version::recommended_fix( '5.10', array( '6.0', '5.41', '5.47.1' ) ) );
		$this->assertSame( '', Version::recommended_fix( '7.0', array( '5.41', '6.0' ) ) );
		$this->assertSame( '', Version::recommended_fix( '1.0', array() ) );
		$this->assertSame( '2.0', Version::recommended_fix( '1.0', array( 'not-a-version', '2.0' ) ) );
	}

	public function test_describe(): void {
		$this->assertSame( '*', Version::describe( array( 'from' => '*', 'from_inclusive' => true, 'to' => '*', 'to_inclusive' => true ) ) );
		$this->assertSame( '<= 4.4.2', Version::describe( array( 'from' => '*', 'from_inclusive' => true, 'to' => '4.4.2', 'to_inclusive' => true ) ) );
		$this->assertSame( '< 3.0', Version::describe( array( 'from' => '*', 'from_inclusive' => true, 'to' => '3.0', 'to_inclusive' => false ) ) );
		$this->assertSame( '>= 2.0, < 3.0', Version::describe( array( 'from' => '2.0', 'from_inclusive' => true, 'to' => '3.0', 'to_inclusive' => false ) ) );
		$this->assertSame( '1.5', Version::describe( array( 'from' => '1.5', 'from_inclusive' => true, 'to' => '1.5', 'to_inclusive' => true ) ) );
	}
}
