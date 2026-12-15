<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use Brain\Monkey;
use Brain\Monkey\Functions;
use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Security\Redactor;
use NsolSecurityMonitor\Settings\Settings;

final class SettingsValidationTest extends TestCase {

	protected function setUp(): void {
		parent::setUp();
		Monkey\setUp();
		Functions\stubTranslationFunctions();
		Functions\when( 'sanitize_text_field' )->alias( static fn( $s ) => trim( strip_tags( (string) $s ) ) );
		Functions\when( 'is_email' )->alias( static fn( $e ) => false !== filter_var( $e, FILTER_VALIDATE_EMAIL ) ? $e : false );
	}

	protected function tearDown(): void {
		Monkey\tearDown();
		parent::tearDown();
	}

	public function test_bool(): void {
		$f = array( 'type' => 'bool' );
		$this->assertTrue( Settings::validate_field( $f, true ) );
		$this->assertTrue( Settings::validate_field( $f, '1' ) );
		$this->assertFalse( Settings::validate_field( $f, 'false' ) );
		$this->assertInstanceOf( \WP_Error::class, Settings::validate_field( $f, 'yes please' ) );
		$this->assertInstanceOf( \WP_Error::class, Settings::validate_field( $f, array() ) );
	}

	public function test_int_bounds(): void {
		$f = array(
			'type' => 'int',
			'min'  => 7,
			'max'  => 730,
		);
		$this->assertSame( 30, Settings::validate_field( $f, 30 ) );
		$this->assertSame( 30, Settings::validate_field( $f, '30' ) );
		$this->assertInstanceOf( \WP_Error::class, Settings::validate_field( $f, 3 ) );
		$this->assertInstanceOf( \WP_Error::class, Settings::validate_field( $f, 1000 ) );
		$this->assertInstanceOf( \WP_Error::class, Settings::validate_field( $f, '30abc' ) );
		$this->assertInstanceOf( \WP_Error::class, Settings::validate_field( $f, 3.5 ) );
	}

	public function test_enum(): void {
		$f = array(
			'type'    => 'enum',
			'options' => array(
				'a' => 'A',
				'b' => 'B',
			),
		);
		$this->assertSame( 'a', Settings::validate_field( $f, 'a' ) );
		$this->assertInstanceOf( \WP_Error::class, Settings::validate_field( $f, 'c' ) );
		$this->assertInstanceOf( \WP_Error::class, Settings::validate_field( $f, 0 ) );
	}

	public function test_ip_list(): void {
		$f = array(
			'type' => 'ip_list',
			'max'  => 3,
		);
		$this->assertSame( array( '10.0.0.0/8', '1.2.3.4' ), Settings::validate_field( $f, "10.0.0.0/8\n1.2.3.4\n\n10.0.0.0/8" ) );
		$this->assertInstanceOf( \WP_Error::class, Settings::validate_field( $f, array( '10.0.0.0/8', 'evil' ) ) );
		$this->assertInstanceOf( \WP_Error::class, Settings::validate_field( $f, array( '1.1.1.1', '2.2.2.2', '3.3.3.3', '4.4.4.4' ) ) );
	}

	public function test_email_list(): void {
		$f = array( 'type' => 'email_list' );
		$this->assertSame( array( 'a@example.com' ), Settings::validate_field( $f, 'A@example.com, a@example.com' ) );
		$this->assertInstanceOf( \WP_Error::class, Settings::validate_field( $f, 'not-an-email' ) );
	}

	public function test_string_is_sanitized_and_bounded(): void {
		$f   = array(
			'type' => 'string',
			'max'  => 5,
		);
		$out = Settings::validate_field( $f, '<b>hello world</b>' );
		$this->assertSame( 'hello', $out );
	}

	public function test_redactor_strips_secrets_and_bounds_size(): void {
		$out = Redactor::clean(
			array(
				'user'     => 'alice',
				'password' => 'hunter2',
				'api_key'  => 'abc',
				'nested'   => array( 'session_token' => 'x', 'ok' => 1 ),
				'long'     => str_repeat( 'a', 5000 ),
				'obj'      => new \stdClass(),
			)
		);
		$this->assertSame( 'alice', $out['user'] );
		$this->assertSame( '[redacted]', $out['password'] );
		$this->assertSame( '[redacted]', $out['api_key'] );
		$this->assertSame( '[redacted]', $out['nested']['session_token'] );
		$this->assertSame( 1, $out['nested']['ok'] );
		$this->assertSame( 1000, strlen( $out['long'] ) );
		$this->assertSame( '[stdClass]', $out['obj'] );
	}
}
