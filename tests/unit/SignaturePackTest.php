<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Detection\Signatures\SignaturePack;
use NsolSecurityMonitor\Scanner\Classification;

final class SignaturePackTest extends TestCase {

	private string $secret;

	private string $public;

	protected function setUp(): void {
		$pair         = sodium_crypto_sign_keypair();
		$this->secret = sodium_crypto_sign_secretkey( $pair );
		$this->public = sodium_crypto_sign_publickey( $pair );
	}

	/**
	 * @param list<array<string, mixed>> $sigs Signatures.
	 * @return array{0: string, 1: string} json, signature
	 */
	private function pack( array $sigs, int $engine_min = 1 ): array {
		$raw = (string) json_encode( array( 'version' => 'test.1', 'created_at' => '2026-01-01T00:00:00Z', 'engine_min' => $engine_min, 'signatures' => $sigs ) );
		return array( $raw, sodium_crypto_sign_detached( $raw, $this->secret ) );
	}

	/** @return array<string, mixed> */
	private static function rule( array $overrides = array() ): array {
		return array_merge(
			array(
				'id'                 => 'NSM-TEST-0100',
				'name'               => 'Test rule',
				'category'           => 'test',
				'severity'           => 'high',
				'confidence'         => 95,
				'classification'     => 'known_malware',
				'pattern'            => '/evil_marker_[0-9]+/',
				'description'        => 'd',
				'recommended_action' => 'r',
			),
			$overrides
		);
	}

	public function test_valid_pack_loads(): void {
		[ $gz, $sig ] = $this->pack( array( self::rule() ) );
		$pack         = SignaturePack::from_bytes( $gz, $sig, $this->public );
		$this->assertTrue( $pack->is_valid() );
		$this->assertSame( 'test.1', $pack->version() );
		$this->assertCount( 1, $pack->signatures() );
		$this->assertSame( Classification::KNOWN_MALWARE, $pack->signatures()[0]->classification );
	}

	public function test_tampered_pack_is_rejected(): void {
		[ $gz, $sig ] = $this->pack( array( self::rule() ) );
		$tampered     = str_replace( 'evil_marker', 'never_match', $gz );
		$pack         = SignaturePack::from_bytes( $tampered, $sig, $this->public );
		$this->assertFalse( $pack->is_valid() );
		$this->assertSame( 'signature_invalid', $pack->error() );
		$this->assertSame( array(), $pack->signatures() );
	}

	public function test_wrong_key_is_rejected(): void {
		[ $gz, $sig ] = $this->pack( array( self::rule() ) );
		$other        = sodium_crypto_sign_publickey( sodium_crypto_sign_keypair() );
		$this->assertSame( 'signature_invalid', SignaturePack::from_bytes( $gz, $sig, $other )->error() );
	}

	public function test_malformed_signature_is_rejected(): void {
		[ $gz ] = $this->pack( array( self::rule() ) );
		$this->assertSame( 'bad_signature_format', SignaturePack::from_bytes( $gz, 'short', $this->public )->error() );
	}

	public function test_newer_engine_requirement_is_rejected(): void {
		[ $gz, $sig ] = $this->pack( array( self::rule() ), 99 );
		$this->assertSame( 'engine_too_old', SignaturePack::from_bytes( $gz, $sig, $this->public )->error() );
	}

	public function test_code_executing_modifier_and_bad_patterns_are_dropped(): void {
		[ $gz, $sig ] = $this->pack(
			array(
				self::rule( array( 'id' => 'NSM-TEST-0101', 'pattern' => '/x/e' ) ),
				self::rule( array( 'id' => 'NSM-TEST-0102', 'pattern' => '#x#i' ) ),
				self::rule( array( 'id' => 'NSM-TEST-0103', 'pattern' => '/(unclosed/' ) ),
				self::rule( array( 'id' => 'not-an-id' ) ),
				self::rule( array( 'id' => 'NSM-TEST-0104' ) ),
			)
		);
		$pack = SignaturePack::from_bytes( $gz, $sig, $this->public );
		$this->assertTrue( $pack->is_valid() );
		$this->assertSame( array( 'NSM-TEST-0104' ), array_map( static fn( $s ) => $s->id, $pack->signatures() ) );
		$this->assertSame( array( 'NSM-TEST-0101', 'NSM-TEST-0102', 'NSM-TEST-0103', 'not-an-id' ), $pack->rejected() );
	}

	public function test_low_confidence_malware_claim_is_downgraded(): void {
		[ $gz, $sig ] = $this->pack( array( self::rule( array( 'confidence' => 80 ) ) ) );
		$this->assertSame( Classification::SUSPICIOUS_STRONG, SignaturePack::from_bytes( $gz, $sig, $this->public )->signatures()[0]->classification );
	}

	public function test_bundled_pack_verifies(): void {
		$dir  = dirname( __DIR__, 2 ) . '/data/';
		$pack = SignaturePack::load( $dir . 'signatures.json', $dir . 'signatures.json.sig' );
		$this->assertTrue( $pack->is_valid(), (string) $pack->error() );
		$this->assertGreaterThan( 20, count( $pack->signatures() ) );
		$this->assertSame( array(), $pack->rejected() );
	}
}
