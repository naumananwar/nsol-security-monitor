<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Login\TwoFactor\BackupCodes;

final class BackupCodesTest extends TestCase {

	public function test_generate_format_and_uniqueness(): void {
		$codes = BackupCodes::generate();
		$this->assertCount( BackupCodes::COUNT, $codes );
		$this->assertSame( $codes, array_values( array_unique( $codes ) ) );
		foreach ( $codes as $c ) {
			$this->assertMatchesRegularExpression( '/^[a-z2-9]{5}-[a-z2-9]{5}$/', $c );
			$this->assertDoesNotMatchRegularExpression( '/[01ilo]/', $c, 'Ambiguous characters are excluded.' );
		}
	}

	public function test_find_normalizes_input(): void {
		$salt   = BackupCodes::new_salt();
		$codes  = array( 'abcde-fghjk', 'mnpqr-stuvw' );
		$hashes = array_map( static fn( $c ) => BackupCodes::hash( $c, $salt ), $codes );
		$this->assertSame( 1, BackupCodes::find( $hashes, ' MNPQR STUVW ', $salt ) );
		$this->assertSame( 0, BackupCodes::find( $hashes, 'abcdefghjk', $salt ) );
		$this->assertNull( BackupCodes::find( $hashes, 'abcde-fghjx', $salt ) );
		$this->assertNull( BackupCodes::find( $hashes, 'abc', $salt ) );
		$this->assertNull( BackupCodes::find( $hashes, 'abcde-fghjk', BackupCodes::new_salt() ) );
	}

	public function test_hash_is_not_the_code(): void {
		$h = BackupCodes::hash( 'abcde-fghjk', 'salt' );
		$this->assertSame( 64, strlen( $h ) );
		$this->assertStringNotContainsString( 'abcde', $h );
	}
}
