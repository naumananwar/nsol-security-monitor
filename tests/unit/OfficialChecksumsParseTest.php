<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Integrity\OfficialChecksums;

final class OfficialChecksumsParseTest extends TestCase {

	public function test_parses_single_and_multiple_hashes(): void {
		$a    = str_repeat( 'a', 64 );
		$b    = str_repeat( 'B', 64 );
		$json = json_encode(
			array(
				'plugin'  => 'x',
				'version' => '1.0',
				'files'   => array(
					'x.php'            => array( 'md5' => 'm', 'sha256' => $a ),
					'/assets\\app.js'  => array( 'sha256' => array( $a, $b ) ),
					'bad.php'          => array( 'sha256' => 'not-a-hash' ),
					'no-sha.php'       => array( 'md5' => 'm' ),
				),
			)
		);
		$out = OfficialChecksums::parse( (string) $json );
		$this->assertSame(
			array(
				'x.php'         => array( $a ),
				'assets/app.js' => array( $a, strtolower( $b ) ),
			),
			$out
		);
	}

	public function test_rejects_invalid_documents(): void {
		$this->assertNull( OfficialChecksums::parse( 'not json' ) );
		$this->assertNull( OfficialChecksums::parse( '{"error":"Not found"}' ) );
		$this->assertNull( OfficialChecksums::parse( '{"files":{}}' ) );
		$this->assertNull( OfficialChecksums::parse( '{"files":"x"}' ) );
	}
}
