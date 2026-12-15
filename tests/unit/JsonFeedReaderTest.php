<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Vulnerabilities\JsonFeedReader;

final class JsonFeedReaderTest extends TestCase {

	/** @var list<string> */
	private array $files = array();

	protected function tearDown(): void {
		foreach ( $this->files as $f ) {
			@unlink( $f );
		}
		parent::tearDown();
	}

	private function file( string $content ): string {
		$f             = tempnam( sys_get_temp_dir(), 'wdlfeed' );
		$this->files[] = $f;
		file_put_contents( $f, $content );
		return $f;
	}

	/**
	 * Read everything, stopping after every $stop_every entries, and resume.
	 *
	 * @return array{entries: array<string, mixed>, parts: int, error: string}
	 */
	private function read_all( string $file, int $stop_every ): array {
		$entries = array();
		$offset  = 0;
		$parts   = 0;
		do {
			++$parts;
			$n      = 0;
			$reader = new JsonFeedReader( $file );
			$res    = $reader->read(
				$offset,
				function ( string $k, string $raw ) use ( &$entries ): void {
					$this->assertArrayNotHasKey( $k, $entries, 'No entry is delivered twice across resumes.' );
					$entries[ $k ] = json_decode( $raw, true );
				},
				static function () use ( &$n, $stop_every ): bool {
					return ++$n >= $stop_every;
				}
			);
			$offset = $res['offset'];
		} while ( ! $res['done'] && '' === $res['error'] && $parts < 10000 );
		return array(
			'entries' => $entries,
			'parts'   => $parts,
			'error'   => $res['error'],
		);
	}

	public function test_reads_all_entries_with_tricky_strings(): void {
		$data = array(
			'a' => array( 'title' => 'Braces { } [ ] and "quotes"', 'n' => 1 ),
			'b' => array( 'title' => "Backslash \\ end\\", 'list' => array( 1, 2, array( 'x' => '}' ) ) ),
			'c' => 'plain string',
			'd' => 42,
			'e' => null,
			'f' => array( 'unicode' => "Caf\u{e9} \u{1F512}" ),
		);
		$file = $this->file( json_encode( $data, JSON_PRETTY_PRINT ) );
		$out  = $this->read_all( $file, PHP_INT_MAX );
		$this->assertSame( '', $out['error'] );
		$this->assertSame( $data, $out['entries'] );
	}

	public function test_resume_at_offsets_delivers_each_entry_once(): void {
		$data = array();
		for ( $i = 0; $i < 500; $i++ ) {
			$data[ "id-$i" ] = array( 'i' => $i, 'text' => str_repeat( 'x"y\\', $i % 7 ) );
		}
		$file = $this->file( json_encode( $data ) );
		$out  = $this->read_all( $file, 7 );
		$this->assertSame( '', $out['error'] );
		$this->assertGreaterThan( 50, $out['parts'] );
		$this->assertSame( $data, $out['entries'] );
	}

	public function test_bom_and_whitespace(): void {
		$file = $this->file( "\xEF\xBB\xBF  \n {\"k\": {\"v\": 1}} \n" );
		$out  = $this->read_all( $file, PHP_INT_MAX );
		$this->assertSame( '', $out['error'] );
		$this->assertSame( array( 'k' => array( 'v' => 1 ) ), $out['entries'] );
	}

	public function test_empty_object(): void {
		$out = $this->read_all( $this->file( '{}' ), PHP_INT_MAX );
		$this->assertSame( '', $out['error'] );
		$this->assertSame( array(), $out['entries'] );
	}

	public function test_truncated_download_is_an_error(): void {
		$json = json_encode( array( 'a' => array( 'x' => 1 ), 'b' => array( 'y' => str_repeat( 'z', 100 ) ) ) );
		foreach ( array( 10, 20, strlen( $json ) - 1 ) as $cut ) {
			$out = $this->read_all( $this->file( substr( $json, 0, $cut ) ), PHP_INT_MAX );
			$this->assertNotSame( '', $out['error'], "Cut at $cut must fail." );
		}
	}

	public function test_not_an_object(): void {
		$out = $this->read_all( $this->file( '[1,2,3]' ), PHP_INT_MAX );
		$this->assertNotSame( '', $out['error'] );
		$out = $this->read_all( $this->file( '<html>Error</html>' ), PHP_INT_MAX );
		$this->assertNotSame( '', $out['error'] );
	}

	public function test_missing_file(): void {
		$reader = new JsonFeedReader( sys_get_temp_dir() . '/nsolsm-no-such-file.json' );
		$res    = $reader->read( 0, static function (): void {}, static fn() => false );
		$this->assertFalse( $res['done'] );
		$this->assertNotSame( '', $res['error'] );
	}
}
