<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use Brain\Monkey;
use Brain\Monkey\Functions;
use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Quarantine\Vault;

/**
 * Vault round trip, integrity and storage format, against a real temp folder.
 */
final class VaultTest extends TestCase {

	private string $dir;
	private string $src;

	protected function setUp(): void {
		parent::setUp();
		Monkey\setUp();
		Functions\stubTranslationFunctions();
		$this->dir = sys_get_temp_dir() . '/nsolsm-vault-test-' . bin2hex( random_bytes( 4 ) );
		mkdir( $this->dir, 0700 );
		$this->src = sys_get_temp_dir() . '/nsolsm-vault-src-' . bin2hex( random_bytes( 4 ) ) . '.php';
		$dir       = $this->dir;
		Functions\when( 'get_site_option' )->alias( static fn( $name ) => Vault::OPTION === $name ? array( 'dir' => $dir, 'outside' => true ) : false );
		Functions\when( 'is_wp_error' )->alias( static fn( $v ) => $v instanceof \WP_Error );
		Functions\when( 'wp_is_writable' )->alias( 'is_writable' );
		Functions\when( 'wp_generate_uuid4' )->alias( static fn() => vsprintf( '%s%s-%s-%s-%s-%s%s%s', str_split( bin2hex( random_bytes( 16 ) ), 4 ) ) );
		Functions\when( 'wp_json_encode' )->alias( 'json_encode' );
		Functions\when( 'wp_delete_file' )->alias( static function ( $f ) { // phpcs:ignore
			if ( is_file( $f ) ) {
				unlink( $f );
			}
		} );
	}

	protected function tearDown(): void {
		foreach ( (array) glob( $this->dir . '/{,.}*', GLOB_BRACE ) as $f ) {
			if ( is_string( $f ) && is_file( $f ) ) {
				unlink( $f );
			}
		}
		@rmdir( $this->dir );
		@unlink( $this->src );
		Monkey\tearDown();
		parent::tearDown();
	}

	private function store( string $content, array $meta = array() ): array {
		file_put_contents( $this->src, $content );
		$res = ( new Vault() )->store( $this->src, $meta + array( 'original_path' => 'wp-content/uploads/x.php' ) );
		$this->assertIsArray( $res );
		return $res;
	}

	public function test_round_trip_multi_chunk_and_metadata(): void {
		$content = random_bytes( 200000 ) . '<?php echo "x";';
		$res     = $this->store( $content, array( 'rule_id' => 'NSM-TEST-0001' ) );
		$this->assertTrue( Vault::valid_name( $res['file'] ) );
		$this->assertSame( hash( 'sha256', $content ), $res['sha256'] );
		$this->assertSame( strlen( $content ), $res['size'] );

		$out  = '';
		$read = ( new Vault() )->read(
			$res['file'],
			static function ( string $chunk ) use ( &$out ): bool {
				$out .= $chunk;
				return true;
			}
		);
		$this->assertIsArray( $read );
		$this->assertSame( $content, $out );
		$this->assertSame( $res['sha256'], $read['sha256'] );
		$this->assertSame( 'NSM-TEST-0001', $read['meta']['rule_id'] );
		$this->assertSame( $res['vault_sha256'], hash_file( 'sha256', $this->dir . '/' . $res['file'] ) );
	}

	public function test_stored_file_is_encrypted_and_inert(): void {
		$res = $this->store( "<?php system('id'); // MARKER-PLAIN" );
		$raw = (string) file_get_contents( $this->dir . '/' . $res['file'] );
		$this->assertStringStartsWith( "WDLQ\x01", $raw );
		$this->assertStringNotContainsString( 'MARKER-PLAIN', $raw );
		$this->assertStringNotContainsString( '<?php', $raw );
		$this->assertStringNotContainsString( '.', $res['file'], 'Vault files have no extension.' );
		$this->assertFileExists( $this->dir . '/.htaccess' );
		$this->assertFileExists( $this->dir . '/index.php' );
		$this->assertStringStartsWith( '<?php exit; ?>', (string) file_get_contents( $this->dir . '/key.php' ) );
		$this->assertSame( array(), glob( $this->dir . '/*.part' ) );
	}

	public function test_tampering_is_detected(): void {
		$res  = $this->store( str_repeat( 'abc', 1000 ) );
		$path = $this->dir . '/' . $res['file'];
		$raw  = (string) file_get_contents( $path );
		$pos  = strlen( $raw ) - 10;
		$raw[ $pos ] = chr( ord( $raw[ $pos ] ) ^ 1 );
		file_put_contents( $path, $raw );
		$read = ( new Vault() )->read( $res['file'] );
		$this->assertInstanceOf( \WP_Error::class, $read );
		$this->assertSame( 'nsolsm_vault_corrupt', $read->get_error_code() );
	}

	public function test_truncation_is_detected(): void {
		$res  = $this->store( random_bytes( 140000 ) );
		$path = $this->dir . '/' . $res['file'];
		$raw  = (string) file_get_contents( $path );
		file_put_contents( $path, substr( $raw, 0, (int) ( strlen( $raw ) * 0.6 ) ) );
		$read = ( new Vault() )->read( $res['file'] );
		$this->assertInstanceOf( \WP_Error::class, $read );
	}

	public function test_truncation_at_record_boundary_is_detected(): void {
		$res  = $this->store( random_bytes( 140000 ) );
		$path = $this->dir . '/' . $res['file'];
		$raw  = (string) file_get_contents( $path );
		// Walk the records and drop the last (FINAL) one, keeping a well-formed prefix.
		$pos  = 8 + SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES;
		$last = $pos;
		while ( $pos < strlen( $raw ) ) {
			$last = $pos;
			$len  = unpack( 'N', substr( $raw, $pos, 4 ) )[1];
			$pos += 4 + $len;
		}
		$this->assertSame( strlen( $raw ), $pos, 'Record walk matches the file format.' );
		file_put_contents( $path, substr( $raw, 0, $last ) );
		$this->assertInstanceOf( \WP_Error::class, ( new Vault() )->read( $res['file'] ) );
	}

	public function test_wrong_key_cannot_decrypt(): void {
		$res = $this->store( 'payload' );
		unlink( $this->dir . '/key.php' );
		file_put_contents( $this->dir . '/key.php', "<?php exit; ?>\n" . base64_encode( sodium_crypto_secretstream_xchacha20poly1305_keygen() ) . "\n" );
		$read = ( new Vault() )->read( $res['file'] );
		$this->assertInstanceOf( \WP_Error::class, $read );
	}

	public function test_names_are_validated_against_traversal(): void {
		$this->assertFalse( Vault::valid_name( '../key.php' ) );
		$this->assertFalse( Vault::valid_name( 'key.php' ) );
		$this->assertFalse( Vault::valid_name( str_repeat( 'a', 31 ) ) );
		$this->assertFalse( Vault::valid_name( str_repeat( 'A', 32 ) ) );
		$this->assertTrue( Vault::valid_name( str_repeat( 'a', 32 ) ) );
		$read = ( new Vault() )->read( '../../etc/passwd' );
		$this->assertInstanceOf( \WP_Error::class, $read );
		$this->assertFalse( ( new Vault() )->exists( '../key' ) );
	}

	public function test_extract_refuses_existing_destination(): void {
		$res  = $this->store( 'restored body' );
		$dest = sys_get_temp_dir() . '/nsolsm-vault-dest-' . bin2hex( random_bytes( 4 ) );
		file_put_contents( $dest, 'existing' );
		$out = ( new Vault() )->extract( $res['file'], $dest );
		$this->assertInstanceOf( \WP_Error::class, $out );
		$this->assertSame( 'existing', file_get_contents( $dest ) );
		unlink( $dest );
		$out = ( new Vault() )->extract( $res['file'], $dest );
		$this->assertIsArray( $out );
		$this->assertSame( 'restored body', file_get_contents( $dest ) );
		unlink( $dest );
	}
}
