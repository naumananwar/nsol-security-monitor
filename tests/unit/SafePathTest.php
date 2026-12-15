<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Security\SafePath;

final class SafePathTest extends TestCase {

	private string $root;

	private string $outside;

	protected function setUp(): void {
		$base          = sys_get_temp_dir() . '/nsolsm-safepath-' . bin2hex( random_bytes( 4 ) );
		$this->root    = $base . '/site';
		$this->outside = $base . '/secret';
		mkdir( $this->root . '/wp-content', 0777, true );
		mkdir( $this->outside, 0777, true );
		file_put_contents( $this->root . '/wp-content/file.php', '<?php' );
		file_put_contents( $this->outside . '/passwd', 'x' );
	}

	protected function tearDown(): void {
		$base = dirname( $this->root );
		exec( 'rm -rf ' . escapeshellarg( $base ) );
	}

	/** @return array<string, array{string}> */
	public static function unsafe_syntax(): array {
		return array(
			'phar'     => array( 'phar:///tmp/evil.phar/x' ),
			'php'      => array( 'php://filter/resource=wp-config.php' ),
			'data'     => array( 'data:text/plain,hello' ),
			'zip'      => array( 'zip:///tmp/a.zip#x' ),
			'http'     => array( 'http://evil.test/x' ),
			'null'     => array( "/var/www/file.php\0.jpg" ),
			'empty'    => array( '' ),
			'too long' => array( str_repeat( 'a', 5000 ) ),
		);
	}

	#[DataProvider( 'unsafe_syntax' )]
	public function test_rejects_unsafe_syntax( string $path ): void {
		$this->assertFalse( SafePath::is_syntactically_safe( $path ) );
	}

	public function test_resolves_file_inside_root(): void {
		$this->assertSame( realpath( $this->root . '/wp-content/file.php' ), SafePath::resolve_within( $this->root . '/wp-content/file.php', array( $this->root ) ) );
	}

	public function test_blocks_traversal(): void {
		$this->assertNull( SafePath::resolve_within( $this->root . '/wp-content/../../secret/passwd', array( $this->root ) ) );
	}

	public function test_blocks_symlink_escape(): void {
		if ( ! function_exists( 'symlink' ) ) {
			$this->markTestSkipped( 'symlink unavailable' );
		}
		symlink( $this->outside . '/passwd', $this->root . '/wp-content/link' );
		$this->assertNull( SafePath::resolve_within( $this->root . '/wp-content/link', array( $this->root ) ) );
	}

	public function test_blocks_sibling_prefix_confusion(): void {
		// "/tmp/x/site-evil" must not count as inside "/tmp/x/site".
		mkdir( $this->root . '-evil' );
		file_put_contents( $this->root . '-evil/f', 'x' );
		$this->assertNull( SafePath::resolve_within( $this->root . '-evil/f', array( $this->root ) ) );
		exec( 'rm -rf ' . escapeshellarg( $this->root . '-evil' ) );
	}

	public function test_new_path_validation(): void {
		$this->assertNotNull( SafePath::resolve_new_within( $this->root . '/wp-content/new.php', array( $this->root ) ) );
		$this->assertNull( SafePath::resolve_new_within( $this->root . '/wp-content/missing-dir/new.php', array( $this->root ) ) );
		$this->assertNull( SafePath::resolve_new_within( $this->outside . '/new.php', array( $this->root ) ) );
		$this->assertNull( SafePath::resolve_new_within( $this->root . '/wp-content/..', array( $this->root ) ) );
	}
}
