<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Integrity\Scope;

final class ScopeTest extends TestCase {

	private static function scope( string $uploads = 'risky' ): Scope {
		$c = '/site/wp-content';
		return new Scope(
			array(
				'roots'      => array(
					array( 'path' => '/site', 'recursive' => true ),
					array( 'path' => '/wp-config.php', 'recursive' => false ),
				),
				'dirs'       => array(
					'abspath' => '/site',
					'content' => $c,
					'plugins' => $c . '/plugins',
					'mu'      => $c . '/mu-plugins',
					'themes'  => $c . '/themes',
					'uploads' => $c . '/uploads',
				),
				'custom'     => array( '/site/custom-app' ),
				'uploads'    => $uploads,
				'exclusions' => array(
					'prefixes' => array( $c . '/cache' ),
					'names'    => array( '*.log', '.DS_Store' ),
					'globs'    => array( 'wp-content/uploads/*/backup-*' ),
				),
				'dropins'    => array( 'object-cache.php', 'advanced-cache.php' ),
			)
		);
	}

	public function test_exclusions(): void {
		$s = self::scope();
		$this->assertTrue( $s->is_excluded( '/site/wp-content/cache' ) );
		$this->assertTrue( $s->is_excluded( '/site/wp-content/cache/page/x.html' ) );
		$this->assertFalse( $s->is_excluded( '/site/wp-content/cache-control.php' ) );
		$this->assertTrue( $s->is_excluded( '/site/wp-content/debug.log' ) );
		$this->assertTrue( $s->is_excluded( '/site/a/.DS_Store' ) );
		$this->assertTrue( $s->is_excluded( '/site/wp-content/uploads/2026/backup-1.zip' ) );
		$this->assertFalse( $s->is_excluded( '/site/wp-content/plugins/x/x.php' ) );
	}

	public function test_risky_upload_mode_tracks_only_risky_files(): void {
		$s = self::scope( 'risky' );
		$this->assertFalse( $s->wants_file( '/site/wp-content/uploads/2026/photo.jpg' ) );
		$this->assertTrue( $s->wants_file( '/site/wp-content/uploads/2026/shell.php' ) );
		$this->assertTrue( $s->wants_file( '/site/wp-content/uploads/2026/shell.php.jpg' ) );
		$this->assertTrue( $s->wants_file( '/site/wp-content/uploads/.htaccess' ) );
		$this->assertTrue( self::scope( 'all' )->wants_file( '/site/wp-content/uploads/2026/photo.jpg' ) );
	}

	public function test_contains(): void {
		$s = self::scope();
		$this->assertTrue( $s->contains( '/site/wp-content/plugins/x/x.php' ) );
		$this->assertTrue( $s->contains( '/wp-config.php' ) );
		$this->assertFalse( $s->contains( '/elsewhere/x.php' ) );
		$this->assertFalse( $s->contains( '/site/wp-content/cache/x.php' ) );
		$this->assertFalse( $s->contains( '/site/wp-content/uploads/a.jpg' ) );
	}

	public function test_classify(): void {
		$s = self::scope();
		$p = $s->classify( '/site/wp-content/plugins/akismet/akismet.php', array( 'akismet' => '5.3' ) );
		$this->assertSame( array( 'area' => 'plugin', 'source' => 'plugin:akismet', 'version' => '5.3', 'slug' => 'akismet' ), $p );
		$single = $s->classify( '/site/wp-content/plugins/hello.php', array( 'hello.php' => '1.7' ) );
		$this->assertSame( 'plugin:hello', $single['source'] );
		$this->assertSame( '1.7', $single['version'] );
		$this->assertSame( 'theme', $s->classify( '/site/wp-content/themes/t/style.css', array(), array( 't' => '2.0' ) )['area'] );
		$this->assertSame( '2.0', $s->classify( '/site/wp-content/themes/t/style.css', array(), array( 't' => '2.0' ) )['version'] );
		$this->assertSame( 'mu-plugin', $s->classify( '/site/wp-content/mu-plugins/loader.php' )['area'] );
		$this->assertSame( 'upload', $s->classify( '/site/wp-content/uploads/x.php' )['area'] );
		$this->assertSame( 'dropin', $s->classify( '/site/wp-content/object-cache.php' )['area'] );
		$this->assertSame( 'content', $s->classify( '/site/wp-content/index.php' )['area'] );
		$this->assertSame( 'custom', $s->classify( '/site/custom-app/app.php' )['area'] );
		$this->assertSame( 'config', $s->classify( '/site/.htaccess' )['area'] );
		$this->assertSame( 'config', $s->classify( '/wp-config.php' )['area'] );
	}

	public function test_relative_and_extension_helpers(): void {
		$s = self::scope();
		$this->assertSame( 'wp-content/x.php', $s->relative( '/site/wp-content/x.php' ) );
		$this->assertSame( 'x.php', $s->relative( '/elsewhere/x.php' ) );
		$this->assertSame( 'htaccess', Scope::extension( '/a/.htaccess' ) );
		$this->assertSame( 'php', Scope::extension( '/a/B.PHP' ) );
		$this->assertSame( '', Scope::extension( '/a/README' ) );
		$this->assertTrue( Scope::is_php( '/a/x.phtml' ) );
		$this->assertFalse( Scope::is_php( '/a/x.php.txt' ) );
	}
}
