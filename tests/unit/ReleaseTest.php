<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Database\Migrator;
use NsolSecurityMonitor\Database\Tables;
use NsolSecurityMonitor\Detection\Signatures\PublicKey;
use NsolSecurityMonitor\Detection\Signatures\Signature;
use NsolSecurityMonitor\Detection\Signatures\SignaturePack;
use NsolSecurityMonitor\Jobs\Budget;
use NsolSecurityMonitor\Scanner\FileAnalyzer;

/**
 * Phase 11 release checks: the shipped signature pack, regression samples
 * for signatures added after scanner validation, the migration constant,
 * and CLI options that must not collide with WP-CLI global parameters.
 */
final class ReleaseTest extends TestCase {

	private static function shipped(): SignaturePack {
		$root = dirname( __DIR__, 2 );
		$raw  = (string) file_get_contents( $root . '/data/signatures.json' );
		$sig  = (string) base64_decode( trim( (string) file_get_contents( $root . '/data/signatures.json.sig' ) ), true );
		return SignaturePack::from_bytes( $raw, $sig, (string) base64_decode( PublicKey::ED25519, true ) );
	}

	private static function hits( Signature $s, string $code ): bool {
		return $s->prefilter_passes( strtolower( $code ) ) && 1 === preg_match( $s->pattern, $code );
	}

	public function test_shipped_pack_is_signed_and_valid(): void {
		$pack = self::shipped();
		$this->assertTrue( $pack->is_valid(), 'The shipped signature pack must verify with the bundled public key.' );
		$this->assertGreaterThanOrEqual( 30, count( $pack->signatures() ) );
	}

	/**
	 * Samples from the Phase 11 validation set: each must be detected, and
	 * ordinary code that resembles it must not be.
	 */
	public function test_validation_signatures(): void {
		$cases = array(
			'NSM-PHP-0018' => array(
				'hit'  => array( 'array_map("assert", (array)$_REQUEST["z"]);', "call_user_func('system', \$_GET['c']);" ),
				'miss' => array( "array_map('trim', \$_POST['tags']);", "call_user_func( 'strtoupper', \$name );" ),
			),
			'NSM-PHP-0019' => array(
				'hit'  => array( '@include "\x2fhome\x2fsite\x2ffavicon_a1.ico";', "include_once('/tmp/.cache/logo.png');" ),
				'miss' => array( "require_once __DIR__ . '/class-foo.php';", "include 'template.php';", "include \$file;" ),
			),
			'NSM-PHP-0020' => array(
				'hit'  => array( '$f=$_GET["f"]; $f($_GET["a"]);' ),
				'miss' => array( "\$action = \$_GET['action']; if ( 'x' === \$action ) { run(); }", "\$cron = \$_GET['doing_wp_cron']; /* must match \$cron (the key) */" ),
			),
			'NSM-PHP-0021' => array(
				'hit'  => array( 'if(preg_match("/googlebot/i",$_SERVER["HTTP_USER_AGENT"])){ echo file_get_contents("http://spam.example/l.html"); }' ),
				'miss' => array( 'if ( str_contains( $_SERVER["HTTP_USER_AGENT"], "Googlebot" ) ) { $is_bot = true; }' ),
			),
		);
		$by_id = array();
		foreach ( self::shipped()->signatures() as $s ) {
			$by_id[ $s->id ] = $s;
		}
		foreach ( $cases as $id => $samples ) {
			$this->assertArrayHasKey( $id, $by_id );
			foreach ( $samples['hit'] as $code ) {
				$this->assertTrue( self::hits( $by_id[ $id ], $code ), "$id should detect: $code" );
			}
			foreach ( $samples['miss'] as $code ) {
				$this->assertFalse( self::hits( $by_id[ $id ], $code ), "$id must not flag: $code" );
			}
		}
	}

	public function test_migration_constant_matches_migrations(): void {
		$m = new Migrator( new Tables() );
		$this->assertSame( $m->highest_defined_version(), Migrator::LATEST, 'Update Migrator::LATEST when adding a migration.' );
	}

	public function test_cli_options_do_not_collide_with_wp_cli_globals(): void {
		$reserved = array( 'path', 'url', 'ssh', 'http', 'user', 'skip-plugins', 'skip-themes', 'skip-packages', 'require', 'exec', 'context', 'color', 'no-color', 'debug', 'prompt', 'quiet' );
		foreach ( (array) glob( dirname( __DIR__, 2 ) . '/src/Cli/*.php' ) as $file ) {
			preg_match_all( '/^\s*\*\s*\[?--([a-z0-9-]+)/m', (string) file_get_contents( (string) $file ), $m );
			foreach ( $m[1] as $opt ) {
				$this->assertNotContains( $opt, $reserved, basename( (string) $file ) . " uses --$opt, which WP-CLI reserves." );
			}
		}
	}

	public function test_budget_memory_cap_leaves_room_on_heavy_sites(): void {
		if ( ! defined( 'MB_IN_BYTES' ) ) {
			define( 'MB_IN_BYTES', 1048576 );
		}
		$mb = 1048576;
		$this->assertSame( 192 * $mb, Budget::memory_cap( 256 * $mb, 60 * $mb ), 'Normal case: 75% of the limit.' );
		$this->assertSame( (int) ( 256 * $mb * 0.9 ), Budget::memory_cap( 256 * $mb, 225 * $mb ), 'Above 75% already: up to 90% of the limit.' );
		$this->assertSame( 162 * $mb, Budget::memory_cap( 256 * $mb, 130 * $mb, 0.5 ), 'Above the normal cap: 32 MB of headroom above current use.' );
		$this->assertGreaterThan( 225 * $mb, Budget::memory_cap( 256 * $mb, 225 * $mb ), 'There is always room above the current use while under 90%.' );
		$this->assertSame( PHP_INT_MAX, Budget::memory_cap( -1, 500 * $mb ) );
	}

	public function test_tokenizer_memory_guard(): void {
		$mb = 1048576;
		$this->assertTrue( FileAnalyzer::memory_allows_tokenizing( 180000, 256 * $mb, 60 * $mb ) );
		$this->assertFalse( FileAnalyzer::memory_allows_tokenizing( 180000, 256 * $mb, 225 * $mb ), 'A dense 180 KB file does not fit in the last 10% of a 256 MB limit.' );
		$this->assertTrue( FileAnalyzer::memory_allows_tokenizing( 10 * $mb, -1, 900 * $mb ), 'No limit: always allowed.' );
		$this->assertTrue( FileAnalyzer::memory_allows( 6 * $mb, 256 * $mb, 200 * $mb ), 'A 1 MB signature window fits with room to spare.' );
		$this->assertFalse( FileAnalyzer::memory_allows( 6 * $mb, 256 * $mb, 231 * $mb ), 'Not when it would pass 92% of the limit.' );
	}
}
