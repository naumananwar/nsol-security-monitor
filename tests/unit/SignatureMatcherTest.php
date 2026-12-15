<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Detection\Signatures\SignatureMatcher;
use NsolSecurityMonitor\Detection\Signatures\SignaturePack;

/**
 * Runs the real bundled rules against small, inert samples. Samples are
 * assembled from fragments so this file itself does not match any rule.
 */
final class SignatureMatcherTest extends TestCase {

	private static ?SignatureMatcher $matcher = null;

	private static function matcher(): SignatureMatcher {
		if ( null === self::$matcher ) {
			$dir           = dirname( __DIR__, 2 ) . '/data/';
			self::$matcher = new SignatureMatcher( SignaturePack::load( $dir . 'signatures.json', $dir . 'signatures.json.sig' )->signatures() );
		}
		return new SignatureMatcher( ( new \ReflectionProperty( SignatureMatcher::class, 'signatures' ) )->getValue( self::$matcher ) );
	}

	/** @return array<string, array{string, string, string}> */
	public static function malicious(): array {
		$ev = 'ev' . 'al';
		return array(
			'eval of request'   => array( "<?php\n{$ev}(\$_PO" . "ST['x']);", 'php', 'NSM-PHP-0001' ),
			'eval of decoded'   => array( "<?php {$ev}(base64_dec" . "ode(\$_POST['p']));", 'php', 'NSM-PHP-0002' ),
			'test marker'       => array( 'var a = "NSOLSM-TEST-SIGNATURE-' . 'DEADBEEF";', 'js', 'NSM-TEST-0001' ),
			'wso shell'         => array( "<?php \$x = 'Files" . "Man';", 'php', 'NSM-SHELL-0001' ),
		);
	}

	#[DataProvider( 'malicious' )]
	public function test_detects_known_patterns( string $code, string $ext, string $rule ): void {
		$ids = array_map( static fn( $f ) => $f->rule_id, self::matcher()->match( $code, $ext ) );
		$this->assertContains( $rule, $ids );
	}

	/** @return array<string, array{string, string}> */
	public static function legitimate(): array {
		return array(
			'wp nonce form'      => array( "<?php if ( isset( \$_POST['x'] ) && wp_verify_nonce( \$_POST['_wpnonce'], 'a' ) ) { update_option( 'x', sanitize_text_field( wp_unslash( \$_POST['x'] ) ) ); }", 'php' ),
			'base64 image'       => array( "<?php \$img = base64_decode( \$data ); file_put_contents( \$path, \$img );", 'php' ),
			'json api'           => array( 'fetch("/wp-json/wp/v2/posts").then(r => r.json()).then(console.log);', 'js' ),
			'doc mentions shell' => array( "<?php\n/** Escapes `\$_GET['page']` before output. */\necho esc_html( \$page );", 'php' ),
		);
	}

	#[DataProvider( 'legitimate' )]
	public function test_ignores_ordinary_code( string $code, string $ext ): void {
		$ids = array_map( static fn( $f ) => $f->rule_id, self::matcher()->match( $code, $ext, 0, array(), self::comment_filter( $code ) ) );
		$this->assertSame( array(), $ids );
	}

	public function test_matches_inside_comments_are_skipped_but_later_code_is_found(): void {
		$ev   = 'ev' . 'al';
		$code = "<?php\n// example: {$ev}(\$_PO" . "ST['a']);\n{$ev}(\$_PO" . "ST['b']);\n";
		$hits = self::matcher()->match( $code, 'php', 0, array(), self::comment_filter( $code ) );
		$this->assertCount( 1, $hits );
		$this->assertSame( 3, $hits[0]->evidence[0]['line'] );
	}

	public function test_line_numbers_include_previous_chunks(): void {
		$code = "a\nb\nNSOLSM-TEST-SIGNATURE-" . '0000ABCD';
		$hits = self::matcher()->match( $code, 'txt', 100 );
		$this->assertSame( 103, $hits[0]->evidence[0]['line'] );
	}

	public function test_rules_already_matched_are_not_repeated(): void {
		$code = 'NSOLSM-TEST-SIGNATURE-' . '0000ABCD';
		$this->assertSame( array(), self::matcher()->match( $code, 'js', 0, array( 'NSM-TEST-0001' => true ) ) );
	}

	/** @return callable(int): bool */
	private static function comment_filter( string $code ): callable {
		$ranges = array();
		$pos    = 0;
		foreach ( token_get_all( $code ) as $tok ) {
			$text = is_array( $tok ) ? $tok[1] : $tok;
			if ( is_array( $tok ) && in_array( $tok[0], array( T_COMMENT, T_DOC_COMMENT ), true ) ) {
				$ranges[] = array( $pos, $pos + strlen( $text ) );
			}
			$pos += strlen( $text );
		}
		return static function ( int $o ) use ( $ranges ): bool {
			foreach ( $ranges as [ $s, $e ] ) {
				if ( $o >= $s && $o < $e ) {
					return true;
				}
			}
			return false;
		};
	}
}
