<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Integrity\SecretRedactor;

final class SecretRedactorTest extends TestCase {

	public function test_wp_config_secrets_are_removed(): void {
		$src = "<?php\ndefine( 'DB_NAME', 'local' );\ndefine( 'DB_USER', 'root' );\ndefine( 'DB_PASSWORD', 'root' );\ndefine( 'AUTH_KEY', 'abc\\'def' );\ndefine( 'WP_DEBUG', true );\n";
		$out = SecretRedactor::redact( $src, 'wp-config.php' );
		$this->assertSame( 3, $out['count'] );
		$this->assertStringContainsString( "define( 'DB_NAME', 'local' )", $out['content'] );
		$this->assertStringNotContainsString( "'root'", $out['content'] );
		$this->assertStringNotContainsString( 'abc', $out['content'] );
		$this->assertStringContainsString( 'WP_DEBUG', $out['content'] );
	}

	public function test_equal_values_under_different_names_get_different_markers(): void {
		$out = SecretRedactor::redact( "define('DB_USER','same'); define('DB_PASSWORD','same');", 'wp-config.php' );
		preg_match_all( '/\[redacted:([0-9a-f]{8})\]/', $out['content'], $m );
		$this->assertCount( 2, $m[1] );
		$this->assertNotSame( $m[1][0], $m[1][1] );
	}

	public function test_marker_is_stable_and_changes_with_value(): void {
		$a = SecretRedactor::redact( "\$api_key = 'one';", 'x.php' )['content'];
		$b = SecretRedactor::redact( "\$api_key = 'one';", 'x.php' )['content'];
		$c = SecretRedactor::redact( "\$api_key = 'two';", 'x.php' )['content'];
		$this->assertSame( $a, $b );
		$this->assertNotSame( $a, $c );
	}

	public function test_variables_and_array_keys(): void {
		$src = "\$password = 'hunter2';\n\$title = 'Hello';\n\$cfg = array( 'client_secret' => 's3cr3t', 'name' => 'x' );";
		$out = SecretRedactor::redact( $src, 'settings.php' );
		$this->assertSame( 2, $out['count'] );
		$this->assertStringNotContainsString( 'hunter2', $out['content'] );
		$this->assertStringNotContainsString( 's3cr3t', $out['content'] );
		$this->assertStringContainsString( "'Hello'", $out['content'] );
		$this->assertStringContainsString( "'name' => 'x'", $out['content'] );
	}

	public function test_env_and_ini_files(): void {
		$out = SecretRedactor::redact( "APP_NAME=Shop\nDB_PASSWORD=topsecret\nexport STRIPE_SECRET=sk_test_123\n", '.env' );
		$this->assertSame( 2, $out['count'] );
		$this->assertStringContainsString( 'APP_NAME=Shop', $out['content'] );
		$this->assertStringNotContainsString( 'topsecret', $out['content'] );
		$this->assertStringNotContainsString( 'sk_test_123', $out['content'] );

		$ini = SecretRedactor::redact( "memory_limit = 256M\nmysqli.default_pw = pw123\n", 'php.ini' );
		$this->assertStringContainsString( 'memory_limit = 256M', $ini['content'] );
		$this->assertStringNotContainsString( 'pw123', $ini['content'] );
	}

	/**
	 * Fails closed: any expression assigned to a secret-looking name loses all literals.
	 */
	public function test_expressions_and_fallbacks_are_removed(): void {
		$src = "<?php\n"
			. "define( 'DB_PASSWORD', getenv( 'DB_PASSWORD' ) ?: 'envfallback1' );\n"
			. "define( 'AUTH_KEY', \$_ENV['AUTH_KEY'] ?? 'envfallback2' . 'tail3' );\n"
			. "define( 'SECURE_AUTH_SALT', 123456789 );\n"
			. "define( 'LOGGED_IN_KEY', <<<EOT\nheredocsecret4\nEOT\n);\n"
			. "const NONCE_KEY = 'constsecret5';\n"
			. "\$cfg['password'] = sprintf( '%s', 'arraysecret6' );\n"
			. "\$opts = array( 'api_key' => trim( 'nestedsecret7', ',' ), 'name' => 'visible' );\n"
			. "putenv( 'DB_PASSWORD=putenvsecret8' );\n"
			. "define( 'WP_HOME', 'https://example.com' );\n";
		$out = SecretRedactor::redact( $src, 'wp-config.php' );
		foreach ( array( 'envfallback1', 'envfallback2', 'tail3', '123456789', 'heredocsecret4', 'constsecret5', 'arraysecret6', 'nestedsecret7', 'putenvsecret8' ) as $secret ) {
			$this->assertStringNotContainsString( $secret, $out['content'], "$secret leaked" );
		}
		$this->assertStringContainsString( "'name' => 'visible'", $out['content'] );
		$this->assertStringContainsString( "define( 'WP_HOME', 'https://example.com' );", $out['content'] );
		$this->assertStringContainsString( 'getenv(', $out['content'], 'Code shape is kept.' );
	}

	public function test_json_yaml_and_xml_files(): void {
		$out = SecretRedactor::redact( "{\n  \"name\": \"shop\",\n  \"client_secret\": \"jsonsecret\"\n}\npassword: yamlsecret\n<db_password>xmlsecret</db_password>\n", 'config.json' );
		$this->assertStringNotContainsString( 'jsonsecret', $out['content'] );
		$this->assertStringNotContainsString( 'yamlsecret', $out['content'] );
		$this->assertStringNotContainsString( 'xmlsecret', $out['content'] );
		$this->assertStringContainsString( '"name": "shop"', $out['content'] );
	}

	public function test_ordinary_code_is_untouched(): void {
		$src = "<?php\nfunction add( \$a, \$b ) { return \$a + \$b; }\n";
		$out = SecretRedactor::redact( $src, 'functions.php' );
		$this->assertSame( 0, $out['count'] );
		$this->assertSame( $src, $out['content'] );
	}
}
