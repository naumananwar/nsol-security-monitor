<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use Brain\Monkey;
use Brain\Monkey\Functions;
use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Dashboard\Health;
use NsolSecurityMonitor\Extensions\AddonRegistry;
use NsolSecurityMonitor\Licensing\LicenseProvider;
use NsolSecurityMonitor\Licensing\LicenseStatus;
use NsolSecurityMonitor\Reports\ReportBuilder;

/**
 * Phase 10: health rules, add-on registry, licence value object, report
 * options, and the rule that security code never depends on licensing.
 */
final class CommercialTest extends TestCase {

	protected function setUp(): void {
		parent::setUp();
		Monkey\setUp();
		Functions\stubTranslationFunctions();
		Functions\stubEscapeFunctions();
		Functions\when( 'sanitize_key' )->alias( static fn( $k ) => strtolower( (string) preg_replace( '/[^a-z0-9_\-]/i', '', (string) $k ) ) );
		Functions\when( 'sanitize_text_field' )->alias( static fn( $s ) => trim( strip_tags( (string) $s ) ) );
		Functions\when( 'sanitize_textarea_field' )->alias( static fn( $s ) => strip_tags( (string) $s ) );
		Functions\when( 'human_time_diff' )->justReturn( '1 day' );
	}

	protected function tearDown(): void {
		Monkey\tearDown();
		parent::tearDown();
	}

	/**
	 * Facts for a site where every rule passes.
	 *
	 * @return array<string, int|bool>
	 */
	private function clean(): array {
		$now = 1800000000;
		return array(
			'now'               => $now,
			'scanned_at'        => $now - 3600,
			'known_malware'     => 0,
			'suspicious_strong' => 0,
			'core_modified'     => 0,
			'vuln_checked'      => true,
			'vuln_stale'        => false,
			'vuln_enabled'      => true,
			'vuln_database'     => true,
			'vuln_critical'     => 0,
			'vuln_high'         => 0,
			'updates'           => 0,
			'closed'            => 0,
			'baseline_ready'    => true,
			'integrity_at'      => $now - 3600,
			'changes_high'      => 0,
			'login_limits'      => true,
			'admins_total'      => 2,
			'admins_no_2fa'     => 0,
			'hardening_at'      => $now - 3600,
			'hardening_fail'    => 0,
			'hardening_warning' => 0,
		);
	}

	public function test_health_good_when_every_rule_passes(): void {
		$h = Health::evaluate( $this->clean() );
		$this->assertSame( 'good', $h['level'] );
		$this->assertSame( $h['evaluated'], $h['passed'] );
		$this->assertSame( array(), $h['actions'] );
	}

	public function test_health_critical_rule_dominates(): void {
		$f                  = $this->clean();
		$f['known_malware'] = 1;
		$f['updates']       = 3;
		$h                  = Health::evaluate( $f );
		$this->assertSame( 'critical', $h['level'] );
		$this->assertSame( 'known_malware', $h['actions'][0]['id'], 'Critical actions are listed first.' );
	}

	public function test_health_attention_and_low_rules(): void {
		$f                  = $this->clean();
		$f['vuln_database'] = false;
		$this->assertSame( 'good', Health::evaluate( $f )['level'], 'Recommendations never change the level.' );
		$f['admins_no_2fa'] = 1;
		$this->assertSame( 'attention', Health::evaluate( $f )['level'] );
	}

	public function test_health_incomplete_before_first_scan(): void {
		$f               = $this->clean();
		$f['scanned_at'] = 0;
		$h               = Health::evaluate( $f );
		// A missing scan fails the "recent scan" rule (attention) and leaves malware rules unevaluated.
		$this->assertSame( 'attention', $h['level'] );
		$f2                 = $this->clean();
		$f2['hardening_at'] = 0;
		$this->assertSame( 'incomplete', Health::evaluate( $f2 )['level'], 'Unevaluated rules without failures mean "not fully checked".' );
		$statuses = array_column( $h['rules'], 'status', 'id' );
		$this->assertSame( Health::UNKNOWN, $statuses['known_malware'] );
	}

	public function test_health_scan_age_boundary(): void {
		$f               = $this->clean();
		$f['scanned_at'] = $f['now'] - Health::SCAN_MAX_AGE - 1;
		$this->assertSame( 'attention', Health::evaluate( $f )['level'] );
	}

	private function provider(): LicenseProvider {
		return new class() implements LicenseProvider {
			public function status(): LicenseStatus {
				return LicenseStatus::inactive();
			}
			public function activate( string $key ) {
				return LicenseStatus::inactive();
			}
			public function deactivate() {
				return LicenseStatus::inactive();
			}
			public function refresh() {
				return LicenseStatus::inactive();
			}
			public function account_url(): string {
				return '';
			}
		};
	}

	public function test_addon_registry_compatibility_and_isolation(): void {
		Functions\when( 'do_action' )->justReturn( null );
		$r = new AddonRegistry();
		$this->assertTrue(
			$r->add(
				array(
					'id'       => 'pro',
					'name'     => 'Pro',
					'edition'  => 'pro',
					'features' => array( 'reports.white_label', 'bad feature!' ),
					'license'  => $this->provider(),
					'boot'     => static function (): void {
						throw new \RuntimeException( 'boom' );
					},
				)
			)
		);
		$this->assertFalse( $r->add( array( 'id' => 'future', 'requires_api' => AddonRegistry::API_VERSION + 1 ) ), 'Add-ons needing a newer API do not load.' );
		$this->assertFalse( $r->add( array( 'id' => 'badlicense', 'license' => new \stdClass() ) ) );
		$this->assertFalse( $r->add( array( 'id' => 'pro' ) ), 'Duplicate ids are refused.' );
		$this->assertSame( array( 'reports.white_label' ), $r->features(), 'Invalid feature names are dropped.' );
		$this->assertSame( 'pro', $r->edition() );

		$r->boot( new Container() );
		$described = array_column( $r->describe(), 'status', 'id' );
		$this->assertSame( 'failed', $described['pro'], 'A throwing add-on is isolated.' );
		$this->assertSame( 'incompatible', $described['future'] );
		$this->assertSame( 'invalid', $described['badlicense'] );
		$this->assertSame( array(), $r->features(), 'A failed add-on provides no features.' );
		$this->assertSame( 'free', $r->edition() );
		$this->assertNull( $r->license( 'pro' ) );
	}

	public function test_license_status_never_carries_the_key(): void {
		$this->assertSame( '…CDEF', LicenseStatus::hint( 'abcd-1234-ABCD-CDEF' ) );
		$this->assertSame( '', LicenseStatus::hint( 'short' ), 'Short keys give no hint.' );
		$s = new LicenseStatus( 'weird', '<b>Pro</b>', -5, 2, 5, 'FULL-SECRET-KEY', 'ok' );
		$a = $s->to_array();
		$this->assertSame( LicenseStatus::UNKNOWN, $a['state'] );
		$this->assertSame( '', $a['key_hint'], 'Anything longer than a 4-character hint is discarded.' );
		$this->assertSame( 'Pro', $a['plan'] );
		$this->assertSame( 0, $a['expires_at'] );
	}

	public function test_report_options_validation(): void {
		$now = 1800000000;
		$o   = ReportBuilder::options( array( 'days' => 7, 'sections' => array( 'logins', 'nope' ), 'prepared_for' => '<script>x</script>Client' ), $now );
		$this->assertIsArray( $o );
		$this->assertSame( $now - 7 * DAY_IN_SECONDS, $o['from'] );
		$this->assertSame( array( 'logins' ), $o['sections'] );
		$this->assertSame( 'xClient', $o['prepared_for'] );
		$this->assertSame( ReportBuilder::SECTIONS, ReportBuilder::options( array( 'sections' => array( 'nope' ) ), $now )['sections'], 'No valid section means all sections.' );
		$this->assertInstanceOf( \WP_Error::class, ReportBuilder::options( array( 'from' => '2026-12-10', 'to' => '2026-12-01' ), $now ) );
		$this->assertInstanceOf( \WP_Error::class, ReportBuilder::options( array( 'days' => 400 ), $now ), 'At most one year.' );
	}

	public function test_security_code_does_not_depend_on_licensing(): void {
		$root    = dirname( __DIR__, 2 ) . '/src';
		$allowed = array( 'Licensing/', 'Extensions/', 'Api/Controllers/AddonsController.php', 'Core/Plugin.php' );
		$it      = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $root, \FilesystemIterator::SKIP_DOTS ) );
		foreach ( $it as $file ) {
			$rel = substr( (string) $file, strlen( $root ) + 1 );
			$ok  = false;
			foreach ( $allowed as $prefix ) {
				$ok = $ok || str_starts_with( $rel, $prefix );
			}
			if ( $ok ) {
				continue;
			}
			$this->assertStringNotContainsString( 'NsolSecurityMonitor\\Licensing', (string) file_get_contents( (string) $file ), $rel . ' must not depend on licensing.' );
		}
	}
}
