<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use Brain\Monkey;
use Brain\Monkey\Filters;
use Brain\Monkey\Functions;
use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Database\Tables;
use NsolSecurityMonitor\Events\ConfigSubscriber;
use NsolSecurityMonitor\Events\EventFilters;
use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventRepository;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Events\LogExporter;
use NsolSecurityMonitor\Events\Privacy;
use NsolSecurityMonitor\Events\ProbeMonitor;
use NsolSecurityMonitor\Security\IpResolver;
use NsolSecurityMonitor\Settings\Schema;
use NsolSecurityMonitor\Settings\Settings;

/**
 * Phase 8: categories, filter validation, CSV injection protection, privacy
 * scrubbing, settings/role change descriptions and probe thresholds.
 */
final class ActivityLogTest extends TestCase {

	/** @var array<string, mixed> */
	private array $transients = array();

	protected function setUp(): void {
		parent::setUp();
		Monkey\setUp();
		Functions\stubTranslationFunctions();
		Functions\stubEscapeFunctions();
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'sanitize_text_field' )->alias( static fn( $v ) => trim( strip_tags( (string) $v ) ) );
		Functions\when( 'sanitize_key' )->alias( static fn( $v ) => preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $v ) ) );
		Functions\when( 'sanitize_title' )->alias( static fn( $v ) => strtolower( (string) $v ) );
		Functions\when( 'is_email' )->alias( static fn( $v ) => false !== filter_var( $v, FILTER_VALIDATE_EMAIL ) );
		Functions\when( 'untrailingslashit' )->alias( static fn( $v ) => rtrim( (string) $v, '/\\' ) );
		Functions\when( 'wp_normalize_path' )->alias( static fn( $v ) => str_replace( '\\', '/', (string) $v ) );
		Functions\when( 'wp_upload_dir' )->justReturn( array( 'error' => 'none' ) );
	}

	protected function tearDown(): void {
		Monkey\tearDown();
		parent::tearDown();
	}

	public function test_categories_cover_every_known_type(): void {
		Functions\when( 'apply_filters' )->returnArg( 2 );
		foreach ( array_keys( EventTypes::labels() ) as $type ) {
			$this->assertNotSame( '', EventTypes::category_of( $type ), $type . ' has no category' );
		}
		$this->assertSame( 'auth', EventTypes::category_of( 'twofa.failed' ) );
		$this->assertSame( 'probe', EventTypes::category_of( EventTypes::PROBE_REST_DENIED ) );
		$this->assertSame( '', EventTypes::category_of( 'unknown.type' ) );
	}

	public function test_filters_are_validated(): void {
		Functions\when( 'get_user_by' )->alias(
			static fn( $field, $value ) => ( 'login' === $field && 'alice' === $value ) ? (object) array( 'ID' => 7 ) : false
		);
		$f = EventFilters::from_array(
			array(
				'severity' => 'high',
				'type'     => 'auth.login_failed',
				'result'   => 'blocked',
				'ip'       => '203.0.113.5',
				'user'     => 'alice',
				'search'   => '<b>x</b>',
				'from'     => '2026-01-01T00:00:00Z',
			)
		);
		$this->assertSame( EventTypes::SEVERITY_HIGH, $f['severity_min'] );
		$this->assertSame( 'auth.login_failed', $f['type'] );
		$this->assertSame( 'blocked', $f['result'] );
		$this->assertSame( '203.0.113.5', $f['ip'] );
		$this->assertSame( 7, $f['user_id'] );
		$this->assertSame( 'x', $f['search'] );
		$this->assertSame( '2026-01-01 00:00:00', $f['from'] );

		$bad = EventFilters::from_array(
			array(
				'severity' => 'extreme',
				'type'     => 'DROP TABLE',
				'result'   => 'maybe',
				'ip'       => '999.1.1.1',
				'user'     => 'nobody',
				'category' => 'nope',
				'from'     => 'not a date',
			)
		);
		$this->assertArrayNotHasKey( 'severity_min', $bad );
		$this->assertArrayNotHasKey( 'type', $bad );
		$this->assertArrayNotHasKey( 'result', $bad );
		$this->assertArrayNotHasKey( 'prefixes', $bad );
		$this->assertArrayNotHasKey( 'from', $bad );
		$this->assertSame( 'invalid', $bad['ip'], 'An invalid IP must match nothing, not everything.' );
		$this->assertSame( -1, $bad['user_id'], 'An unknown user must match nothing, not everything.' );

		$cat = EventFilters::from_array( array( 'category' => 'software' ) );
		$this->assertSame( array( 'plugin', 'theme', 'core' ), $cat['prefixes'] );
		$this->assertSame( 12, EventFilters::resolve_user( '#12' ) );
	}

	public function test_csv_cells_cannot_run_as_formulas(): void {
		foreach ( array( '=HYPERLINK("http://x")', '+1+1', '-2+3', '@SUM(A1)', "\tcmd", "\rx", '|calc' ) as $evil ) {
			$this->assertStringStartsWith( "'", LogExporter::csv_cell( $evil ), $evil );
		}
		$this->assertSame( 'Mozilla/5.0', LogExporter::csv_cell( 'Mozilla/5.0' ) );
		$this->assertSame( '42', LogExporter::csv_cell( 42 ) );
		$this->assertSame( '', LogExporter::csv_cell( '' ) );
	}

	public function test_privacy_scrubbing(): void {
		$needles = array( 'alice@example.org', 'Alice Smith', 'alice' );
		$this->assertSame( 'Failed login for [removed].', Privacy::scrub( 'Failed login for alice.', $needles ) );
		$this->assertSame( 'Mail [removed] by [removed]', Privacy::scrub( 'Mail ALICE@example.org by Alice Smith', $needles ) );
		$meta = Privacy::scrub_meta(
			array(
				'old_domain' => 'example.org',
				'method'     => 'form',
				'nested'     => array(
					'note'                 => 'created by alice',
					'username_fingerprint' => 'abc',
				),
			),
			$needles
		);
		$this->assertSame(
			array(
				'method' => 'form',
				'nested' => array( 'note' => 'created by [removed]' ),
			),
			$meta
		);
	}

	public function test_option_changes_are_described_with_severity(): void {
		$role = new class() {
			public function has_cap( string $cap ): bool {
				return in_array( $cap, array( 'edit_posts', 'edit_users' ), true );
			}
		};
		Functions\when( 'get_role' )->alias( static fn( $r ) => 'editor' === $r ? $role : null );
		Functions\when( 'get_option' )->alias( static fn( $o, $d = false ) => 'default_role' === $o ? 'editor' : ( 'users_can_register' === $o ? '1' : $d ) );

		$open = ConfigSubscriber::describe( 'users_can_register', '0', '1' );
		$this->assertNotNull( $open );
		$this->assertSame( EventTypes::SEVERITY_CRITICAL, $open['severity'], 'Open registration with a powerful default role is critical.' );
		$this->assertNull( ConfigSubscriber::describe( 'users_can_register', '1', 1 ) );

		$role_change = ConfigSubscriber::describe( 'default_role', 'subscriber', 'editor' );
		$this->assertSame( EventTypes::SEVERITY_CRITICAL, $role_change['severity'] );

		$email = ConfigSubscriber::describe( 'admin_email', 'a@old.example', 'b@new.example' );
		$this->assertSame( 'new.example', $email['meta']['new_domain'] );
		$this->assertStringNotContainsString( 'b@new.example', $email['message'], 'Email addresses are reduced to their domain.' );

		$this->assertSame( EventTypes::SEVERITY_HIGH, ConfigSubscriber::describe( 'siteurl', 'https://a.example', 'https://evil.example' )['severity'] );
		$this->assertNull( ConfigSubscriber::describe( 'home', 'https://a.example/', 'https://a.example' ) );
	}

	public function test_role_capability_changes(): void {
		$old = array(
			'subscriber'    => array( 'capabilities' => array( 'read' => true ) ),
			'administrator' => array( 'capabilities' => array( 'manage_options' => true ) ),
		);
		$new = $old;

		$this->assertNull( ConfigSubscriber::describe_roles( $old, $new ) );

		$new['subscriber']['capabilities']['edit_users'] = true;
		$d = ConfigSubscriber::describe_roles( $old, $new );
		$this->assertSame( EventTypes::SEVERITY_HIGH, $d['severity'] );
		$this->assertSame( array( 'edit_users' ), $d['meta']['roles']['subscriber']['danger'] );

		$admin_only                                             = $old;
		$admin_only['administrator']['capabilities']['wdl_cap'] = true;
		$this->assertSame( EventTypes::SEVERITY_INFO, ConfigSubscriber::describe_roles( $old, $admin_only )['severity'], 'Plugins adding capabilities to administrators is routine.' );

		$created           = $old;
		$created['shadow'] = array( 'capabilities' => array( 'install_plugins' => true ) );
		$d                 = ConfigSubscriber::describe_roles( $old, $created );
		$this->assertTrue( $d['meta']['roles']['shadow']['created'] );
		$this->assertSame( EventTypes::SEVERITY_HIGH, $d['severity'] );
	}

	public function test_probe_threshold_logs_once(): void {
		$store = &$this->transients;
		Functions\when( 'get_transient' )->alias(
			static function ( $k ) use ( &$store ) {
				return $store[ $k ] ?? false;
			}
		);
		Functions\when( 'set_transient' )->alias(
			static function ( $k, $v ) use ( &$store ) {
				$store[ $k ] = $v;
				return true;
			}
		);
		Functions\when( 'delete_transient' )->alias(
			static function ( $k ) use ( &$store ) {
				unset( $store[ $k ] );
				return true;
			}
		);
		Functions\when( 'get_site_option' )->justReturn( false );
		Functions\when( 'get_option' )->justReturn( false );
		Functions\when( 'is_admin' )->justReturn( false );
		Functions\when( 'get_current_blog_id' )->justReturn( 1 );
		Functions\when( 'get_current_user_id' )->justReturn( 0 );
		Functions\when( 'current_time' )->justReturn( '2026-01-01 00:00:00' );
		Functions\when( 'wp_json_encode' )->alias( 'json_encode' );
		Functions\when( 'wp_unslash' )->returnArg();
		Functions\when( 'add_action' )->justReturn( true );

		$logged = array();
		Filters\expectApplied( 'nsolsm_log_event' )->andReturnUsing(
			static function ( $row ) use ( &$logged ) {
				$logged[] = $row['event_type'];
				return false; // Drop it: nothing is written.
			}
		);

		$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
		$settings               = new Settings( new Schema() );
		$logger                 = new EventLogger( new EventRepository( new Tables() ), new IpResolver(), $settings );
		$monitor                = new ProbeMonitor( $logger, new IpResolver(), $settings );

		$hits = 0;
		for ( $i = 0; $i < ProbeMonitor::THRESHOLDS['rest'] * 3; $i++ ) {
			$hits += $monitor->record( 'rest', 'GET /wp/v2/settings' ) ? 1 : 0;
		}
		$this->assertSame( 1, $hits, 'One event per address and quiet period, however many requests.' );
		$this->assertSame( array( EventTypes::PROBE_REST_DENIED ), $logged );

		$below = 0;
		for ( $i = 1; $i < ProbeMonitor::THRESHOLDS['enum']; $i++ ) {
			$below += $monitor->record( 'enum', '?author=' . $i ) ? 1 : 0;
		}
		$this->assertSame( 0, $below, 'Below the threshold nothing is logged.' );
		$this->assertFalse( $monitor->record( 'unknown', 'x' ) );
		unset( $_SERVER['REMOTE_ADDR'] );
	}
}
