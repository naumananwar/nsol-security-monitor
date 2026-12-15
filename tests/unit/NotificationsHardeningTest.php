<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use Brain\Monkey;
use Brain\Monkey\Functions;
use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Hardening\Checks;
use NsolSecurityMonitor\Hardening\ServerRules;
use NsolSecurityMonitor\Notifications\ChannelConfig;
use NsolSecurityMonitor\Notifications\Delivery;
use NsolSecurityMonitor\Notifications\NotificationTypes;

/**
 * Phase 9: which events notify, thresholds, webhook signing and payload
 * privacy, Slack URL validation, and the pure parts of the hardening checks.
 */
final class NotificationsHardeningTest extends TestCase {

	protected function setUp(): void {
		parent::setUp();
		Monkey\setUp();
		Functions\stubTranslationFunctions();
		Functions\stubEscapeFunctions();
	}

	protected function tearDown(): void {
		Monkey\tearDown();
		parent::tearDown();
	}

	public function test_events_map_to_notifications(): void {
		$this->assertSame( NotificationTypes::MALWARE, NotificationTypes::for_event( EventTypes::SCAN_FINDINGS, 4, array() ) );
		$this->assertSame( NotificationTypes::FAILED_LOGINS, NotificationTypes::for_event( EventTypes::AUTH_LOCKOUT, 2, array() ) );
		$this->assertNull( NotificationTypes::for_event( EventTypes::USER_CREATED, EventTypes::SEVERITY_INFO, array() ), 'Ordinary sign-ups do not notify.' );
		$this->assertSame( NotificationTypes::ADMIN_CHANGE, NotificationTypes::for_event( EventTypes::USER_CREATED, EventTypes::SEVERITY_HIGH, array() ) );
		$this->assertNull( NotificationTypes::for_event( EventTypes::USER_ROLE_CHANGED, 2, array( 'escalation' => false ) ) );
		$this->assertSame( NotificationTypes::ADMIN_CHANGE, NotificationTypes::for_event( EventTypes::USER_ROLE_CHANGED, 3, array( 'escalation' => true ) ) );
		$this->assertNull( NotificationTypes::for_event( EventTypes::QUARANTINE_DONE, 3, array( 'reason' => 'auto' ) ), 'Automatic quarantines are summarized once per scan.' );
		$this->assertSame( NotificationTypes::QUARANTINE, NotificationTypes::for_event( EventTypes::QUARANTINE_DONE, 2, array( 'reason' => 'manual' ) ) );
		$this->assertSame( NotificationTypes::RECOVERY_FAILED, NotificationTypes::for_event( EventTypes::RECOVERY_FAILED, 3, array() ) );
		$this->assertNull( NotificationTypes::for_event( EventTypes::VULN_FOUND, 4, array() ), 'Vulnerabilities are sent as one digest per check.' );
		$this->assertNull( NotificationTypes::for_event( EventTypes::NOTIFY_FAILED, 3, array() ), 'A failed delivery must not raise another notification (loop).' );
		$this->assertNull( NotificationTypes::for_event( EventTypes::AUTH_LOGIN_SUCCESS, 1, array() ) );
		$this->assertArrayNotHasKey( NotificationTypes::TEST, NotificationTypes::configurable() );
	}

	public function test_thresholds(): void {
		$this->assertNull( NotificationTypes::threshold( 'off' ) );
		$this->assertSame( EventTypes::SEVERITY_HIGH, NotificationTypes::threshold( 'high' ) );
		$this->assertSame( EventTypes::SEVERITY_INFO, NotificationTypes::threshold( 'info' ) );
		$this->assertSame( EventTypes::SEVERITY_HIGH, NotificationTypes::threshold( 'nonsense' ), 'Unknown values fall back to a safe default.' );
	}

	public function test_webhook_signature_and_summary_payload(): void {
		$sig = Delivery::signature( 'secret', '1700000000', '{"a":1}' );
		$this->assertSame( 'sha256=' . hash_hmac( 'sha256', '1700000000.{"a":1}', 'secret' ), $sig );
		$this->assertNotSame( $sig, Delivery::signature( 'secret', '1700000001', '{"a":1}' ), 'The timestamp is signed, so replays with a new timestamp fail.' );

		Functions\when( 'home_url' )->justReturn( 'https://example.org/' );
		$n       = array(
			'id'         => 5,
			'type'       => 'admin_change',
			'severity'   => EventTypes::SEVERITY_HIGH,
			'title'      => 'User created',
			'body'       => 'Privileged user alice created with role administrator.',
			'link'       => 'https://example.org/wp-admin/admin.php?page=nsolsm-activity',
			'created_at' => 1700000000,
		);
		$summary = Delivery::webhook_payload( $n, false );
		$this->assertArrayNotHasKey( 'message', $summary, 'Summaries never carry the description (user names, paths).' );
		$this->assertSame( 'high', $summary['severity'] );
		$this->assertStringNotContainsString( 'alice', (string) wp_json_encode_stub( $summary ) );
		$this->assertSame( $n['body'], Delivery::webhook_payload( $n, true )['message'] );
	}

	public function test_errors_never_contain_urls(): void {
		Functions\when( 'wp_strip_all_tags' )->alias( 'strip_tags' );
		$short = Delivery::short( 'cURL error 6: Could not resolve https://hooks.slack.com/services/T0/B0/SECRET' );
		$this->assertStringNotContainsString( 'SECRET', $short );
		$this->assertStringContainsString( '[url]', $short );
	}

	public function test_slack_url_validation(): void {
		$this->assertTrue( ChannelConfig::valid_slack_url( 'https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXX' ) );
		$this->assertFalse( ChannelConfig::valid_slack_url( 'http://hooks.slack.com/services/T000/B000/XXXX' ) );
		$this->assertFalse( ChannelConfig::valid_slack_url( 'https://hooks.slack.com.evil.example/services/T000/B000/XXXX' ) );
		$this->assertFalse( ChannelConfig::valid_slack_url( 'https://hooks.slack.com/services/../../x?y=<script>' ) );
	}

	public function test_weak_salts(): void {
		$good = array();
		foreach ( array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' ) as $k ) {
			$good[ $k ] = str_repeat( 'x', 64 ) . $k;
		}
		$this->assertSame( array(), Checks::weak_salts( $good ) );
		$bad              = $good;
		$bad['NONCE_KEY'] = Checks::DEFAULT_SALT;
		$bad['AUTH_SALT'] = 'short';
		unset( $bad['LOGGED_IN_SALT'] );
		$this->assertSame( array( 'NONCE_KEY', 'AUTH_SALT', 'LOGGED_IN_SALT' ), Checks::weak_salts( $bad ) );
	}

	public function test_php_support_dates(): void {
		$now = (int) strtotime( '2026-12-03 12:00:00 UTC' );
		$this->assertSame( Checks::FAIL, Checks::php_support( '8.1.30', $now )['status'] );
		$this->assertSame( Checks::WARNING, Checks::php_support( '8.2.20', $now )['status'], 'Less than six months of security support left.' );
		$this->assertSame( Checks::PASS, Checks::php_support( '8.4.1', $now )['status'] );
		$this->assertSame( Checks::FAIL, Checks::php_support( '7.4.33', $now )['status'] );
		$this->assertSame( Checks::PASS, Checks::php_support( '9.0.0', $now )['status'], 'Versions newer than the table are not flagged.' );
	}

	public function test_permission_modes(): void {
		$this->assertSame( Checks::FAIL, Checks::mode_status( 0777, false ) );
		$this->assertSame( Checks::FAIL, Checks::mode_status( 0666, true ) );
		$this->assertSame( Checks::PASS, Checks::mode_status( 0755, false ) );
		$this->assertSame( Checks::INFO, Checks::mode_status( 0644, true ), 'World-readable wp-config.php is worth knowing, not a failure.' );
		$this->assertSame( Checks::PASS, Checks::mode_status( 0640, true ) );
	}

	public function test_server_rule_block_is_removed_exactly(): void {
		$original = "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n";
		$with     = $original . "\n# BEGIN NSOL Security Monitor directory_listing\n# note\nOptions -Indexes\n# END NSOL Security Monitor directory_listing\n";
		$this->assertSame( $original, ServerRules::strip_block( $with, 'NSOL Security Monitor directory_listing' ) );
		$this->assertSame( $original, ServerRules::strip_block( $original, 'NSOL Security Monitor directory_listing' ), 'Files without the block are left untouched.' );
		$around = "RewriteEngine On\n# BEGIN NSOL Security Monitor directory_listing\nOptions -Indexes\n# END NSOL Security Monitor directory_listing\nRewriteBase /\n";
		$this->assertSame( "RewriteEngine On\nRewriteBase /\n", ServerRules::strip_block( $around, 'NSOL Security Monitor directory_listing' ), 'Neighbouring lines are not joined.' );
		$this->assertSame( "A\n", ServerRules::strip_block( "A\n# BEGIN NSOL Security Monitor x\ny\n# END NSOL Security Monitor x", 'NSOL Security Monitor x' ) );
		$other = $with . "# BEGIN NSOL Security Monitor uploads_php\nx\n# END NSOL Security Monitor uploads_php\n";
		$this->assertStringContainsString( 'uploads_php', ServerRules::strip_block( $other, 'NSOL Security Monitor directory_listing' ), 'Only the named block is removed.' );
	}
}

/**
 * JSON encoder for assertions (wp_json_encode is not loaded in unit tests).
 *
 * @param mixed $value Value.
 */
function wp_json_encode_stub( $value ): string {
	return (string) json_encode( $value );
}
