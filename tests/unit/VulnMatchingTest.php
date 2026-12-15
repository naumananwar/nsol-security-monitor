<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use Brain\Monkey;
use Brain\Monkey\Functions;
use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Vulnerabilities\Directory;
use NsolSecurityMonitor\Vulnerabilities\Matcher;
use NsolSecurityMonitor\Vulnerabilities\Providers\CoreReleaseProvider;
use NsolSecurityMonitor\Vulnerabilities\Providers\WordfenceProvider;
use NsolSecurityMonitor\Vulnerabilities\Severity;

final class VulnMatchingTest extends TestCase {

	protected function setUp(): void {
		parent::setUp();
		Monkey\setUp();
		Functions\stubTranslationFunctions();
		Functions\when( 'sanitize_key' )->alias( static fn( $k ) => preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $k ) ) );
		Functions\when( 'esc_url_raw' )->returnArg();
		Functions\when( 'wp_http_validate_url' )->alias( static fn( $u ) => str_starts_with( (string) $u, 'https://' ) ? $u : false );
		Functions\when( 'wp_check_invalid_utf8' )->returnArg();
		Functions\when( 'sanitize_text_field' )->alias( static fn( $s ) => trim( strip_tags( (string) $s ) ) );
		Functions\when( 'wp_strip_all_tags' )->alias( static fn( $s ) => trim( strip_tags( (string) $s ) ) );
		if ( ! defined( 'YEAR_IN_SECONDS' ) ) {
			define( 'YEAR_IN_SECONDS', 31536000 );
		}
	}

	protected function tearDown(): void {
		Monkey\tearDown();
		parent::tearDown();
	}

	/**
	 * @return array<string, mixed>
	 */
	private function wf_entry(): array {
		return array(
			'id'            => 'abc-123',
			'title'         => 'Example Plugin <= 1.2.3 - Reflected <b>XSS</b>',
			'informational' => false,
			'description'   => "Line one.\nLine two <script>alert(1)</script>",
			'references'    => array( 'https://www.wordfence.com/threat-intel/vulnerabilities/id/abc-123?source=api-prod', 'javascript:alert(1)', 'https://example.com/advisory' ),
			'cwe'           => array( 'id' => 79, 'name' => 'Cross-site Scripting', 'description' => '...' ),
			'cvss'          => array( 'vector' => 'CVSS:3.1/AV:N/AC:L', 'score' => 6.1, 'rating' => 'Medium' ),
			'cve'           => 'CVE-2026-12345',
			'published'     => '2026-11-01 10:00:00',
			'updated'       => '2026-11-02 10:00:00',
			'copyrights'    => array(
				'message' => 'This record contains material that is subject to copyright',
				'defiant' => array( 'notice' => 'Copyright 2012-2026 Defiant Inc.', 'license' => 'Defiant hereby grants you ...', 'license_url' => 'https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/' ),
				'mitre'   => array( 'notice' => 'Copyright 1999-2026 The MITRE Corporation', 'license' => 'CVE Usage: ...', 'license_url' => 'https://www.cve.org/Legal/TermsOfUse' ),
			),
			'software'      => array(
				array(
					'type'              => 'plugin',
					'name'              => 'Example Plugin',
					'slug'              => 'Example-Plugin',
					'affected_versions' => array( '* - 1.2.3' => array( 'from_version' => '*', 'from_inclusive' => true, 'to_version' => '1.2.3', 'to_inclusive' => true ) ),
					'patched'           => true,
					'patched_versions'  => array( '1.2.4' ),
					'remediation'       => 'Update to version 1.2.4, or a newer patched version',
				),
				array(
					'type'              => 'plugin',
					'name'              => 'Example Plugin',
					'slug'              => 'example-plugin',
					'affected_versions' => array( '2.0 - 2.1' => array( 'from_version' => '2.0', 'from_inclusive' => true, 'to_version' => '2.1', 'to_inclusive' => true ) ),
					'patched'           => true,
					'patched_versions'  => array( '2.2' ),
					'remediation'       => '',
				),
				array(
					'type'              => 'plugin',
					'name'              => 'Not Installed',
					'slug'              => 'not-installed',
					'affected_versions' => array(),
					'patched'           => false,
					'patched_versions'  => array(),
					'remediation'       => '',
				),
				array(
					'type'              => 'core',
					'name'              => 'WordPress Core',
					'slug'              => 'wordpress-core',
					'affected_versions' => array( 'x' => array( 'from_version' => '6.0', 'from_inclusive' => true, 'to_version' => '6.0.1', 'to_inclusive' => false ) ),
					'patched'           => true,
					'patched_versions'  => array( '6.0.1' ),
					'remediation'       => '',
				),
			),
		);
	}

	public function test_wordfence_normalize_keeps_only_installed_and_merges_duplicates(): void {
		$wanted  = array( 'plugin:example-plugin' => true, 'core:wordpress' => true );
		$records = WordfenceProvider::normalize( 'abc-123', $this->wf_entry(), $wanted );
		$this->assertCount( 2, $records );

		$p = $records[0];
		$this->assertSame( 'plugin', $p['software_type'] );
		$this->assertSame( 'example-plugin', $p['slug'] );
		$this->assertCount( 2, $p['affected'], 'Two listings of the same product are combined into one record.' );
		$this->assertSame( array( '1.2.4', '2.2' ), $p['patched_versions'] );
		$this->assertSame( 'Example Plugin <= 1.2.3 - Reflected XSS', $p['title'], 'Markup removed, comparison signs kept.' );
		$this->assertStringNotContainsString( 'script', $p['description'] );
		$this->assertStringContainsString( "Line one.\nLine two", $p['description'] );
		$this->assertSame( Severity::MEDIUM, $p['severity'] );
		$this->assertSame( 6.1, $p['cvss_score'] );
		$this->assertSame( 'CVE-2026-12345', $p['cve'] );
		$this->assertSame( 'CWE-79 Cross-site Scripting', $p['cwe'] );
		$this->assertStringContainsString( 'wordfence.com/threat-intel/vulnerabilities/id/abc-123', $p['reference_url'] );
		$this->assertNotContains( 'javascript:alert(1)', $p['refs'] );
		$this->assertSame( strtotime( '2026-11-01 10:00:00 UTC' ), $p['published'] );
		$holders = array_column( $p['copyrights'], 'holder' );
		$this->assertSame( array( 'message', 'defiant', 'mitre' ), $holders, 'Copyright notices required by the licence are kept.' );

		$this->assertSame( 'core', $records[1]['software_type'] );
		$this->assertSame( 'wordpress', $records[1]['slug'] );
	}

	public function test_wordfence_rejects_bad_cve_and_missing_rating(): void {
		$e         = $this->wf_entry();
		$e['cve']  = 'not a cve';
		$e['cvss'] = null;
		$r         = WordfenceProvider::normalize( 'x', $e, array( 'plugin:example-plugin' => true ) );
		$this->assertSame( '', $r[0]['cve'] );
		$this->assertSame( Severity::UNRATED, $r[0]['severity'], 'No rating in the source: never guessed.' );
		$this->assertNull( $r[0]['cvss_score'] );
	}

	public function test_severity_from_cvss(): void {
		$this->assertSame( Severity::CRITICAL, Severity::from_cvss( 'Critical', 9.8 ) );
		$this->assertSame( Severity::HIGH, Severity::from_cvss( '', 7.0 ) );
		$this->assertSame( Severity::MEDIUM, Severity::from_cvss( '', 4.0 ) );
		$this->assertSame( Severity::LOW, Severity::from_cvss( '', 0.1 ) );
		$this->assertSame( Severity::UNRATED, Severity::from_cvss( '', null ) );
		$this->assertSame( Severity::UNRATED, Severity::from_cvss( 'None', 0.0 ) );
	}

	/**
	 * @return list<array<string, mixed>>
	 */
	private function inventory(): array {
		return array(
			array( 'key' => 'plugin:alpha', 'type' => 'plugin', 'slug' => 'alpha', 'name' => 'Alpha', 'version' => '1.5' ),
			array( 'key' => 'plugin:beta', 'type' => 'plugin', 'slug' => 'beta', 'name' => 'Beta', 'version' => 'custom-build' ),
			array( 'key' => 'theme:gamma', 'type' => 'theme', 'slug' => 'gamma', 'name' => 'Gamma', 'version' => '3.0' ),
		);
	}

	public function test_matcher(): void {
		$records = array(
			array( 'id' => 1, 'software_type' => 'plugin', 'slug' => 'alpha', 'informational' => false, 'affected' => array( array( 'from' => '*', 'from_inclusive' => true, 'to' => '1.5', 'to_inclusive' => true ) ) ),
			// Fixed version installed: no finding.
			array( 'id' => 2, 'software_type' => 'plugin', 'slug' => 'alpha', 'informational' => false, 'affected' => array( array( 'from' => '*', 'from_inclusive' => true, 'to' => '1.5', 'to_inclusive' => false ) ) ),
			// Unparseable installed version: unknown, reported.
			array( 'id' => 3, 'software_type' => 'plugin', 'slug' => 'beta', 'informational' => false, 'affected' => array( array( 'from' => '*', 'from_inclusive' => true, 'to' => '2.0', 'to_inclusive' => false ) ) ),
			// Informational: skipped by default.
			array( 'id' => 4, 'software_type' => 'theme', 'slug' => 'gamma', 'informational' => true, 'affected' => array( array( 'from' => '*', 'from_inclusive' => true, 'to' => '*', 'to_inclusive' => true ) ) ),
			// Same slug, other type: not a match.
			array( 'id' => 5, 'software_type' => 'theme', 'slug' => 'alpha', 'informational' => false, 'affected' => array( array( 'from' => '*', 'from_inclusive' => true, 'to' => '*', 'to_inclusive' => true ) ) ),
			// No ranges at all: never matched.
			array( 'id' => 6, 'software_type' => 'plugin', 'slug' => 'alpha', 'informational' => false, 'affected' => array() ),
		);
		$m = Matcher::match( $this->inventory(), $records, false );
		$this->assertSame( array( '1|plugin:alpha', '3|plugin:beta' ), array_keys( $m ) );
		$this->assertSame( Matcher::MATCH_AFFECTED, $m['1|plugin:alpha']['match_type'] );
		$this->assertSame( Matcher::MATCH_UNKNOWN, $m['3|plugin:beta']['match_type'] );

		$with_info = Matcher::match( $this->inventory(), $records, true );
		$this->assertArrayHasKey( '4|theme:gamma', $with_info );

		// Running twice gives the same keys: no duplicates.
		$this->assertSame( array_keys( $m ), array_keys( Matcher::match( $this->inventory(), array_merge( $records, $records ), false ) ) );
	}

	public function test_resolution_reasons(): void {
		$inv     = array( 'plugin:alpha' => array( 'version' => '1.6' ) );
		$finding = array( 'software_type' => 'plugin', 'slug' => 'alpha', 'record_id' => 1, 'installed_version' => '1.5' );
		$this->assertSame( array( 'reason' => 'updated', 'version' => '1.6' ), Matcher::resolution( $finding, $inv, array( 1 => true ) ) );
		$this->assertSame( 'source_removed', Matcher::resolution( $finding, $inv, array() )['reason'] );
		$this->assertSame( 'removed', Matcher::resolution( $finding, array(), array( 1 => true ) )['reason'] );
		$same = array( 'plugin:alpha' => array( 'version' => '1.5' ) );
		$this->assertSame( 'record_changed', Matcher::resolution( $finding, $same, array( 1 => true ) )['reason'] );
	}

	public function test_core_release_record(): void {
		$map = array(
			'6.8'   => 'insecure',
			'6.8.1' => 'insecure',
			'6.8.2' => 'outdated',
			'6.9'   => 'outdated',
			'7.0'   => 'latest',
			'4.6'   => 'insecure',
			'4.6.1' => 'insecure',
		);
		$r = CoreReleaseProvider::record_for( '6.8.1', $map );
		$this->assertNotNull( $r );
		$this->assertSame( 'core-6.8', $r['source_id'] );
		$this->assertSame( array( '6.8.2' ), $r['patched_versions'] );
		$this->assertSame( Severity::UNRATED, $r['severity'], 'WordPress.org gives no severity; none is invented.' );
		$m = Matcher::match(
			array( array( 'key' => 'core:wordpress', 'type' => 'core', 'slug' => 'wordpress', 'name' => 'WordPress', 'version' => '6.8.1' ) ),
			array( $r + array( 'id' => 9 ) ),
			false
		);
		$this->assertCount( 1, $m );
		$fixed = Matcher::match(
			array( array( 'key' => 'core:wordpress', 'type' => 'core', 'slug' => 'wordpress', 'name' => 'WordPress', 'version' => '6.8.2' ) ),
			array( $r + array( 'id' => 9 ) ),
			false
		);
		$this->assertCount( 0, $fixed, 'The fixed release of the branch is not affected.' );

		// Whole branch insecure: the fix is the current release.
		$old = CoreReleaseProvider::record_for( '4.6.1', $map );
		$this->assertNotNull( $old );
		$this->assertSame( array( '7.0' ), $old['patched_versions'] );

		// Branch without insecure releases, or an unlisted version: no record.
		$this->assertNull( CoreReleaseProvider::record_for( '6.9', $map ) );
		$this->assertNull( CoreReleaseProvider::record_for( '7.1-alpha', $map ) );
		$this->assertNull( CoreReleaseProvider::record_for( 'garbage', $map ) );
	}

	public function test_directory_interpret(): void {
		$now     = 1800000000;
		$trusted = array( 'key' => 'plugin:foo', 'type' => 'plugin', 'slug' => 'foo', 'name' => 'Foo Forms', 'wporg' => true );
		$closed  = Directory::interpret(
			$trusted,
			array( 'error' => 'closed', 'name' => 'Foo Forms', 'slug' => 'foo', 'closed' => true, 'closed_date' => '2026-01-01', 'reason' => 'security-issue', 'reason_text' => 'Security Issue' ),
			$now
		);
		$this->assertTrue( $closed['closed'] );
		$h = Directory::health_from( $closed, 2, $now );
		$this->assertTrue( $h['closed'] );
		$this->assertTrue( $h['security_closure'] );

		// An unidentified plugin whose name differs from the directory entry: ignored.
		$custom   = array( 'key' => 'plugin:foo', 'type' => 'plugin', 'slug' => 'foo', 'name' => 'Agency Custom Tools', 'wporg' => false );
		$mismatch = Directory::interpret( $custom, array( 'name' => 'Foo Forms', 'version' => '1.0', 'last_updated' => '2019-01-01 1:00pm GMT' ), $now );
		$this->assertFalse( $mismatch['found'] );
		$this->assertFalse( Directory::health_from( $mismatch, 2, $now )['abandoned'] );

		// Same name with a tagline: accepted; old last update: abandoned.
		$tagged = array( 'key' => 'plugin:akismet', 'type' => 'plugin', 'slug' => 'akismet', 'name' => 'Akismet Anti-spam', 'wporg' => false );
		$entry  = Directory::interpret( $tagged, array( 'name' => 'Akismet Anti-spam: Spam Protection', 'version' => '5.0', 'last_updated' => '2020-01-01 1:00pm GMT' ), $now );
		$this->assertTrue( $entry['found'] );
		$health = Directory::health_from( $entry, 2, $now );
		$this->assertTrue( $health['abandoned'] );
		$this->assertFalse( Directory::health_from( $entry, 10, $now )['abandoned'] );

		// Not in the directory.
		$missing = Directory::interpret( $trusted, array( 'error' => 'Plugin not found.' ), $now );
		$this->assertFalse( $missing['found'] );
	}

	public function test_same_name(): void {
		$this->assertTrue( Directory::same_name( 'WooCommerce', 'WooCommerce' ) );
		$this->assertTrue( Directory::same_name( 'Akismet Anti-spam', 'Akismet Anti-spam: Spam Protection' ) );
		$this->assertTrue( Directory::same_name( 'Contact Form 7', 'contact form 7' ) );
		$this->assertFalse( Directory::same_name( 'Agency Tools', 'Foo Forms' ) );
		$this->assertFalse( Directory::same_name( '', 'Foo' ) );
	}
}
