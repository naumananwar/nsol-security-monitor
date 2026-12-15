<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Integrity\OfficialChecksums;
use NsolSecurityMonitor\Integrity\RiskAssessor;
use NsolSecurityMonitor\Integrity\Scope;

final class RiskAssessorTest extends TestCase {

	/**
	 * @param array<string, mixed> $over Overrides.
	 * @return array{risk: int, reasons: list<string>}
	 */
	private static function assess( array $over ): array {
		return RiskAssessor::assess(
			array_merge(
				array(
					'type'           => 'modified',
					'area'           => Scope::AREA_PLUGIN,
					'path'           => '/site/wp-content/plugins/x/x.php',
					'reference'      => OfficialChecksums::NONE,
					'correlated'     => false,
					'recent_changes' => 0,
				),
				$over
			)
		);
	}

	/** @return array<string, array{array<string, mixed>, int, string}> */
	public static function cases(): array {
		return array(
			'php in uploads'          => array( array( 'type' => 'added', 'area' => Scope::AREA_UPLOAD, 'path' => '/site/wp-content/uploads/2026/x.php' ), RiskAssessor::CRITICAL, 'executable_in_uploads' ),
			'double ext in uploads'   => array( array( 'type' => 'added', 'area' => Scope::AREA_UPLOAD, 'path' => '/site/wp-content/uploads/a.php.jpg' ), RiskAssessor::CRITICAL, 'executable_in_uploads' ),
			'htaccess in uploads'     => array( array( 'type' => 'added', 'area' => Scope::AREA_UPLOAD, 'path' => '/site/wp-content/uploads/.htaccess' ), RiskAssessor::HIGH, 'server_config_in_uploads' ),
			'svg in uploads'          => array( array( 'type' => 'added', 'area' => Scope::AREA_UPLOAD, 'path' => '/site/wp-content/uploads/a.svg' ), RiskAssessor::LOW, 'script_in_uploads' ),
			'core php modified'       => array( array( 'area' => Scope::AREA_CORE, 'path' => '/site/wp-includes/load.php', 'reference' => OfficialChecksums::MISMATCH ), RiskAssessor::HIGH, 'core_modified' ),
			'core txt modified'       => array( array( 'area' => Scope::AREA_ROOT, 'path' => '/site/license.txt', 'reference' => OfficialChecksums::MISMATCH ), RiskAssessor::MEDIUM, 'core_modified' ),
			'unlisted core php'       => array( array( 'type' => 'added', 'area' => Scope::AREA_CORE, 'path' => '/site/wp-admin/evil.php', 'reference' => OfficialChecksums::UNLISTED ), RiskAssessor::HIGH, 'not_in_core_release' ),
			'user.ini added'          => array( array( 'type' => 'added', 'area' => Scope::AREA_CONFIG, 'path' => '/site/.user.ini' ), RiskAssessor::HIGH, 'php_config_added' ),
			'wp-config modified'      => array( array( 'area' => Scope::AREA_CONFIG, 'path' => '/site/wp-config.php' ), RiskAssessor::MEDIUM, 'config_changed' ),
			'plugin php no reference' => array( array(), RiskAssessor::LOW, 'no_reference' ),
			'plugin txt no reference' => array( array( 'path' => '/site/wp-content/plugins/x/readme.txt' ), RiskAssessor::INFO, 'no_reference' ),
			'plugin official mismatch' => array( array( 'reference' => OfficialChecksums::MISMATCH ), RiskAssessor::HIGH, 'official_mismatch' ),
			'unknown php in content'  => array( array( 'type' => 'added', 'area' => Scope::AREA_CONTENT, 'path' => '/site/wp-content/x.php' ), RiskAssessor::HIGH, 'unknown_php_in_content' ),
			'disguised name'          => array( array( 'type' => 'added', 'path' => '/site/wp-content/plugins/x/photo.jpg.php' ), RiskAssessor::MEDIUM, 'disguised_name' ),
			'world writable perms'    => array( array( 'type' => 'perms', 'old_perms' => 0o644, 'new_perms' => 0o666 ), RiskAssessor::MEDIUM, 'world_writable' ),
			'modified and writable'   => array( array( 'path' => '/site/wp-content/plugins/x/readme.txt', 'old_perms' => 0o644, 'new_perms' => 0o666 ), RiskAssessor::MEDIUM, 'world_writable' ),
			'plain perms change'      => array( array( 'type' => 'perms', 'old_perms' => 0o644, 'new_perms' => 0o640 ), RiskAssessor::INFO, 'permissions_changed' ),
			'core file deleted'       => array( array( 'type' => 'deleted', 'area' => Scope::AREA_CORE, 'path' => '/site/wp-includes/load.php', 'reference' => OfficialChecksums::MISMATCH ), RiskAssessor::MEDIUM, 'core_file_deleted' ),
			'removed in release'      => array( array( 'type' => 'deleted', 'reference' => OfficialChecksums::UNLISTED ), RiskAssessor::INFO, 'removed_in_official_release' ),
			'official file deleted'   => array( array( 'type' => 'deleted', 'reference' => OfficialChecksums::MISMATCH ), RiskAssessor::LOW, 'official_file_deleted' ),
		);
	}

	/**
	 * @param array<string, mixed> $over Overrides.
	 */
	#[DataProvider( 'cases' )]
	public function test_levels( array $over, int $risk, string $reason ): void {
		$out = self::assess( $over );
		$this->assertSame( $risk, $out['risk'], implode( ',', $out['reasons'] ) );
		$this->assertContains( $reason, $out['reasons'] );
	}

	public function test_official_match_is_info(): void {
		$out = self::assess( array( 'reference' => OfficialChecksums::MATCH, 'recent_changes' => 10 ) );
		$this->assertSame( RiskAssessor::INFO, $out['risk'] );
		$this->assertSame( array( 'matches_official' ), $out['reasons'] );
	}

	public function test_update_correlation_lowers_risk_to_at_most_low(): void {
		$out = self::assess( array( 'type' => 'added', 'area' => Scope::AREA_CONTENT, 'path' => '/site/wp-content/x.php', 'correlated' => true ) );
		$this->assertSame( RiskAssessor::LOW, $out['risk'] );
		$this->assertContains( 'during_update', $out['reasons'] );
	}

	public function test_update_correlation_never_excuses_mismatch_or_upload_code(): void {
		$this->assertSame( RiskAssessor::HIGH, self::assess( array( 'reference' => OfficialChecksums::MISMATCH, 'correlated' => true ) )['risk'] );
		$this->assertSame( RiskAssessor::CRITICAL, self::assess( array( 'type' => 'added', 'area' => Scope::AREA_UPLOAD, 'path' => '/site/wp-content/uploads/x.php', 'correlated' => true ) )['risk'] );
	}

	public function test_repeated_changes_raise_risk(): void {
		$out = self::assess( array( 'recent_changes' => RiskAssessor::REPEAT_THRESHOLD - 1 ) );
		$this->assertSame( RiskAssessor::MEDIUM, $out['risk'] );
		$this->assertContains( 'repeated_changes', $out['reasons'] );
		$this->assertNotContains( 'repeated_changes', self::assess( array( 'recent_changes' => 0 ) )['reasons'] );
	}

	public function test_level_names_round_trip(): void {
		foreach ( RiskAssessor::levels() as $level => $name ) {
			$this->assertSame( $name, RiskAssessor::level_name( $level ) );
			$this->assertSame( $level, RiskAssessor::level_from_name( $name ) );
		}
		$this->assertSame( RiskAssessor::INFO, RiskAssessor::level_from_name( 'bogus' ) );
	}
}
