<?php
/**
 * Rates a file change.
 *
 * A change is not malicious by itself: plugins write files, administrators
 * edit configuration, updates replace thousands of files. The risk level
 * says how much a change deserves attention, from where it happened, what
 * kind of file it is, whether it matches an official release, whether it
 * coincided with a WordPress update, and how often the file has changed.
 * Every level comes with the reasons that produced it.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Integrity;

defined( 'ABSPATH' ) || exit;

final class RiskAssessor {

	public const INFO     = 1;
	public const LOW      = 2;
	public const MEDIUM   = 3;
	public const HIGH     = 4;
	public const CRITICAL = 5;

	/** Changes in this many days make a file "repeatedly changed". */
	public const REPEAT_WINDOW_DAYS = 30;
	public const REPEAT_THRESHOLD   = 3;

	/**
	 * @param array{type: string, area: string, path: string, reference: string, correlated: bool, recent_changes: int, old_perms?: int|null, new_perms?: int|null} $c Change.
	 * @return array{risk: int, reasons: list<string>}
	 */
	public static function assess( array $c ): array {
		$type    = $c['type'];
		$area    = $c['area'];
		$path    = $c['path'];
		$ref     = $c['reference'];
		$name    = strtolower( basename( $path ) );
		$is_php  = Scope::is_php( $path ) || (bool) preg_match( '/\.(php\d?|phtml|phar|pht)\./i', $name );
		$reasons = array();
		$risk    = self::INFO;

		if ( 'perms' === $type ) {
			$new = (int) ( $c['new_perms'] ?? 0 );
			$old = (int) ( $c['old_perms'] ?? 0 );
			if ( ( $new & 0o002 ) && ! ( $old & 0o002 ) ) {
				$risk      = self::MEDIUM;
				$reasons[] = 'world_writable';
			} elseif ( $is_php && ( $new & 0o111 ) && ! ( $old & 0o111 ) ) {
				$risk      = self::LOW;
				$reasons[] = 'made_executable';
			} else {
				$reasons[] = 'permissions_changed';
			}
			if ( in_array( $area, array( Scope::AREA_CONFIG, Scope::AREA_DROPIN ), true ) && $risk < self::MEDIUM ) {
				$risk      = self::LOW;
				$reasons[] = 'sensitive_file';
			}
			return self::finish( $risk, $reasons, $c );
		}

		if ( OfficialChecksums::MATCH === $ref ) {
			// Identical to the official release: nothing to review.
			return array(
				'risk'    => self::INFO,
				'reasons' => array( 'matches_official' ),
			);
		}

		if ( 'deleted' === $type ) {
			if ( in_array( $area, array( Scope::AREA_CORE, Scope::AREA_ROOT ), true ) && OfficialChecksums::NONE !== $ref && OfficialChecksums::UNLISTED !== $ref ) {
				$risk      = self::MEDIUM;
				$reasons[] = 'core_file_deleted';
			} elseif ( Scope::AREA_CONFIG === $area ) {
				$risk      = self::LOW;
				$reasons[] = 'config_deleted';
			} elseif ( OfficialChecksums::UNLISTED === $ref ) {
				$reasons[] = 'removed_in_official_release';
			} elseif ( OfficialChecksums::MISMATCH === $ref ) {
				$risk      = self::LOW;
				$reasons[] = 'official_file_deleted';
			} else {
				$reasons[] = 'file_deleted';
			}
			return self::finish( $risk, $reasons, $c );
		}

		// Added or modified content.
		switch ( $area ) {
			case Scope::AREA_UPLOAD:
				if ( $is_php || in_array( Scope::extension( $path ), array( 'phar', 'cgi', 'pl', 'py', 'sh', 'shtml', 'asp', 'aspx', 'jsp', 'exe' ), true ) ) {
					$risk      = self::CRITICAL;
					$reasons[] = 'executable_in_uploads';
				} elseif ( str_starts_with( $name, '.' ) || 'ini' === Scope::extension( $path ) ) {
					$risk      = self::HIGH;
					$reasons[] = 'server_config_in_uploads';
				} else {
					$risk      = self::LOW;
					$reasons[] = 'script_in_uploads';
				}
				break;

			case Scope::AREA_CORE:
			case Scope::AREA_ROOT:
				if ( OfficialChecksums::MISMATCH === $ref ) {
					$risk      = $is_php ? self::HIGH : self::MEDIUM;
					$reasons[] = 'core_modified';
				} elseif ( OfficialChecksums::UNLISTED === $ref ) {
					$risk      = $is_php ? self::HIGH : self::MEDIUM;
					$reasons[] = 'not_in_core_release';
				} elseif ( Scope::AREA_ROOT === $area && $is_php ) {
					$risk      = self::MEDIUM;
					$reasons[] = 'php_in_root';
				} elseif ( OfficialChecksums::UNAVAILABLE === $ref ) {
					$risk      = $is_php ? self::MEDIUM : self::LOW;
					$reasons[] = 'core_unverified';
				} else {
					$reasons[] = 'root_file_changed';
				}
				break;

			case Scope::AREA_CONFIG:
				if ( in_array( $name, array( '.user.ini', 'php.ini' ), true ) && 'added' === $type ) {
					$risk      = self::HIGH;
					$reasons[] = 'php_config_added';
				} else {
					$risk      = self::MEDIUM;
					$reasons[] = 'config_changed';
				}
				break;

			case Scope::AREA_DROPIN:
				$risk      = self::MEDIUM;
				$reasons[] = 'dropin_changed';
				break;

			case Scope::AREA_CONTENT:
				if ( $is_php ) {
					$risk      = self::HIGH;
					$reasons[] = 'unknown_php_in_content';
				} else {
					$reasons[] = 'content_file_changed';
				}
				break;

			case Scope::AREA_MU_PLUGIN:
				$risk      = $is_php ? self::MEDIUM : self::INFO;
				$reasons[] = 'mu_plugin_changed';
				break;

			case Scope::AREA_PLUGIN:
			case Scope::AREA_THEME:
				if ( OfficialChecksums::MISMATCH === $ref ) {
					$risk      = $is_php ? self::HIGH : self::MEDIUM;
					$reasons[] = 'official_mismatch';
				} elseif ( OfficialChecksums::UNLISTED === $ref ) {
					$risk      = $is_php ? self::MEDIUM : self::INFO;
					$reasons[] = 'not_in_official_release';
				} else {
					$risk      = $is_php ? self::LOW : self::INFO;
					$reasons[] = 'no_reference';
				}
				break;

			default:
				$risk      = $is_php ? self::LOW : self::INFO;
				$reasons[] = 'no_reference';
		}

		$new_perms = (int) ( $c['new_perms'] ?? 0 );
		$old_perms = (int) ( $c['old_perms'] ?? 0 );
		if ( 'modified' === $type && ( $new_perms & 0o002 ) && ! ( $old_perms & 0o002 ) ) {
			$risk      = max( $risk, self::MEDIUM );
			$reasons[] = 'world_writable';
		}

		if ( $is_php && preg_match( '/\.(jpe?g|png|gif|ico|bmp|webp|txt|pdf|css)\.php\d?$/i', $name ) ) {
			$risk      = min( self::CRITICAL, $risk + 1 );
			$reasons[] = 'disguised_name';
		}

		return self::finish( $risk, $reasons, $c );
	}

	/**
	 * Apply update correlation and repetition.
	 *
	 * @param list<string>         $reasons Reasons.
	 * @param array<string, mixed> $c       Change.
	 * @return array{risk: int, reasons: list<string>}
	 */
	private static function finish( int $risk, array $reasons, array $c ): array {
		$official_problem = in_array( $c['reference'], array( OfficialChecksums::MISMATCH ), true );
		$never_lower      = in_array( 'executable_in_uploads', $reasons, true ) || in_array( 'server_config_in_uploads', $reasons, true );
		if ( ! empty( $c['correlated'] ) ) {
			$reasons[] = 'during_update';
			if ( ! $official_problem && ! $never_lower ) {
				$risk = max( self::INFO, min( $risk - 1, self::LOW ) );
			}
		}
		if ( (int) $c['recent_changes'] + 1 >= self::REPEAT_THRESHOLD ) {
			$risk      = min( self::CRITICAL, $risk + 1 );
			$reasons[] = 'repeated_changes';
		}
		return array(
			'risk'    => $risk,
			'reasons' => array_values( array_unique( $reasons ) ),
		);
	}

	/**
	 * @return array<int, string>
	 */
	public static function levels(): array {
		return array(
			self::INFO     => 'info',
			self::LOW      => 'low',
			self::MEDIUM   => 'medium',
			self::HIGH     => 'high',
			self::CRITICAL => 'critical',
		);
	}

	public static function level_name( int $risk ): string {
		return self::levels()[ $risk ] ?? 'info';
	}

	public static function level_from_name( string $name ): int {
		$flip = array_flip( self::levels() );
		return (int) ( $flip[ $name ] ?? self::INFO );
	}

	/**
	 * Plain-language explanation for a reason code.
	 */
	public static function reason_text( string $code ): string {
		$texts = array(
			'matches_official'            => __( 'Identical to the official WordPress.org release.', 'nsol-security-monitor' ),
			'world_writable'              => __( 'The file became writable by every user on the server.', 'nsol-security-monitor' ),
			'made_executable'             => __( 'The PHP file was made executable.', 'nsol-security-monitor' ),
			'permissions_changed'         => __( 'Only the file permissions changed.', 'nsol-security-monitor' ),
			'sensitive_file'              => __( 'Configuration or drop-in file.', 'nsol-security-monitor' ),
			'core_file_deleted'           => __( 'A file from the official WordPress release was removed.', 'nsol-security-monitor' ),
			'config_deleted'              => __( 'A configuration file was removed.', 'nsol-security-monitor' ),
			'removed_in_official_release' => __( 'The file is not part of the official release of the installed version, so its removal is expected.', 'nsol-security-monitor' ),
			'file_deleted'                => __( 'The file was removed.', 'nsol-security-monitor' ),
			'official_file_deleted'       => __( 'A file from the official WordPress.org release of this plugin was removed.', 'nsol-security-monitor' ),
			'executable_in_uploads'       => __( 'Executable code in the uploads folder. WordPress never puts code there; this is the most common sign of a successful attack.', 'nsol-security-monitor' ),
			'server_config_in_uploads'    => __( 'Server configuration file in the uploads folder. It can change how the server runs files there.', 'nsol-security-monitor' ),
			'script_in_uploads'           => __( 'Script or HTML file in the uploads folder.', 'nsol-security-monitor' ),
			'core_modified'               => __( 'Differs from the official WordPress release.', 'nsol-security-monitor' ),
			'not_in_core_release'         => __( 'Not part of the official WordPress release, yet inside a core folder.', 'nsol-security-monitor' ),
			'php_in_root'                 => __( 'PHP file in the WordPress folder that is not part of WordPress.', 'nsol-security-monitor' ),
			'core_unverified'             => __( 'Core file; official checksums were not available to verify it.', 'nsol-security-monitor' ),
			'root_file_changed'           => __( 'File in the WordPress folder that is not part of WordPress.', 'nsol-security-monitor' ),
			'php_config_added'            => __( 'New PHP configuration file. These can make PHP load attacker code on every request (auto_prepend_file).', 'nsol-security-monitor' ),
			'config_changed'              => __( 'Site configuration file. Plugins and administrators change it legitimately, but so do attackers.', 'nsol-security-monitor' ),
			'dropin_changed'              => __( 'Drop-in that WordPress loads on every request.', 'nsol-security-monitor' ),
			'unknown_php_in_content'      => __( 'PHP file directly in wp-content that is not a known drop-in.', 'nsol-security-monitor' ),
			'content_file_changed'        => __( 'File directly in wp-content.', 'nsol-security-monitor' ),
			'mu_plugin_changed'           => __( 'Must-use plugin: runs on every request and is not shown in the normal plugin list.', 'nsol-security-monitor' ),
			'official_mismatch'           => __( 'Differs from the official WordPress.org release of the installed version.', 'nsol-security-monitor' ),
			'not_in_official_release'     => __( 'Not part of the official WordPress.org release of this plugin. The plugin may have created it, or it was added by someone else.', 'nsol-security-monitor' ),
			'no_reference'                => __( 'No public original exists for this file (premium, custom or locally edited code), so only the local baseline can be compared.', 'nsol-security-monitor' ),
			'disguised_name'              => __( 'The name imitates an image or document but ends in .php.', 'nsol-security-monitor' ),
			'during_update'               => __( 'Happened during a WordPress update or install of this component.', 'nsol-security-monitor' ),
			'repeated_changes'            => __( 'This file changed repeatedly in the last 30 days.', 'nsol-security-monitor' ),
		);
		return $texts[ $code ] ?? $code;
	}
}
