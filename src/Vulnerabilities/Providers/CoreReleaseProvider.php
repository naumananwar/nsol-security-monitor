<?php
/**
 * WordPress core security status from WordPress.org.
 *
 * WordPress.org publishes which core versions are still current and which
 * are insecure (https://api.wordpress.org/core/stable-check/1.0/). When the
 * installed branch has releases marked insecure, this provider produces one
 * record for that branch: versions below the oldest non-insecure release of
 * the branch are affected. It needs no API key. WordPress.org does not rate
 * severity, so these records stay unrated; alerts treat them as high
 * priority because core security releases fix publicly documented issues.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Vulnerabilities\Providers;

use NsolSecurityMonitor\Vulnerabilities\Severity;
use NsolSecurityMonitor\Vulnerabilities\Version;

defined( 'ABSPATH' ) || exit;

final class CoreReleaseProvider implements Provider {

	public const ID = 'wordpress.org';

	public const URL = 'https://api.wordpress.org/core/stable-check/1.0/';

	public function id(): string {
		return self::ID;
	}

	public function label(): string {
		return 'WordPress.org core releases';
	}

	public function configured(): bool {
		return true;
	}

	public function attribution(): array {
		return array(
			'text' => 'Core release status from WordPress.org.',
			'url'  => 'https://wordpress.org/download/releases/',
		);
	}

	public function min_interval(): int {
		return HOUR_IN_SECONDS;
	}

	public function fetch( array $state, array $wanted, array $installed, callable $store, callable $should_stop ): array {
		$response = wp_safe_remote_get( self::URL, array( 'timeout' => 20 ) );
		if ( is_wp_error( $response ) ) {
			/* translators: %s: error message from the HTTP client. */
			return $this->fail( sprintf( __( 'Could not reach WordPress.org: %s', 'nsol-security-monitor' ), $response->get_error_message() ) );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( 200 !== $code ) {
			/* translators: %d: HTTP status code. */
			return $this->fail( sprintf( __( 'WordPress.org returned HTTP %d for the core release list.', 'nsol-security-monitor' ), $code ) );
		}
		$map = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $map ) || count( $map ) < 10 ) {
			return $this->fail( __( 'The WordPress.org core release list could not be read.', 'nsol-security-monitor' ) );
		}

		$record = self::record_for( $installed['core:wordpress'] ?? '', $map );
		if ( null !== $record ) {
			$store( $record );
		}
		return array(
			'done'   => true,
			'state'  => array(),
			'result' => 'ok',
			'error'  => '',
		);
	}

	/**
	 * The record for the installed version's branch, or null when the
	 * branch has no insecure releases or the version is not listed.
	 *
	 * @param array<mixed, mixed> $map Version => latest|outdated|insecure.
	 * @return array<string, mixed>|null
	 */
	public static function record_for( string $installed, array $map ): ?array {
		$parts = explode( '.', $installed );
		if ( count( $parts ) < 2 || ! ctype_digit( $parts[0] ) || ! ctype_digit( (string) preg_replace( '/\D.*$/', '', $parts[1] ) ) ) {
			return null;
		}
		$branch = $parts[0] . '.' . (int) $parts[1];

		$insecure = array();
		$fixed    = '';
		$latest   = '';
		foreach ( $map as $version => $status ) {
			$version = (string) $version;
			if ( 'latest' === $status ) {
				$latest = $version;
			}
			if ( $version !== $branch && ! str_starts_with( $version, $branch . '.' ) ) {
				continue;
			}
			if ( 'insecure' === $status ) {
				$insecure[] = $version;
			} elseif ( '' === $fixed || -1 === Version::compare( $version, $fixed ) ) {
				$fixed = $version;
			}
		}
		if ( array() === $insecure ) {
			return null;
		}
		// Whole branch insecure: the fix is the current release.
		$whole_branch = '' === $fixed;
		if ( $whole_branch ) {
			$fixed = $latest;
		}
		if ( '' === $fixed ) {
			return null;
		}

		$range = $whole_branch
			? array(
				'from'           => $branch,
				'from_inclusive' => true,
				'to'             => $branch . '.9999',
				'to_inclusive'   => true,
			)
			: array(
				'from'           => $branch,
				'from_inclusive' => true,
				'to'             => $fixed,
				'to_inclusive'   => false,
			);

		$title = $whole_branch
			/* translators: %s: WordPress branch such as 6.2. */
			? sprintf( __( 'WordPress %s is no longer receiving security updates', 'nsol-security-monitor' ), $branch )
			/* translators: 1: WordPress branch such as 6.2, 2: version number. */
			: sprintf( __( 'WordPress %1$s releases before %2$s are marked insecure by WordPress.org', 'nsol-security-monitor' ), $branch, $fixed );

		return array(
			'source'           => self::ID,
			'source_id'        => 'core-' . $branch,
			'software_type'    => 'core',
			'slug'             => 'wordpress',
			'software_name'    => 'WordPress',
			'title'            => $title,
			'description'      => __( 'WordPress.org lists these core versions as insecure: later releases of this branch fix security issues described in the release announcements. Update WordPress to the recommended version or newer.', 'nsol-security-monitor' ),
			'affected'         => array( $range ),
			'patched'          => true,
			'patched_versions' => array( $fixed ),
			/* translators: %s: version number. */
			'remediation'      => sprintf( __( 'Update WordPress to %s or newer.', 'nsol-security-monitor' ), $fixed ),
			'severity'         => Severity::UNRATED,
			'cvss_score'       => null,
			'cvss_rating'      => '',
			'cvss_vector'      => '',
			'cve'              => '',
			'cwe'              => '',
			'reference_url'    => 'https://wordpress.org/news/category/security/',
			'refs'             => array( 'https://wordpress.org/download/releases/' ),
			'informational'    => false,
			'published'        => 0,
			'updated'          => 0,
			'copyrights'       => array(),
		);
	}

	/**
	 * @return array{done: bool, state: array<string, mixed>, result: string, error: string}
	 */
	private function fail( string $error ): array {
		return array(
			'done'   => true,
			'state'  => array(),
			'result' => 'error',
			'error'  => $error,
		);
	}
}
