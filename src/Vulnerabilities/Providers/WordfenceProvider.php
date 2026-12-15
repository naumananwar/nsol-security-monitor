<?php
/**
 * Wordfence Intelligence vulnerability data (opt-in).
 *
 * Uses the Wordfence Intelligence v3 production feed, which requires an API
 * key that each site owner creates free of charge in their own
 * wordfence.com account. The Wordfence terms do not allow sharing a key, so
 * NSOL Security Monitor ships none and the feed is only contacted once the site owner
 * has added their key.
 *
 * The feed is one large JSON document. It is downloaded to a temporary
 * file and read in steps; only records for software installed on this site
 * are kept. Records are shown with the copyright and licence notices the
 * Wordfence terms require.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Vulnerabilities\Providers;

use NsolSecurityMonitor\Login\TwoFactor\SecretBox;
use NsolSecurityMonitor\Vulnerabilities\Inventory;
use NsolSecurityMonitor\Vulnerabilities\JsonFeedReader;
use NsolSecurityMonitor\Vulnerabilities\Severity;

defined( 'ABSPATH' ) || exit;

final class WordfenceProvider implements Provider {

	public const ID = 'wordfence';

	public const KEY_OPTION = 'nsolsm_wordfence_key';

	public const FEED_URL = 'https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production';

	public function __construct( private SecretBox $box ) {}

	public function id(): string {
		return self::ID;
	}

	public function label(): string {
		return 'Wordfence Intelligence';
	}

	public function configured(): bool {
		return '' !== $this->key();
	}

	public function attribution(): array {
		return array(
			'text' => 'Vulnerability data provided by Wordfence Intelligence (Defiant, Inc.).',
			'url'  => 'https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/',
		);
	}

	public function min_interval(): int {
		return HOUR_IN_SECONDS;
	}

	/**
	 * The stored key, or '' when none is set or it cannot be decrypted
	 * (for example after the site's security keys changed).
	 */
	public function key(): string {
		$plain = $this->box->open( get_site_option( self::KEY_OPTION ) );
		return null === $plain ? '' : $plain;
	}

	public function key_unreadable(): bool {
		$stored = get_site_option( self::KEY_OPTION );
		return is_array( $stored ) && null === $this->box->open( $stored );
	}

	/**
	 * Store a key, encrypted. Returns an error message, or '' on success.
	 * The key is not tested here: the feed allows few requests per key, so
	 * the first download checks it.
	 */
	public function set_key( string $key ): string {
		$key = trim( $key );
		if ( ! preg_match( '/^[A-Za-z0-9._\-]{20,256}$/', $key ) ) {
			return __( 'This does not look like a Wordfence Intelligence API key.', 'nsol-security-monitor' );
		}
		update_site_option( self::KEY_OPTION, $this->box->seal( $key ) );
		return '';
	}

	public function remove_key(): void {
		delete_site_option( self::KEY_OPTION );
	}

	public function fetch( array $state, array $wanted, array $installed, callable $store, callable $should_stop ): array {
		$key = $this->key();
		if ( '' === $key ) {
			return $this->fail( $state, __( 'No Wordfence Intelligence API key is set.', 'nsol-security-monitor' ) );
		}

		$file = isset( $state['file'] ) && is_string( $state['file'] ) ? $state['file'] : '';
		if ( '' === $file || ! is_file( $file ) ) {
			return $this->download( $key, $state );
		}

		$reader = new JsonFeedReader( $file );
		$offset = isset( $state['offset'] ) ? (int) $state['offset'] : 0;
		$result = $reader->read(
			$offset,
			function ( string $id, string $raw ) use ( $wanted, $store ): void {
				$data = json_decode( $raw, true );
				if ( ! is_array( $data ) ) {
					return;
				}
				foreach ( self::normalize( $id, $data, $wanted ) as $record ) {
					$store( $record );
				}
			},
			$should_stop
		);

		if ( '' !== $result['error'] ) {
			$this->cleanup( $file );
			return $this->fail( array(), $result['error'] );
		}
		if ( ! $result['done'] ) {
			$state['offset'] = $result['offset'];
			return array(
				'done'   => false,
				'state'  => $state,
				'result' => '',
				'error'  => '',
			);
		}
		$this->cleanup( $file );
		return array(
			'done'   => true,
			'state'  => array(),
			'result' => 'ok',
			'error'  => '',
			'etag'   => isset( $state['etag'] ) ? (string) $state['etag'] : '',
		);
	}

	/**
	 * @param array<string, mixed> $state State.
	 * @return array{done: bool, state: array<string, mixed>, result: string, error: string, etag?: string}
	 */
	private function download( string $key, array $state ): array {
		$dir  = trailingslashit( get_temp_dir() );
		$file = $dir . 'nsolsm-wordfence-' . wp_generate_password( 12, false ) . '.json';

		$headers = array(
			'Authorization' => 'Bearer ' . $key,
			'Accept'        => 'application/json',
		);
		$etag    = isset( $state['previous_etag'] ) ? (string) $state['previous_etag'] : '';
		if ( '' !== $etag ) {
			$headers['If-None-Match'] = $etag;
		}

		$response = wp_safe_remote_get(
			self::FEED_URL,
			array(
				'timeout'  => 120,
				'stream'   => true,
				'filename' => $file,
				'headers'  => $headers,
			)
		);
		if ( is_wp_error( $response ) ) {
			$this->cleanup( $file );
			/* translators: %s: error message from the HTTP client. */
			return $this->fail( array(), sprintf( __( 'Could not download the Wordfence Intelligence feed: %s', 'nsol-security-monitor' ), $response->get_error_message() ) );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( 304 === $code ) {
			$this->cleanup( $file );
			return array(
				'done'   => true,
				'state'  => array(),
				'result' => 'not_modified',
				'error'  => '',
				'etag'   => $etag,
			);
		}
		if ( 200 !== $code ) {
			$this->cleanup( $file );
			if ( 401 === $code || 403 === $code ) {
				return $this->fail( array(), __( 'Wordfence rejected the API key (HTTP 401/403). Check the key in your wordfence.com account.', 'nsol-security-monitor' ) );
			}
			if ( 429 === $code ) {
				return $this->fail( array(), __( 'Wordfence usage limit reached (HTTP 429). NSOL Security Monitor will try again later.', 'nsol-security-monitor' ) );
			}
			/* translators: %d: HTTP status code. */
			return $this->fail( array(), sprintf( __( 'The Wordfence Intelligence feed returned HTTP %d.', 'nsol-security-monitor' ), $code ) );
		}
		if ( ! is_file( $file ) || filesize( $file ) < 2 ) {
			$this->cleanup( $file );
			return $this->fail( array(), __( 'The Wordfence Intelligence feed download was empty.', 'nsol-security-monitor' ) );
		}
		return array(
			'done'   => false,
			'state'  => array(
				'file'   => $file,
				'offset' => 0,
				'etag'   => (string) wp_remote_retrieve_header( $response, 'etag' ),
			),
			'result' => '',
			'error'  => '',
		);
	}

	/**
	 * Turn one feed entry into NSOL Security Monitor records, one per installed product it affects.
	 *
	 * @param array<string, mixed> $data   Decoded feed entry.
	 * @param array<string, true>  $wanted Inventory keys.
	 * @return list<array<string, mixed>>
	 */
	public static function normalize( string $id, array $data, array $wanted ): array {
		$software = isset( $data['software'] ) && is_array( $data['software'] ) ? $data['software'] : array();
		$out      = array();
		$base     = null;
		foreach ( $software as $sw ) {
			if ( ! is_array( $sw ) ) {
				continue;
			}
			$type = isset( $sw['type'] ) && is_string( $sw['type'] ) ? $sw['type'] : '';
			$slug = isset( $sw['slug'] ) && is_string( $sw['slug'] ) ? strtolower( $sw['slug'] ) : '';
			if ( 'core' === $type ) {
				$slug = Inventory::CORE_SLUG;
			}
			if ( ! in_array( $type, array( 'core', 'plugin', 'theme' ), true ) || '' === $slug || ! isset( $wanted[ $type . ':' . $slug ] ) ) {
				continue;
			}
			$base ??= self::base( $id, $data );

			$ranges = array();
			$aff    = isset( $sw['affected_versions'] ) && is_array( $sw['affected_versions'] ) ? $sw['affected_versions'] : array();
			foreach ( $aff as $r ) {
				if ( ! is_array( $r ) ) {
					continue;
				}
				$ranges[] = array(
					'from'           => isset( $r['from_version'] ) ? (string) $r['from_version'] : '*',
					'from_inclusive' => ! empty( $r['from_inclusive'] ),
					'to'             => isset( $r['to_version'] ) ? (string) $r['to_version'] : '*',
					'to_inclusive'   => ! empty( $r['to_inclusive'] ),
				);
			}
			$patched_versions = array();
			if ( isset( $sw['patched_versions'] ) && is_array( $sw['patched_versions'] ) ) {
				foreach ( $sw['patched_versions'] as $pv ) {
					if ( is_scalar( $pv ) && '' !== (string) $pv ) {
						$patched_versions[] = (string) $pv;
					}
				}
			}
			$k = $type . ':' . $slug;
			if ( isset( $out[ $k ] ) ) {
				// The same product listed twice in one entry: combine its ranges.
				$out[ $k ]['affected']         = array_merge( $out[ $k ]['affected'], $ranges );
				$out[ $k ]['patched_versions'] = array_values( array_unique( array_merge( $out[ $k ]['patched_versions'], $patched_versions ) ) );
				continue;
			}
			$out[ $k ] = array_merge(
				$base,
				array(
					'software_type'    => $type,
					'slug'             => $slug,
					'software_name'    => isset( $sw['name'] ) ? self::text( (string) $sw['name'] ) : $slug,
					'affected'         => $ranges,
					'patched'          => ! empty( $sw['patched'] ),
					'patched_versions' => $patched_versions,
					'remediation'      => isset( $sw['remediation'] ) ? self::text_multiline( (string) $sw['remediation'] ) : '',
				)
			);
		}
		return array_values( $out );
	}

	/**
	 * Fields shared by every product a feed entry affects.
	 *
	 * @param array<string, mixed> $data Decoded feed entry.
	 * @return array<string, mixed>
	 */
	private static function base( string $id, array $data ): array {
		$cvss   = isset( $data['cvss'] ) && is_array( $data['cvss'] ) ? $data['cvss'] : array();
		$score  = isset( $cvss['score'] ) && is_numeric( $cvss['score'] ) ? round( (float) $cvss['score'], 1 ) : null;
		$rating = isset( $cvss['rating'] ) ? (string) $cvss['rating'] : '';

		$refs = array();
		if ( isset( $data['references'] ) && is_array( $data['references'] ) ) {
			foreach ( $data['references'] as $ref ) {
				if ( is_string( $ref ) && wp_http_validate_url( $ref ) ) {
					$refs[] = esc_url_raw( $ref );
				}
			}
		}
		// The Wordfence record page; the licence requires linking to it.
		$reference = '';
		foreach ( $refs as $ref ) {
			if ( str_contains( $ref, 'wordfence.com/threat-intel/' ) ) {
				$reference = $ref;
				break;
			}
		}
		if ( '' === $reference && array() !== $refs ) {
			$reference = $refs[0];
		}

		$cwe = '';
		if ( isset( $data['cwe'] ) && is_array( $data['cwe'] ) && isset( $data['cwe']['id'] ) ) {
			$cwe = 'CWE-' . (int) $data['cwe']['id'] . ( isset( $data['cwe']['name'] ) ? ' ' . self::text( (string) $data['cwe']['name'] ) : '' );
		}

		$copyrights = array();
		if ( isset( $data['copyrights'] ) && is_array( $data['copyrights'] ) ) {
			foreach ( $data['copyrights'] as $holder => $c ) {
				if ( is_string( $c ) && '' !== $c ) {
					// The general copyright statement ("message").
					$copyrights[] = array(
						'holder'      => sanitize_key( (string) $holder ),
						'notice'      => self::text( $c ),
						'license'     => '',
						'license_url' => '',
					);
					continue;
				}
				if ( ! is_array( $c ) ) {
					continue;
				}
				$copyrights[] = array(
					'holder'      => sanitize_key( (string) $holder ),
					'notice'      => isset( $c['notice'] ) ? self::text( (string) $c['notice'] ) : '',
					'license'     => isset( $c['license'] ) ? self::text( (string) $c['license'] ) : '',
					'license_url' => isset( $c['license_url'] ) ? esc_url_raw( (string) $c['license_url'] ) : '',
				);
			}
		}

		$cve = isset( $data['cve'] ) && is_string( $data['cve'] ) && preg_match( '/^CVE-\d{4}-\d{4,}$/', $data['cve'] ) ? $data['cve'] : '';

		return array(
			'source'        => self::ID,
			'source_id'     => substr( self::text( isset( $data['id'] ) ? (string) $data['id'] : $id ), 0, 100 ),
			'title'         => isset( $data['title'] ) ? self::text( (string) $data['title'] ) : '',
			'description'   => isset( $data['description'] ) ? self::text_multiline( (string) $data['description'] ) : '',
			'severity'      => Severity::from_cvss( $rating, $score ),
			'cvss_score'    => $score,
			'cvss_rating'   => self::text( $rating ),
			'cvss_vector'   => isset( $cvss['vector'] ) ? self::text( (string) $cvss['vector'] ) : '',
			'cve'           => $cve,
			'cwe'           => $cwe,
			'reference_url' => $reference,
			'refs'          => $refs,
			'informational' => ! empty( $data['informational'] ),
			'published'     => self::time( $data['published'] ?? null ),
			'updated'       => self::time( $data['updated'] ?? null ),
			'copyrights'    => $copyrights,
		);
	}

	/**
	 * Plain text from the feed. Kept as text (not HTML-encoded) because
	 * titles contain comparisons such as "<= 1.2"; every output escapes it.
	 */
	public static function text( string $value ): string {
		return trim( (string) preg_replace( '/\s+/u', ' ', self::text_multiline( $value ) ) );
	}

	public static function text_multiline( string $value ): string {
		$value = wp_check_invalid_utf8( $value );
		// Remove markup but keep a bare "<" or ">" that is part of the text.
		$value = (string) preg_replace( '#<(script|style)\b[^>]*>.*?</\1\s*>#is', '', $value );
		$value = (string) preg_replace( '#</?[a-zA-Z][^<>]*>#', '', $value );
		$value = (string) preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $value );
		return trim( $value );
	}

	private static function time( mixed $value ): int {
		if ( ! is_string( $value ) || '' === $value ) {
			return 0;
		}
		$ts = strtotime( $value . ' UTC' );
		return false === $ts ? 0 : $ts;
	}

	/**
	 * @param array<string, mixed> $state State.
	 * @return array{done: bool, state: array<string, mixed>, result: string, error: string}
	 */
	private function fail( array $state, string $error ): array {
		if ( isset( $state['file'] ) && is_string( $state['file'] ) ) {
			$this->cleanup( $state['file'] );
		}
		return array(
			'done'   => true,
			'state'  => array(),
			'result' => 'error',
			'error'  => $error,
		);
	}

	private function cleanup( string $file ): void {
		if ( '' !== $file && is_file( $file ) && str_contains( basename( $file ), 'nsolsm-wordfence-' ) ) {
			wp_delete_file( $file );
		}
	}
}
