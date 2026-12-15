<?php
/**
 * Determines the client IP address without trusting spoofable headers.
 *
 * Proxy headers are honoured only when REMOTE_ADDR (the TCP peer) is in the
 * administrator's trusted proxy list. For X-Forwarded-For the chain is walked
 * right-to-left, skipping trusted proxies, so a client-supplied left-most entry
 * can never be selected.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Security;

use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class IpResolver {

	private const HEADERS = array(
		'cloudflare'      => 'HTTP_CF_CONNECTING_IP',
		'x_forwarded_for' => 'HTTP_X_FORWARDED_FOR',
		'x_real_ip'       => 'HTTP_X_REAL_IP',
	);

	private ?string $resolved = null;

	/**
	 * @param string   $source          One of remote_addr|cloudflare|x_forwarded_for|x_real_ip.
	 * @param string[] $trusted_proxies IPs / CIDRs.
	 */
	public function __construct( private string $source = 'remote_addr', private array $trusted_proxies = array() ) {}

	public static function from_settings( Settings $settings ): self {
		$source  = $settings->get( 'network', 'ip_source', 'remote_addr' );
		$proxies = $settings->get( 'network', 'trusted_proxies', array() );
		return new self( is_string( $source ) ? $source : 'remote_addr', is_array( $proxies ) ? $proxies : array() );
	}

	/**
	 * Client IP for the current request, or '' when unknown (e.g. CLI).
	 */
	public function client_ip(): string {
		if ( null === $this->resolved ) {
			// Only the address headers are read, each sanitized; resolve() then accepts only valid IP addresses.
			$server = array();
			foreach ( array_merge( array( 'REMOTE_ADDR' ), array_values( self::HEADERS ) ) as $name ) {
				if ( isset( $_SERVER[ $name ] ) && is_string( $_SERVER[ $name ] ) ) {
					$server[ $name ] = sanitize_text_field( wp_unslash( $_SERVER[ $name ] ) );
				}
			}
			$this->resolved = $this->resolve( $server );
		}
		return $this->resolved;
	}

	/**
	 * @param array<string, mixed> $server $_SERVER-like array.
	 */
	public function resolve( array $server ): string {
		$remote = isset( $server['REMOTE_ADDR'] ) && is_string( $server['REMOTE_ADDR'] ) ? trim( $server['REMOTE_ADDR'] ) : '';
		if ( ! Cidr::is_ip( $remote ) ) {
			return '';
		}
		if ( 'remote_addr' === $this->source || ! isset( self::HEADERS[ $this->source ] ) ) {
			return $remote;
		}
		if ( ! Cidr::in_any( $this->trusted_proxies, $remote ) ) {
			// The peer is not a proxy we trust, so its headers mean nothing.
			return $remote;
		}

		$header = $server[ self::HEADERS[ $this->source ] ] ?? '';
		if ( ! is_string( $header ) || '' === $header ) {
			return $remote;
		}

		if ( 'x_forwarded_for' === $this->source ) {
			$chain = array_reverse( array_map( 'trim', explode( ',', $header ) ) );
			foreach ( $chain as $candidate ) {
				$candidate = self::strip_port( $candidate );
				if ( ! Cidr::is_ip( $candidate ) ) {
					return $remote; // Malformed chain: fall back rather than guess.
				}
				if ( ! Cidr::in_any( $this->trusted_proxies, $candidate ) ) {
					return $candidate;
				}
			}
			return $remote;
		}

		$candidate = self::strip_port( trim( $header ) );
		return Cidr::is_ip( $candidate ) ? $candidate : $remote;
	}

	/**
	 * Strip an IPv4 ":port" suffix or IPv6 "[addr]:port" brackets.
	 */
	private static function strip_port( string $value ): string {
		if ( preg_match( '/^\[([0-9a-fA-F:.]+)\](?::\d+)?$/', $value, $m ) ) {
			return $m[1];
		}
		if ( preg_match( '/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/', $value, $m ) ) {
			return $m[1];
		}
		return $value;
	}
}
