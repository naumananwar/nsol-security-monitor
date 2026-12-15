<?php
/**
 * Turns untrusted filter input (REST parameters, export query strings, CLI
 * options) into validated repository filters. Anything invalid is dropped
 * or makes the filter match nothing; it never reaches SQL unchecked.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Events;

use NsolSecurityMonitor\Core\Capabilities;

defined( 'ABSPATH' ) || exit;

final class EventFilters {

	public const SEVERITIES = array( 'info', 'warning', 'high', 'critical' );
	public const RESULTS    = array( 'success', 'failure', 'blocked', 'info' );

	/**
	 * @param array<string, mixed> $in Raw input.
	 * @return array<string, mixed> Repository filters.
	 */
	public static function from_array( array $in ): array {
		$out = array();

		$severity = self::str( $in, 'severity' );
		if ( in_array( $severity, self::SEVERITIES, true ) ) {
			$out['severity_min'] = EventTypes::severity_from_name( $severity );
		}
		$type = self::str( $in, 'type' );
		if ( '' !== $type && EventTypes::is_valid_type( $type ) ) {
			$out['type'] = $type;
		}
		$category = self::str( $in, 'category' );
		if ( '' === $type && '' !== $category ) {
			$cats = EventTypes::categories();
			if ( isset( $cats[ $category ] ) ) {
				$out['prefixes'] = $cats[ $category ]['prefixes'];
			}
		}
		if ( '' === $type && 'login' === self::str( $in, 'group' ) ) {
			$out['types'] = EventTypes::login_types();
		}
		$result = self::str( $in, 'result' );
		if ( in_array( $result, self::RESULTS, true ) ) {
			$out['result'] = $result;
		}
		$ip = self::str( $in, 'ip' );
		if ( '' !== $ip ) {
			// An invalid address matches nothing (the repository adds 1 = 0).
			$out['ip'] = false !== filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : 'invalid';
		}
		$search = self::str( $in, 'search' );
		if ( '' !== $search ) {
			$out['search'] = mb_substr( sanitize_text_field( $search ), 0, 100 );
		}
		$user_id = isset( $in['user_id'] ) ? (int) $in['user_id'] : 0;
		$user    = self::str( $in, 'user' );
		if ( $user_id <= 0 && '' !== $user ) {
			$user_id = self::resolve_user( $user );
			if ( $user_id <= 0 ) {
				$out['user_id'] = -1;
			}
		}
		if ( $user_id > 0 ) {
			$out['user_id'] = $user_id;
		}
		$object_type = sanitize_key( self::str( $in, 'object_type' ) );
		if ( '' !== $object_type ) {
			$out['object_type'] = substr( $object_type, 0, 32 );
			$object_id          = self::str( $in, 'object_id' );
			if ( '' !== $object_id ) {
				$out['object_id'] = mb_substr( $object_id, 0, 191 );
			}
		}
		$before = isset( $in['before_id'] ) ? (int) $in['before_id'] : 0;
		if ( $before > 0 ) {
			$out['before_id'] = $before;
		}
		foreach ( array( 'from', 'to' ) as $key ) {
			$value = self::str( $in, $key );
			if ( '' === $value ) {
				continue;
			}
			$ts = strtotime( $value );
			if ( false !== $ts ) {
				$out[ $key ] = gmdate( 'Y-m-d H:i:s', $ts );
			}
		}
		// On one site of a network (not the network screen), only that site's events.
		if ( is_multisite() && ! Capabilities::is_network_mode() ) {
			$out['blog_id'] = get_current_blog_id();
		}
		return $out;
	}

	/**
	 * Accepts a user ID ("12" or "#12"), login or email address.
	 */
	public static function resolve_user( string $value ): int {
		$value = trim( $value );
		if ( 1 === preg_match( '/^#?(\d+)$/', $value, $m ) ) {
			return (int) $m[1];
		}
		$user = is_email( $value ) ? get_user_by( 'email', $value ) : get_user_by( 'login', $value );
		if ( ! $user ) {
			$user = get_user_by( 'slug', sanitize_title( $value ) );
		}
		return $user ? (int) $user->ID : 0;
	}

	/**
	 * Short description of active filters for audit events (no personal data
	 * beyond what the filter itself contains).
	 *
	 * @param array<string, mixed> $filters Repository filters.
	 * @return array<string, mixed>
	 */
	public static function summary( array $filters ): array {
		unset( $filters['before_id'], $filters['blog_id'] );
		if ( isset( $filters['severity_min'] ) ) {
			$filters['severity_min'] = EventTypes::severity_name( (int) $filters['severity_min'] );
		}
		if ( isset( $filters['types'] ) ) {
			$filters['types'] = count( (array) $filters['types'] ) . ' types';
		}
		return $filters;
	}

	/**
	 * @param array<string, mixed> $in Input.
	 */
	private static function str( array $in, string $key ): string {
		$v = $in[ $key ] ?? '';
		return is_scalar( $v ) ? trim( (string) $v ) : '';
	}
}
