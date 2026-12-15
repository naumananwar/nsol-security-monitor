<?php
/**
 * Settings storage and validation.
 *
 * One non-autoloaded option per section. On a network-activated multisite the
 * settings are network options, because file-level security is network-wide.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Settings;

use NsolSecurityMonitor\Core\Capabilities;
use NsolSecurityMonitor\Security\Cidr;

defined( 'ABSPATH' ) || exit;

final class Settings {

	private const OPTION_PREFIX = 'nsolsm_settings_';

	/** @var array<string, array<string, mixed>> */
	private array $loaded = array();

	public function __construct( private Schema $schema ) {}

	/**
	 * @return array<string, mixed> Stored values merged over defaults, unknown keys dropped.
	 */
	public function section( string $section ): array {
		if ( isset( $this->loaded[ $section ] ) ) {
			return $this->loaded[ $section ];
		}
		$defaults = $this->schema->defaults( $section );
		$stored   = $this->read_option( $section );
		$values   = array();
		foreach ( $defaults as $key => $default ) {
			$values[ $key ] = array_key_exists( $key, $stored ) ? $stored[ $key ] : $default;
		}
		$this->loaded[ $section ] = $values;
		return $values;
	}

	public function get( string $section, string $key, mixed $fallback = null ): mixed {
		$values = $this->section( $section );
		return array_key_exists( $key, $values ) ? $values[ $key ] : $fallback;
	}

	/**
	 * Validate and persist a partial update for one section.
	 *
	 * @param array<string, mixed> $input Raw input.
	 * @return array<string, array{old: mixed, new: mixed}>|\WP_Error Changed keys, or error with per-field messages.
	 */
	public function update( string $section, array $input ): array|\WP_Error {
		$fields = $this->schema->fields( $section );
		if ( null === $fields ) {
			return new \WP_Error( 'nsolsm_unknown_section', __( 'Unknown settings section.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}

		$errors = array();
		$clean  = array();
		foreach ( $input as $key => $raw ) {
			if ( ! is_string( $key ) || ! isset( $fields[ $key ] ) ) {
				$errors[ (string) $key ] = __( 'Unknown setting.', 'nsol-security-monitor' );
				continue;
			}
			$result = self::validate_field( $fields[ $key ], $raw );
			if ( $result instanceof \WP_Error ) {
				$errors[ $key ] = $result->get_error_message();
				continue;
			}
			$clean[ $key ] = $result;
		}

		if ( $errors ) {
			return new \WP_Error(
				'nsolsm_invalid_settings',
				__( 'Some settings are invalid.', 'nsol-security-monitor' ),
				array(
					'status' => 400,
					'fields' => $errors,
				)
			);
		}

		$current = $this->section( $section );
		$changed = array();
		foreach ( $clean as $key => $value ) {
			if ( $current[ $key ] !== $value ) {
				$changed[ $key ] = array(
					'old' => $current[ $key ],
					'new' => $value,
				);
			}
		}
		if ( ! $changed ) {
			return array();
		}

		$this->write_option( $section, array_merge( $current, $clean ) );
		unset( $this->loaded[ $section ] );

		/**
		 * Fires after a settings section changed.
		 *
		 * @param string                                   $section Section id.
		 * @param array<string, array{old: mixed, new: mixed}> $changed Changed keys.
		 */
		do_action( 'nsolsm_settings_updated', $section, $changed );

		return $changed;
	}

	/**
	 * Validate a single value against its field definition.
	 *
	 * @param array<string, mixed> $field Field schema.
	 * @param mixed                $raw   Raw value.
	 */
	public static function validate_field( array $field, mixed $raw ): mixed {
		$type = $field['type'] ?? 'string';
		switch ( $type ) {
			case 'bool':
				if ( is_bool( $raw ) ) {
					return $raw;
				}
				if ( in_array( $raw, array( 1, 0, '1', '0', 'true', 'false' ), true ) ) {
					return in_array( $raw, array( 1, '1', 'true' ), true );
				}
				return new \WP_Error( 'invalid', __( 'Must be true or false.', 'nsol-security-monitor' ) );

			case 'int':
				if ( is_string( $raw ) && preg_match( '/^-?\d+$/', $raw ) ) {
					$raw = (int) $raw;
				}
				if ( ! is_int( $raw ) ) {
					return new \WP_Error( 'invalid', __( 'Must be a whole number.', 'nsol-security-monitor' ) );
				}
				$min = isset( $field['min'] ) ? (int) $field['min'] : PHP_INT_MIN;
				$max = isset( $field['max'] ) ? (int) $field['max'] : PHP_INT_MAX;
				if ( $raw < $min || $raw > $max ) {
					/* translators: 1: minimum, 2: maximum. */
					return new \WP_Error( 'invalid', sprintf( __( 'Must be between %1$d and %2$d.', 'nsol-security-monitor' ), $min, $max ) );
				}
				return $raw;

			case 'enum':
				$options = array_keys( (array) ( $field['options'] ?? array() ) );
				if ( ! is_string( $raw ) || ! in_array( $raw, $options, true ) ) {
					return new \WP_Error( 'invalid', __( 'Not an allowed value.', 'nsol-security-monitor' ) );
				}
				return $raw;

			case 'multi_enum':
				if ( ! is_array( $raw ) ) {
					return new \WP_Error( 'invalid', __( 'Must be a list.', 'nsol-security-monitor' ) );
				}
				$options = array_map( 'strval', array_keys( (array) ( $field['options'] ?? array() ) ) );
				$out     = array();
				foreach ( $raw as $entry ) {
					if ( ! is_string( $entry ) || ! in_array( $entry, $options, true ) ) {
						return new \WP_Error( 'invalid', __( 'Not an allowed value.', 'nsol-security-monitor' ) );
					}
					$out[] = $entry;
				}
				return array_values( array_unique( $out ) );

			case 'ip_list':
				if ( is_string( $raw ) ) {
					$raw = preg_split( '/[\s,]+/', $raw, -1, PREG_SPLIT_NO_EMPTY );
				}
				if ( ! is_array( $raw ) ) {
					return new \WP_Error( 'invalid', __( 'Must be a list of IP addresses or CIDR ranges.', 'nsol-security-monitor' ) );
				}
				$out = array();
				foreach ( $raw as $entry ) {
					$entry = is_string( $entry ) ? trim( $entry ) : '';
					if ( '' === $entry ) {
						continue;
					}
					if ( ! Cidr::is_valid( $entry ) ) {
						/* translators: %s: invalid entry. */
						return new \WP_Error( 'invalid', sprintf( __( '"%s" is not a valid IP address or CIDR range.', 'nsol-security-monitor' ), substr( $entry, 0, 60 ) ) );
					}
					$out[] = $entry;
				}
				$out = array_values( array_unique( $out ) );
				if ( isset( $field['max'] ) && count( $out ) > (int) $field['max'] ) {
					return new \WP_Error( 'invalid', __( 'Too many entries.', 'nsol-security-monitor' ) );
				}
				return $out;

			case 'email_list':
				if ( is_string( $raw ) ) {
					$raw = preg_split( '/[\s,]+/', $raw, -1, PREG_SPLIT_NO_EMPTY );
				}
				if ( ! is_array( $raw ) ) {
					return new \WP_Error( 'invalid', __( 'Must be a list of email addresses.', 'nsol-security-monitor' ) );
				}
				$out = array();
				foreach ( $raw as $email ) {
					$email = is_string( $email ) ? trim( $email ) : '';
					if ( '' === $email ) {
						continue;
					}
					if ( ! is_email( $email ) ) {
						return new \WP_Error( 'invalid', __( 'Contains an invalid email address.', 'nsol-security-monitor' ) );
					}
					$out[] = strtolower( $email );
				}
				return array_values( array_unique( $out ) );

			case 'token_list':
			case 'path_list':
			case 'pattern_list':
				if ( is_string( $raw ) ) {
					$raw = preg_split( '/[\r\n,]+/', $raw, -1, PREG_SPLIT_NO_EMPTY );
				}
				if ( ! is_array( $raw ) ) {
					return new \WP_Error( 'invalid', __( 'Must be a list.', 'nsol-security-monitor' ) );
				}
				$out = array();
				foreach ( $raw as $entry ) {
					$entry = is_string( $entry ) ? trim( $entry ) : '';
					if ( '' === $entry ) {
						continue;
					}
					if ( 'token_list' === $type ) {
						$entry = strtolower( ltrim( $entry, '.' ) );
						if ( ! preg_match( '/^[a-z0-9]{1,10}$/', $entry ) ) {
							/* translators: %s: invalid entry. */
							return new \WP_Error( 'invalid', sprintf( __( '"%s" is not a valid file extension.', 'nsol-security-monitor' ), mb_substr( $entry, 0, 30 ) ) );
						}
					} elseif ( 'pattern_list' === $type ) {
						$entry = trim( str_replace( '\\', '/', $entry ), '/' );
						if ( '' === $entry || ! preg_match( '#^[A-Za-z0-9._\- /*?]+$#', $entry ) || preg_match( '#(^|/)\.\.(/|$)#', $entry ) || ! preg_match( '#[A-Za-z0-9]#', $entry ) ) {
							/* translators: %s: invalid entry. */
							return new \WP_Error( 'invalid', sprintf( __( '"%s" is not a valid path or pattern.', 'nsol-security-monitor' ), mb_substr( $entry, 0, 60 ) ) );
						}
					} else {
						$entry = trim( str_replace( '\\', '/', $entry ), '/' );
						if ( '' === $entry || ! preg_match( '#^[A-Za-z0-9._\- /]+$#', $entry ) || preg_match( '#(^|/)\.\.(/|$)#', $entry ) ) {
							/* translators: %s: invalid entry. */
							return new \WP_Error( 'invalid', sprintf( __( '"%s" is not a valid relative path.', 'nsol-security-monitor' ), mb_substr( $entry, 0, 60 ) ) );
						}
					}
					$out[] = $entry;
				}
				$out = array_values( array_unique( $out ) );
				if ( isset( $field['max'] ) && count( $out ) > (int) $field['max'] ) {
					return new \WP_Error( 'invalid', __( 'Too many entries.', 'nsol-security-monitor' ) );
				}
				return $out;

			case 'string':
			default:
				if ( ! is_string( $raw ) ) {
					return new \WP_Error( 'invalid', __( 'Must be text.', 'nsol-security-monitor' ) );
				}
				$max = isset( $field['max'] ) ? (int) $field['max'] : 500;
				return mb_substr( sanitize_text_field( $raw ), 0, $max );
		}
	}

	/**
	 * Delete all settings options (uninstall).
	 */
	public function delete_all(): void {
		foreach ( array_keys( $this->schema->sections() ) as $section ) {
			delete_option( self::OPTION_PREFIX . $section );
			delete_site_option( self::OPTION_PREFIX . $section );
		}
		$this->loaded = array();
	}

	/**
	 * @return array<string, mixed>
	 */
	private function read_option( string $section ): array {
		$name  = self::OPTION_PREFIX . sanitize_key( $section );
		$value = Capabilities::is_network_mode() ? get_site_option( $name, array() ) : get_option( $name, array() );
		return is_array( $value ) ? $value : array();
	}

	/**
	 * @param array<string, mixed> $values Values.
	 */
	private function write_option( string $section, array $values ): void {
		$name = self::OPTION_PREFIX . sanitize_key( $section );
		if ( Capabilities::is_network_mode() ) {
			update_site_option( $name, $values );
		} else {
			// Autoloaded: some sections are read on every request.
			update_option( $name, $values, true );
		}
	}
}
