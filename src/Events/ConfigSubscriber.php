<?php
/**
 * Logs changes to the few WordPress settings an attacker changes to keep or
 * widen access: open registration, the default role, the admin email, the
 * site address, and the capabilities of roles.
 *
 * Only these options are watched (one hook each), so ordinary option writes
 * cost nothing. Values are logged for booleans, roles and addresses; email
 * addresses are reduced to their domain.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Events;

defined( 'ABSPATH' ) || exit;

final class ConfigSubscriber {

	/** Capabilities that let a role take over or run code on the site. */
	private const POWERFUL_CAPS = array( 'manage_options', 'edit_users', 'create_users', 'promote_users', 'delete_users', 'activate_plugins', 'install_plugins', 'edit_plugins', 'update_plugins', 'delete_plugins', 'install_themes', 'edit_themes', 'switch_themes', 'edit_files', 'unfiltered_html', 'unfiltered_upload', 'update_core', 'manage_network', 'manage_sites', 'manage_network_users', 'import' );

	public function __construct( private EventLogger $logger ) {}

	public function register(): void {
		foreach ( array( 'users_can_register', 'default_role', 'admin_email', 'new_admin_email', 'siteurl', 'home' ) as $option ) {
			add_action( 'update_option_' . $option, array( $this, 'on_option' ), 10, 3 );
		}
		add_action( 'update_option_' . self::roles_option(), array( $this, 'on_roles' ), 10, 2 );
		if ( is_multisite() ) {
			foreach ( array( 'registration', 'admin_email', 'site_admins' ) as $option ) {
				add_action( 'update_site_option_' . $option, array( $this, 'on_network_option' ), 10, 3 );
			}
		}
	}

	private static function roles_option(): string {
		global $wpdb;
		return $wpdb->get_blog_prefix() . 'user_roles';
	}

	/**
	 * @param mixed $before_value Old value.
	 * @param mixed $after_value New value.
	 */
	public function on_option( $before_value, $after_value, string $option ): void {
		$event = self::describe( $option, $before_value, $after_value );
		if ( null === $event ) {
			return;
		}
		$this->log( $option, $event, 'site' );
	}

	/**
	 * @param mixed $value Value.
	 * @param mixed $before_value   Old value.
	 */
	public function on_network_option( string $option, $value, $before_value ): void {
		if ( 'site_admins' === $option ) {
			$added   = array_values( array_diff( (array) $value, (array) $before_value ) );
			$removed = array_values( array_diff( (array) $before_value, (array) $value ) );
			if ( ! $added && ! $removed ) {
				return;
			}
			$event = array(
				'severity' => $added ? EventTypes::SEVERITY_CRITICAL : EventTypes::SEVERITY_WARNING,
				/* translators: 1: added logins, 2: removed logins. */
				'message'  => sprintf( __( 'Network administrators changed. Added: %1$s. Removed: %2$s.', 'nsol-security-monitor' ), $added ? implode( ', ', $added ) : '-', $removed ? implode( ', ', $removed ) : '-' ),
				'meta'     => array(
					'added'   => $added,
					'removed' => $removed,
				),
			);
		} elseif ( 'registration' === $option ) {
			if ( (string) $before_value === (string) $value ) {
				return;
			}
			$event = array(
				'severity' => in_array( (string) $value, array( 'user', 'all' ), true ) ? EventTypes::SEVERITY_WARNING : EventTypes::SEVERITY_INFO,
				/* translators: 1: old value, 2: new value. */
				'message'  => sprintf( __( 'Network registration changed from "%1$s" to "%2$s".', 'nsol-security-monitor' ), (string) $before_value, (string) $value ),
				'meta'     => array(
					'old' => (string) $before_value,
					'new' => (string) $value,
				),
			);
		} else {
			$event = self::describe( 'admin_email', $before_value, $value );
			if ( null === $event ) {
				return;
			}
			$event['message'] = __( 'Network administration email address changed.', 'nsol-security-monitor' ) . ' ' . $event['message'];
		}
		$this->log( 'network:' . $option, $event, 'network' );
	}

	/**
	 * Pure description of a change, or null when nothing relevant changed.
	 *
	 * @param mixed $before_value Old value.
	 * @param mixed $after_value New value.
	 * @return array{severity: int, message: string, meta: array<string, mixed>}|null
	 */
	public static function describe( string $option, $before_value, $after_value ): ?array {
		switch ( $option ) {
			case 'users_can_register':
				$was = (bool) (int) $before_value;
				$now = (bool) (int) $after_value;
				if ( $was === $now ) {
					return null;
				}
				$role = (string) get_option( 'default_role', 'subscriber' );
				$priv = $now && self::role_is_powerful( $role );
				return array(
					'severity' => $priv ? EventTypes::SEVERITY_CRITICAL : ( $now ? EventTypes::SEVERITY_WARNING : EventTypes::SEVERITY_INFO ),
					'message'  => $now
						/* translators: %s: role. */
						? sprintf( __( 'Anyone can now register an account (new users get the role "%s").', 'nsol-security-monitor' ), $role )
						: __( 'Open user registration was turned off.', 'nsol-security-monitor' ),
					'meta'     => array(
						'old'          => $was,
						'new'          => $now,
						'default_role' => $role,
					),
				);
			case 'default_role':
				if ( (string) $before_value === (string) $after_value ) {
					return null;
				}
				$priv = self::role_is_powerful( (string) $after_value );
				$open = (bool) (int) get_option( 'users_can_register' );
				return array(
					'severity' => $priv ? ( $open ? EventTypes::SEVERITY_CRITICAL : EventTypes::SEVERITY_HIGH ) : EventTypes::SEVERITY_WARNING,
					/* translators: 1: old role, 2: new role. */
					'message'  => sprintf( __( 'Default role for new users changed from "%1$s" to "%2$s".', 'nsol-security-monitor' ), (string) $before_value, (string) $after_value ) . ( $priv ? ' ' . __( 'This role can change the site or its users.', 'nsol-security-monitor' ) : '' ),
					'meta'     => array(
						'old'               => (string) $before_value,
						'new'               => (string) $after_value,
						'powerful'          => $priv,
						'registration_open' => $open,
					),
				);
			case 'admin_email':
			case 'new_admin_email':
				if ( strtolower( (string) $before_value ) === strtolower( (string) $after_value ) || '' === (string) $after_value ) {
					return null;
				}
				$pending = 'new_admin_email' === $option;
				return array(
					'severity' => $pending ? EventTypes::SEVERITY_INFO : EventTypes::SEVERITY_WARNING,
					'message'  => $pending
						/* translators: %s: email domain. */
						? sprintf( __( 'A change of the administration email address to an address at %s was requested (it takes effect once confirmed).', 'nsol-security-monitor' ), self::domain( (string) $after_value ) )
						/* translators: 1: old domain, 2: new domain. */
						: sprintf( __( 'Administration email address changed (from an address at %1$s to an address at %2$s). Security notices now go there.', 'nsol-security-monitor' ), self::domain( (string) $before_value ), self::domain( (string) $after_value ) ),
					'meta'     => array(
						'old_domain' => self::domain( (string) $before_value ),
						'new_domain' => self::domain( (string) $after_value ),
					),
				);
			case 'siteurl':
			case 'home':
				if ( untrailingslashit( (string) $before_value ) === untrailingslashit( (string) $after_value ) ) {
					return null;
				}
				return array(
					'severity' => EventTypes::SEVERITY_HIGH,
					'message'  => 'home' === $option
						/* translators: 1: old URL, 2: new URL. */
						? sprintf( __( 'Site address changed from %1$s to %2$s.', 'nsol-security-monitor' ), (string) $before_value, (string) $after_value )
						/* translators: 1: old URL, 2: new URL. */
						: sprintf( __( 'WordPress address changed from %1$s to %2$s.', 'nsol-security-monitor' ), (string) $before_value, (string) $after_value ),
					'meta'     => array(
						'old' => (string) $before_value,
						'new' => (string) $after_value,
					),
				);
		}
		return null;
	}

	/**
	 * @param mixed $before_value Old roles.
	 * @param mixed $after_value New roles.
	 */
	public function on_roles( $before_value, $after_value ): void {
		$event = self::describe_roles( is_array( $before_value ) ? $before_value : array(), is_array( $after_value ) ? $after_value : array() );
		if ( null !== $event ) {
			$this->log( 'user_roles', $event, 'roles' );
		}
	}

	/**
	 * Compare two role definitions and describe what was granted or removed.
	 *
	 * @param array<string, mixed> $before_value Old roles option.
	 * @param array<string, mixed> $after_value New roles option.
	 * @return array{severity: int, message: string, meta: array<string, mixed>}|null
	 */
	public static function describe_roles( array $before_value, array $after_value ): ?array {
		$changes  = array();
		$severity = EventTypes::SEVERITY_INFO;
		foreach ( array_unique( array_merge( array_keys( $before_value ), array_keys( $after_value ) ) ) as $role ) {
			$before = self::caps_of( $before_value[ $role ] ?? null );
			$after  = self::caps_of( $after_value[ $role ] ?? null );
			if ( ! isset( $before_value[ $role ] ) ) {
				$changes[ $role ] = array(
					'created' => true,
					'granted' => $after,
				);
			} elseif ( ! isset( $after_value[ $role ] ) ) {
				$changes[ $role ] = array( 'removed' => true );
			} else {
				$granted = array_values( array_diff( $after, $before ) );
				$revoked = array_values( array_diff( $before, $after ) );
				if ( ! $granted && ! $revoked ) {
					continue;
				}
				$changes[ $role ] = array_filter(
					array(
						'granted' => $granted,
						'revoked' => $revoked,
					)
				);
			}
			$granted = $changes[ $role ]['granted'] ?? array();
			$power   = array_values( array_intersect( $granted, self::POWERFUL_CAPS ) );
			if ( $power && 'administrator' !== $role ) {
				$severity                   = max( $severity, EventTypes::SEVERITY_HIGH );
				$changes[ $role ]['danger'] = $power;
			} elseif ( 'administrator' !== $role ) {
				$severity = max( $severity, EventTypes::SEVERITY_WARNING );
			}
		}
		if ( ! $changes ) {
			return null;
		}
		$parts = array();
		foreach ( $changes as $role => $c ) {
			if ( ! empty( $c['created'] ) ) {
				/* translators: %s: role. */
				$parts[] = sprintf( __( 'role "%s" created', 'nsol-security-monitor' ), $role );
			} elseif ( ! empty( $c['removed'] ) ) {
				/* translators: %s: role. */
				$parts[] = sprintf( __( 'role "%s" removed', 'nsol-security-monitor' ), $role );
			} else {
				/* translators: 1: role, 2: granted count, 3: revoked count. */
				$parts[] = sprintf( __( '"%1$s" +%2$d / -%3$d capabilities', 'nsol-security-monitor' ), $role, count( $c['granted'] ?? array() ), count( $c['revoked'] ?? array() ) );
			}
		}
		$danger = array_filter( array_map( static fn( $c ) => $c['danger'] ?? null, $changes ) );
		$msg    = sprintf(
			/* translators: %s: list of changes. */
			__( 'Role capabilities changed: %s.', 'nsol-security-monitor' ),
			implode( '; ', $parts )
		);
		if ( $danger ) {
			$first = array_key_first( $danger );
			$msg  .= ' ' . sprintf(
				/* translators: 1: role, 2: capabilities. */
				__( 'The role "%1$s" can now %2$s.', 'nsol-security-monitor' ),
				$first,
				implode( ', ', array_slice( $danger[ $first ], 0, 5 ) )
			);
		}
		return array(
			'severity' => $severity,
			'message'  => $msg,
			'meta'     => array( 'roles' => array_slice( $changes, 0, 20, true ) ),
		);
	}

	/**
	 * @param mixed $role Role definition.
	 * @return list<string> Capabilities granted (value true).
	 */
	private static function caps_of( $role ): array {
		if ( ! is_array( $role ) || ! isset( $role['capabilities'] ) || ! is_array( $role['capabilities'] ) ) {
			return array();
		}
		return array_values( array_map( 'strval', array_keys( array_filter( $role['capabilities'] ) ) ) );
	}

	private static function role_is_powerful( string $role ): bool {
		$obj = get_role( $role );
		if ( ! $obj ) {
			return false;
		}
		foreach ( self::POWERFUL_CAPS as $cap ) {
			if ( $obj->has_cap( $cap ) ) {
				return true;
			}
		}
		return false;
	}

	private static function domain( string $email ): string {
		$at = strrpos( $email, '@' );
		return false === $at ? '?' : strtolower( substr( $email, $at + 1 ) );
	}

	/**
	 * @param array{severity: int, message: string, meta: array<string, mixed>} $event Description.
	 */
	private function log( string $target, array $event, string $object_type ): void {
		$event['meta']['request_type'] = self::context();
		$this->logger->log(
			EventTypes::SITE_OPTION_CHANGED,
			array(
				'severity'    => $event['severity'],
				'object_type' => 'option',
				'object_id'   => $target,
				'message'     => $event['message'],
				'meta'        => $event['meta'] + array( 'scope' => $object_type ),
			)
		);
	}

	private static function context(): string {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return 'cli';
		}
		if ( wp_doing_cron() ) {
			return 'cron';
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return 'rest';
		}
		if ( wp_doing_ajax() ) {
			return 'ajax';
		}
		return is_admin() ? 'admin' : 'frontend';
	}
}
