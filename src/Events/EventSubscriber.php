<?php
/**
 * Hooks core WordPress actions and turns them into security events.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Events;

use NsolSecurityMonitor\Core\Paths;

defined( 'ABSPATH' ) || exit;

final class EventSubscriber {

	/** @var array<string, string> Plugin files captured before deletion, so names survive. */
	private array $pending_plugin_deletes = array();

	public function __construct( private EventLogger $logger ) {}

	public function register(): void {
		add_action( 'wp_login', array( $this, 'on_login' ), 10, 2 );
		add_action( 'wp_login_failed', array( $this, 'on_login_failed' ), 10, 2 );
		add_action( 'wp_logout', array( $this, 'on_logout' ) );

		add_action( 'user_register', array( $this, 'on_user_register' ) );
		add_action( 'set_user_role', array( $this, 'on_role_change' ), 10, 3 );
		add_action( 'delete_user', array( $this, 'on_user_delete' ) );
		add_action( 'after_password_reset', array( $this, 'on_password_reset' ) );
		add_action( 'profile_update', array( $this, 'on_profile_update' ), 10, 3 );
		add_action( 'retrieve_password', array( $this, 'on_reset_requested' ) );
		add_action( 'add_user_role', array( $this, 'on_role_added' ), 10, 2 );
		add_action( 'remove_user_role', array( $this, 'on_role_removed' ), 10, 2 );
		add_action( 'wp_create_application_password', array( $this, 'on_app_password_created' ), 10, 2 );
		add_action( 'wp_delete_application_password', array( $this, 'on_app_password_deleted' ), 10, 2 );
		add_action( 'granted_super_admin', array( $this, 'on_super_admin_granted' ) );
		add_action( 'revoked_super_admin', array( $this, 'on_super_admin_revoked' ) );

		add_action( 'activated_plugin', array( $this, 'on_plugin_activated' ), 10, 2 );
		add_action( 'deactivated_plugin', array( $this, 'on_plugin_deactivated' ), 10, 2 );
		add_action( 'delete_plugin', array( $this, 'on_before_plugin_delete' ) );
		add_action( 'deleted_plugin', array( $this, 'on_plugin_deleted' ), 10, 2 );
		add_action( 'switch_theme', array( $this, 'on_theme_switched' ), 10, 3 );
		add_action( 'deleted_theme', array( $this, 'on_theme_deleted' ), 10, 2 );
		add_action( 'upgrader_process_complete', array( $this, 'on_upgrader_complete' ), 10, 2 );
		add_action( '_core_updated_successfully', array( $this, 'on_core_updated' ) );

		add_action( 'nsolsm_settings_updated', array( $this, 'on_settings_updated' ), 10, 2 );
	}

	public function on_login( string $user_login, \WP_User $user ): void {
		$this->logger->log(
			EventTypes::AUTH_LOGIN_SUCCESS,
			array(
				'user_id'     => $user->ID,
				'object_type' => 'user',
				'object_id'   => (string) $user->ID,
				/* translators: %s: username. */
				'message'     => sprintf( __( 'User %s logged in.', 'nsol-security-monitor' ), $user_login ),
				'meta'        => array(
					'roles'  => array_values( (array) $user->roles ),
					'method' => self::auth_method(),
				),
			)
		);
	}

	/**
	 * Logs failed logins without storing raw unknown usernames, which are
	 * sometimes passwords typed into the wrong field.
	 */
	public function on_login_failed( string $username, ?\WP_Error $error = null ): void {
		// Attempts refused by a lockout or slow-down are counted on the lockout
		// itself; logging each one would flood the log during an attack.
		if ( $error instanceof \WP_Error && in_array( $error->get_error_code(), array( 'nsolsm_locked', 'nsolsm_throttled', 'nsolsm_xmlrpc_disabled', 'nsolsm_2fa_required' ), true ) ) {
			return;
		}
		$user = get_user_by( 'login', $username );
		if ( ! $user && is_email( $username ) ) {
			$user = get_user_by( 'email', $username );
		}
		$meta = array(
			'method' => self::auth_method(),
			'reason' => $error instanceof \WP_Error ? sanitize_key( (string) $error->get_error_code() ) : '',
		);
		if ( $user ) {
			$label              = $user->user_login;
			$meta['user_known'] = true;
		} else {
			$label              = __( '(unknown username)', 'nsol-security-monitor' );
			$meta['user_known'] = false;
			// Short, non-reversible fingerprint lets repeated guesses be grouped.
			$meta['username_fingerprint'] = substr( hash_hmac( 'sha256', strtolower( $username ), wp_salt( 'auth' ) ), 0, 12 );
		}
		$this->logger->log(
			EventTypes::AUTH_LOGIN_FAILED,
			array(
				'user_id'     => $user ? $user->ID : 0,
				'object_type' => 'user',
				'object_id'   => $user ? (string) $user->ID : '',
				'result'      => 'failure',
				/* translators: %s: username or "(unknown username)". */
				'message'     => sprintf( __( 'Failed login for %s.', 'nsol-security-monitor' ), $label ),
				'meta'        => $meta,
			)
		);
	}

	public function on_logout( int $user_id = 0 ): void {
		$this->logger->log(
			EventTypes::AUTH_LOGOUT,
			array(
				'user_id'     => $user_id,
				'object_type' => 'user',
				'object_id'   => (string) $user_id,
				'message'     => __( 'User logged out.', 'nsol-security-monitor' ),
			)
		);
	}

	public function on_user_register( int $user_id ): void {
		$user    = get_userdata( $user_id );
		$roles   = $user ? array_values( (array) $user->roles ) : array();
		$is_priv = self::has_privileged_role( $roles );
		$this->logger->log(
			EventTypes::USER_CREATED,
			array(
				'severity'    => $is_priv ? EventTypes::SEVERITY_HIGH : EventTypes::SEVERITY_INFO,
				'object_type' => 'user',
				'object_id'   => (string) $user_id,
				'message'     => $is_priv
					/* translators: 1: username, 2: roles. */
					? sprintf( __( 'Privileged user %1$s created with role %2$s.', 'nsol-security-monitor' ), $user ? $user->user_login : '#' . $user_id, implode( ', ', $roles ) )
					/* translators: %s: username. */
					: sprintf( __( 'User %s created.', 'nsol-security-monitor' ), $user ? $user->user_login : '#' . $user_id ),
				'meta'        => array(
					'roles'        => $roles,
					'created_by'   => get_current_user_id(),
					'request_type' => self::request_context(),
				),
			)
		);
	}

	/**
	 * @param string[] $old_roles Previous roles.
	 */
	public function on_role_change( int $user_id, string $role, array $old_roles = array() ): void {
		if ( array( $role ) === array_values( $old_roles ) ) {
			return;
		}
		$user = get_userdata( $user_id );
		// wp_insert_user() sets the initial role before user_register fires; that
		// case is covered by the user.created event.
		if ( ! $old_roles && $user && ( time() - (int) strtotime( $user->user_registered . ' UTC' ) ) < 30 ) {
			return;
		}
		$escalated = self::has_privileged_role( array( $role ) ) && ! self::has_privileged_role( $old_roles );
		$this->logger->log(
			EventTypes::USER_ROLE_CHANGED,
			array(
				'severity'    => $escalated ? EventTypes::SEVERITY_HIGH : EventTypes::SEVERITY_WARNING,
				'object_type' => 'user',
				'object_id'   => (string) $user_id,
				/* translators: 1: username, 2: old roles, 3: new role. */
				'message'     => sprintf( __( 'Role of %1$s changed from %2$s to %3$s.', 'nsol-security-monitor' ), $user ? $user->user_login : '#' . $user_id, $old_roles ? implode( ', ', $old_roles ) : '-', $role ),
				'meta'        => array(
					'old_roles'    => array_values( $old_roles ),
					'new_role'     => $role,
					'escalation'   => $escalated,
					'request_type' => self::request_context(),
				),
			)
		);
	}

	public function on_user_delete( int $user_id ): void {
		$user = get_userdata( $user_id );
		$this->logger->log(
			EventTypes::USER_DELETED,
			array(
				'severity'    => EventTypes::SEVERITY_WARNING,
				'object_type' => 'user',
				'object_id'   => (string) $user_id,
				/* translators: %s: username. */
				'message'     => sprintf( __( 'User %s deleted.', 'nsol-security-monitor' ), $user ? $user->user_login : '#' . $user_id ),
				'meta'        => array( 'roles' => $user ? array_values( (array) $user->roles ) : array() ),
			)
		);
	}

	public function on_password_reset( \WP_User $user ): void {
		$this->log_password_change( $user, 'reset' );
	}

	/**
	 * @param int                  $user_id       User id.
	 * @param \WP_User             $old_user_data User object before the update.
	 * @param array<string, mixed> $userdata      Raw data passed to wp_update_user (WP 5.8+).
	 */
	public function on_profile_update( int $user_id, $old_user_data = null, array $userdata = array() ): void {
		if ( ! $old_user_data instanceof \WP_User ) {
			return;
		}
		$new = get_userdata( $user_id );
		if ( $new && $new->user_pass !== $old_user_data->user_pass ) {
			$this->log_password_change( $new, 'profile' );
		}
		if ( $new && strtolower( (string) $new->user_email ) !== strtolower( (string) $old_user_data->user_email ) ) {
			$priv = self::has_privileged_role( (array) $new->roles );
			$this->logger->log(
				EventTypes::USER_EMAIL_CHANGED,
				array(
					'severity'    => $priv ? EventTypes::SEVERITY_HIGH : EventTypes::SEVERITY_WARNING,
					'object_type' => 'user',
					'object_id'   => (string) $user_id,
					/* translators: %s: username. */
					'message'     => sprintf( __( 'Email address of %s changed. Whoever controls the new address can reset the password.', 'nsol-security-monitor' ), $new->user_login ),
					'meta'        => array(
						// Domains only: enough to spot a hijack, without storing the addresses.
						'old_domain'   => self::email_domain( (string) $old_user_data->user_email ),
						'new_domain'   => self::email_domain( (string) $new->user_email ),
						'self_change'  => get_current_user_id() === $user_id,
						'request_type' => self::request_context(),
					),
				)
			);
		}
	}

	/**
	 * A password reset link was requested (the email is sent next).
	 */
	public function on_reset_requested( string $user_login ): void {
		$user = get_user_by( 'login', $user_login );
		if ( ! $user ) {
			return;
		}
		$this->logger->log(
			EventTypes::USER_RESET_REQUESTED,
			array(
				'severity'    => self::has_privileged_role( (array) $user->roles ) ? EventTypes::SEVERITY_WARNING : EventTypes::SEVERITY_INFO,
				'user_id'     => get_current_user_id() ?: $user->ID,
				'object_type' => 'user',
				'object_id'   => (string) $user->ID,
				'result'      => 'info',
				/* translators: %s: username. */
				'message'     => sprintf( __( 'Password reset requested for %s.', 'nsol-security-monitor' ), $user->user_login ),
				'meta'        => array( 'by_admin' => get_current_user_id() > 0 && get_current_user_id() !== $user->ID ),
			)
		);
	}

	public function on_role_added( int $user_id, string $role ): void {
		$this->log_role_delta( $user_id, $role, true );
	}

	public function on_role_removed( int $user_id, string $role ): void {
		$this->log_role_delta( $user_id, $role, false );
	}

	/**
	 * Roles added or removed individually (multi-role setups, other plugins).
	 * set_user_role is logged separately; WP_User::set_role() calls these
	 * internally too, so those calls are skipped.
	 */
	private function log_role_delta( int $user_id, string $role, bool $added ): void {
		if ( self::inside_set_role() ) {
			return;
		}
		$user = get_userdata( $user_id );
		$priv = $added && self::has_privileged_role( array( $role ) );
		$this->logger->log(
			EventTypes::USER_ROLE_CHANGED,
			array(
				'severity'    => $priv ? EventTypes::SEVERITY_HIGH : EventTypes::SEVERITY_WARNING,
				'object_type' => 'user',
				'object_id'   => (string) $user_id,
				'message'     => $added
					/* translators: 1: role, 2: username. */
					? sprintf( __( 'Role %1$s added to %2$s.', 'nsol-security-monitor' ), $role, $user ? $user->user_login : '#' . $user_id )
					/* translators: 1: role, 2: username. */
					: sprintf( __( 'Role %1$s removed from %2$s.', 'nsol-security-monitor' ), $role, $user ? $user->user_login : '#' . $user_id ),
				'meta'        => array(
					'role'         => $role,
					'added'        => $added,
					'escalation'   => $priv,
					'request_type' => self::request_context(),
				),
			)
		);
	}

	/**
	 * WP_User::set_role() calls remove_role/add_role internally before firing
	 * set_user_role; detect that from the call stack so the change is logged once.
	 */
	private static function inside_set_role(): bool {
		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Only function names are read, nothing is output.
		foreach ( debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 8 ) as $frame ) {
			if ( 'set_role' === $frame['function'] && 'WP_User' === ( $frame['class'] ?? '' ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * @param array<string, mixed> $item New application password item (the password itself is never read).
	 */
	public function on_app_password_created( int $user_id, $item = array() ): void {
		$this->log_app_password( EventTypes::USER_APP_PW_CREATED, $user_id, is_array( $item ) ? $item : array() );
	}

	/**
	 * @param array<string, mixed> $item Deleted item.
	 */
	public function on_app_password_deleted( int $user_id, $item = array() ): void {
		$this->log_app_password( EventTypes::USER_APP_PW_DELETED, $user_id, is_array( $item ) ? $item : array() );
	}

	/**
	 * @param array<string, mixed> $item Item.
	 */
	private function log_app_password( string $type, int $user_id, array $item ): void {
		$user    = get_userdata( $user_id );
		$name    = mb_substr( sanitize_text_field( (string) ( $item['name'] ?? '' ) ), 0, 80 );
		$login   = $user ? $user->user_login : '#' . $user_id;
		$created = EventTypes::USER_APP_PW_CREATED === $type;
		$this->logger->log(
			$type,
			array(
				'severity'    => $created && $user && self::has_privileged_role( (array) $user->roles ) ? EventTypes::SEVERITY_WARNING : EventTypes::SEVERITY_INFO,
				'object_type' => 'user',
				'object_id'   => (string) $user_id,
				'message'     => $created
					/* translators: 1: application name, 2: username. */
					? sprintf( __( 'Application password "%1$s" created for %2$s.', 'nsol-security-monitor' ), $name, $login )
					/* translators: 1: application name, 2: username. */
					: sprintf( __( 'Application password "%1$s" of %2$s revoked.', 'nsol-security-monitor' ), $name, $login ),
				'meta'        => array( 'app' => $name ),
			)
		);
	}

	public function on_super_admin_granted( int $user_id ): void {
		$this->log_super_admin( $user_id, true );
	}

	public function on_super_admin_revoked( int $user_id ): void {
		$this->log_super_admin( $user_id, false );
	}

	private function log_super_admin( int $user_id, bool $granted ): void {
		$user = get_userdata( $user_id );
		$this->logger->log(
			EventTypes::USER_SUPER_ADMIN,
			array(
				'severity'    => $granted ? EventTypes::SEVERITY_CRITICAL : EventTypes::SEVERITY_WARNING,
				'object_type' => 'user',
				'object_id'   => (string) $user_id,
				'message'     => $granted
					/* translators: %s: username. */
					? sprintf( __( '%s was made a network administrator (super admin).', 'nsol-security-monitor' ), $user ? $user->user_login : '#' . $user_id )
					/* translators: %s: username. */
					: sprintf( __( 'Network administrator rights removed from %s.', 'nsol-security-monitor' ), $user ? $user->user_login : '#' . $user_id ),
				'meta'        => array(
					'granted'      => $granted,
					'request_type' => self::request_context(),
				),
			)
		);
	}

	private static function email_domain( string $email ): string {
		$at = strrpos( $email, '@' );
		return false === $at ? '' : strtolower( substr( $email, $at + 1 ) );
	}

	private function log_password_change( \WP_User $user, string $via ): void {
		$this->logger->log(
			EventTypes::USER_PASSWORD_CHANGED,
			array(
				'severity'    => self::has_privileged_role( (array) $user->roles ) ? EventTypes::SEVERITY_WARNING : EventTypes::SEVERITY_INFO,
				'object_type' => 'user',
				'object_id'   => (string) $user->ID,
				/* translators: %s: username. */
				'message'     => sprintf( __( 'Password changed for %s.', 'nsol-security-monitor' ), $user->user_login ),
				'meta'        => array( 'via' => $via ),
			)
		);
	}

	public function on_plugin_activated( string $plugin, bool $network_wide = false ): void {
		/* translators: %s: plugin name. */
		$this->log_plugin( EventTypes::PLUGIN_ACTIVATED, $plugin, __( 'Plugin activated: %s.', 'nsol-security-monitor' ), array( 'network_wide' => $network_wide ) );
	}

	public function on_plugin_deactivated( string $plugin, bool $network_wide = false ): void {
		if ( plugin_basename( NSOLSM_FILE ) === $plugin ) {
			return; // Logged by the Deactivator with a clearer message.
		}
		/* translators: %s: plugin name. */
		$this->log_plugin( EventTypes::PLUGIN_DEACTIVATED, $plugin, __( 'Plugin deactivated: %s.', 'nsol-security-monitor' ), array( 'network_wide' => $network_wide ), EventTypes::SEVERITY_WARNING );
	}

	public function on_before_plugin_delete( string $plugin ): void {
		$this->pending_plugin_deletes[ $plugin ] = self::plugin_name( $plugin );
	}

	public function on_plugin_deleted( string $plugin, bool $deleted ): void {
		$name = $this->pending_plugin_deletes[ $plugin ] ?? $plugin;
		$this->logger->log(
			EventTypes::PLUGIN_DELETED,
			array(
				'severity'    => EventTypes::SEVERITY_WARNING,
				'result'      => $deleted ? 'success' : 'failure',
				'object_type' => 'plugin',
				'object_id'   => $plugin,
				/* translators: %s: plugin name. */
				'message'     => sprintf( __( 'Plugin deleted: %s.', 'nsol-security-monitor' ), $name ),
			)
		);
	}

	public function on_theme_switched( string $new_name, \WP_Theme $new_theme, ?\WP_Theme $old_theme = null ): void {
		$this->logger->log(
			EventTypes::THEME_SWITCHED,
			array(
				'severity'    => EventTypes::SEVERITY_WARNING,
				'object_type' => 'theme',
				'object_id'   => $new_theme->get_stylesheet(),
				/* translators: 1: new theme, 2: previous theme. */
				'message'     => sprintf( __( 'Theme switched to %1$s (was %2$s).', 'nsol-security-monitor' ), $new_name, $old_theme ? $old_theme->get( 'Name' ) : '-' ),
				'meta'        => array(
					'version'   => (string) $new_theme->get( 'Version' ),
					'old_theme' => $old_theme ? $old_theme->get_stylesheet() : '',
				),
			)
		);
	}

	public function on_theme_deleted( string $stylesheet, bool $deleted ): void {
		$this->logger->log(
			EventTypes::THEME_DELETED,
			array(
				'severity'    => EventTypes::SEVERITY_WARNING,
				'result'      => $deleted ? 'success' : 'failure',
				'object_type' => 'theme',
				'object_id'   => $stylesheet,
				/* translators: %s: theme directory. */
				'message'     => sprintf( __( 'Theme deleted: %s.', 'nsol-security-monitor' ), $stylesheet ),
			)
		);
	}

	/**
	 * @param \WP_Upgrader         $upgrader Upgrader.
	 * @param array<string, mixed> $extra    Hook extra data.
	 */
	public function on_upgrader_complete( $upgrader, array $extra ): void {
		$type   = $extra['type'] ?? '';
		$action = $extra['action'] ?? '';
		if ( ! in_array( $type, array( 'plugin', 'theme' ), true ) || ! in_array( $action, array( 'install', 'update' ), true ) ) {
			return;
		}

		$items = array();
		if ( 'update' === $action ) {
			$key   = 'plugin' === $type ? 'plugins' : 'themes';
			$items = isset( $extra[ $key ] ) ? (array) $extra[ $key ] : ( isset( $extra[ $type ] ) ? array( $extra[ $type ] ) : array() );
		} elseif ( $upgrader instanceof \WP_Upgrader ) {
			// Fresh installs: the upgrader knows the destination.
			if ( 'plugin' === $type && method_exists( $upgrader, 'plugin_info' ) ) {
				$info  = $upgrader->plugin_info();
				$items = $info ? array( $info ) : array();
			} elseif ( 'theme' === $type && method_exists( $upgrader, 'theme_info' ) ) {
				$theme = $upgrader->theme_info();
				$items = $theme instanceof \WP_Theme ? array( $theme->get_stylesheet() ) : array();
			}
		}

		foreach ( $items as $item ) {
			if ( ! is_string( $item ) || '' === $item ) {
				continue;
			}
			if ( 'plugin' === $type ) {
				$event = 'install' === $action ? EventTypes::PLUGIN_INSTALLED : EventTypes::PLUGIN_UPDATED;
				/* translators: %s: plugin name. */
				$msg = 'install' === $action ? __( 'Plugin installed: %s.', 'nsol-security-monitor' ) : __( 'Plugin updated: %s.', 'nsol-security-monitor' );
				$this->log_plugin( $event, $item, $msg, array(), 'install' === $action ? EventTypes::SEVERITY_WARNING : EventTypes::SEVERITY_INFO );
			} else {
				$theme = wp_get_theme( $item );
				$this->logger->log(
					'install' === $action ? EventTypes::THEME_INSTALLED : EventTypes::THEME_UPDATED,
					array(
						'severity'    => 'install' === $action ? EventTypes::SEVERITY_WARNING : EventTypes::SEVERITY_INFO,
						'object_type' => 'theme',
						'object_id'   => $item,
						'message'     => 'install' === $action
							/* translators: %s: theme name. */
							? sprintf( __( 'Theme installed: %s.', 'nsol-security-monitor' ), $theme->exists() ? $theme->get( 'Name' ) : $item )
							/* translators: %s: theme name. */
							: sprintf( __( 'Theme updated: %s.', 'nsol-security-monitor' ), $theme->exists() ? $theme->get( 'Name' ) : $item ),
						'meta'        => array( 'version' => $theme->exists() ? (string) $theme->get( 'Version' ) : '' ),
					)
				);
			}
		}
	}

	public function on_core_updated( string $wp_version ): void {
		$this->logger->log(
			EventTypes::CORE_UPDATED,
			array(
				'object_type' => 'core',
				'object_id'   => $wp_version,
				/* translators: %s: version. */
				'message'     => sprintf( __( 'WordPress updated to %s.', 'nsol-security-monitor' ), $wp_version ),
			)
		);
	}

	/**
	 * Records which settings changed. Values are logged only for non-list
	 * fields; lists (e.g. trusted proxies, emails) log counts.
	 *
	 * @param string                                       $section Section.
	 * @param array<string, array{old: mixed, new: mixed}> $changed Changes.
	 */
	public function on_settings_updated( string $section, array $changed ): void {
		$summary = array();
		foreach ( $changed as $key => $diff ) {
			$summary[ $key ] = is_array( $diff['new'] )
				? array(
					'old_count' => is_array( $diff['old'] ) ? count( $diff['old'] ) : 0,
					'new_count' => count( $diff['new'] ),
				)
				: $diff;
		}
		$this->logger->log(
			EventTypes::SETTINGS_CHANGED,
			array(
				'severity'    => EventTypes::SEVERITY_WARNING,
				'object_type' => 'settings',
				'object_id'   => $section,
				/* translators: 1: section, 2: changed keys. */
				'message'     => sprintf( __( 'Settings "%1$s" changed: %2$s.', 'nsol-security-monitor' ), $section, implode( ', ', array_keys( $changed ) ) ),
				'meta'        => array( 'changes' => $summary ),
			)
		);
	}

	/**
	 * @param array<string, mixed> $meta Meta.
	 */
	private function log_plugin( string $type, string $plugin, string $format, array $meta = array(), int $severity = EventTypes::SEVERITY_INFO ): void {
		$data = self::plugin_data( $plugin );
		$this->logger->log(
			$type,
			array(
				'severity'    => $severity,
				'object_type' => 'plugin',
				'object_id'   => $plugin,
				'message'     => sprintf( $format, $data['Name'] ?: $plugin ),
				'meta'        => array_merge( $meta, array( 'version' => $data['Version'] ) ),
			)
		);
	}

	/**
	 * @return array{Name: string, Version: string}
	 */
	private static function plugin_data( string $plugin ): array {
		$file = Paths::plugin_file( $plugin );
		if ( ! function_exists( 'get_plugin_data' ) ) {
			\NsolSecurityMonitor\Core\Paths::admin_include( 'plugin.php' );
		}
		if ( ! validate_file( $plugin ) && is_file( $file ) ) {
			$data = get_plugin_data( $file, false, false );
			return array(
				'Name'    => (string) $data['Name'],
				'Version' => (string) $data['Version'],
			);
		}
		return array(
			'Name'    => '',
			'Version' => '',
		);
	}

	private static function plugin_name( string $plugin ): string {
		$data = self::plugin_data( $plugin );
		return $data['Name'] ?: $plugin;
	}

	/**
	 * @param string[] $roles Roles.
	 */
	private static function has_privileged_role( array $roles ): bool {
		foreach ( $roles as $role ) {
			$obj = get_role( $role );
			if ( $obj && ( $obj->has_cap( 'manage_options' ) || $obj->has_cap( 'edit_users' ) || $obj->has_cap( 'activate_plugins' ) ) ) {
				return true;
			}
		}
		return false;
	}

	private static function auth_method(): string {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return 'xmlrpc';
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return 'rest';
		}
		return 'form';
	}

	private static function request_context(): string {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return 'cli';
		}
		if ( wp_doing_cron() ) {
			return 'cron';
		}
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return 'xmlrpc';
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
