<?php
/**
 * WP-CLI commands for two-factor authentication recovery.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Cli;

use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Login\TwoFactor\TwoFactorManager;

defined( 'ABSPATH' ) || exit;

/**
 * Check or reset a user's two-factor authentication.
 */
final class TwoFactorCommands {

	public function __construct( private Container $container ) {}

	/**
	 * Show a user's two-factor status.
	 *
	 * ## OPTIONS
	 *
	 * <user>
	 * : User ID, login or email.
	 *
	 * [--format=<format>]
	 * : table, json or yaml.
	 * ---
	 * default: table
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm 2fa status admin
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function status( array $args, array $assoc_args ): void {
		$user = $this->user( $args[0] ?? '' );
		$s    = $this->container->get( TwoFactorManager::class )->status( $user );
		$row  = array(
			'user'        => $user->user_login,
			'enabled'     => $s['enabled'] ? 'yes' : 'no',
			'backup_left' => $s['backup_left'],
			'required'    => $s['required'] ? 'yes' : 'no',
			'deadline'    => $s['deadline'] ? gmdate( 'c', (int) $s['deadline'] ) : '',
			'key_changed' => $s['key_changed'] ? 'yes' : 'no',
		);
		\WP_CLI\Utils\format_items( $assoc_args['format'] ?? 'table', array( $row ), array_keys( $row ) );
		if ( $s['key_changed'] ) {
			\WP_CLI::warning( 'The encryption key changed since setup, so the secret cannot be read. Reset two-factor for this user.' );
		}
	}

	/**
	 * Turn off two-factor for a user (for example after a lost phone).
	 *
	 * Removes the secret and backup codes. The user can log in with the
	 * password and set two-factor up again. If their role requires
	 * two-factor, the grace period starts again.
	 *
	 * ## OPTIONS
	 *
	 * <user>
	 * : User ID, login or email.
	 *
	 * [--yes]
	 * : Do not ask for confirmation.
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm 2fa reset admin --yes
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function reset( array $args, array $assoc_args ): void {
		$user = $this->user( $args[0] ?? '' );
		$m    = $this->container->get( TwoFactorManager::class );
		if ( ! $m->is_enabled( $user->ID ) ) {
			\WP_CLI::warning( sprintf( 'Two-factor is not enabled for %s.', $user->user_login ) );
		}
		\WP_CLI::confirm( sprintf( 'Turn off two-factor authentication for %s?', $user->user_login ), $assoc_args );
		$m->disable( $user, 0 );
		\WP_CLI::success( sprintf( 'Two-factor turned off for %s.', $user->user_login ) );
	}

	private function user( string $ref ): \WP_User {
		$user = false;
		if ( ctype_digit( $ref ) ) {
			$user = get_user_by( 'id', (int) $ref );
		}
		if ( ! $user ) {
			$user = get_user_by( 'login', $ref );
		}
		if ( ! $user && is_email( $ref ) ) {
			$user = get_user_by( 'email', $ref );
		}
		if ( ! $user ) {
			\WP_CLI::error( 'User not found.' );
		}
		return $user;
	}
}
