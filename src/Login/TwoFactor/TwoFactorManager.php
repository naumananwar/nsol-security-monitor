<?php
/**
 * Two-factor authentication state per user: setup, verification, backup
 * codes, role requirements and resets.
 *
 * Everything is stored in user meta, so it is shared by all sites of a
 * multisite network, like the user account itself.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Login\TwoFactor;

use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Login\SafeMode;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class TwoFactorManager {

	public const META_SECRET     = 'nsolsm_2fa_secret';
	public const META_PENDING    = 'nsolsm_2fa_pending';
	public const META_LAST       = 'nsolsm_2fa_last_counter';
	public const META_BACKUP     = 'nsolsm_2fa_backup';
	public const META_ENABLED_AT = 'nsolsm_2fa_enabled_at';
	public const META_REQUIRED   = 'nsolsm_2fa_required_since';
	public const META_CHALLENGE  = 'nsolsm_2fa_challenge';

	/** Meta keys removed on reset and uninstall. */
	public const ALL_META = array( self::META_SECRET, self::META_PENDING, self::META_LAST, self::META_BACKUP, self::META_ENABLED_AT, self::META_REQUIRED, self::META_CHALLENGE );

	/** A started setup must be confirmed within this time. */
	private const SETUP_TTL = 30 * MINUTE_IN_SECONDS;

	public function __construct( private SecretBox $box, private Settings $settings, private EventLogger $logger ) {}

	public function is_enabled( int $user_id ): bool {
		return is_array( get_user_meta( $user_id, self::META_SECRET, true ) );
	}

	/**
	 * Roles whose members must use two-factor authentication.
	 *
	 * @return list<string>
	 */
	public function required_roles(): array {
		return array_values( array_filter( (array) $this->settings->get( 'login', 'twofa_roles', array() ), 'is_string' ) );
	}

	public function is_required( \WP_User $user ): bool {
		return (bool) array_intersect( (array) $user->roles, $this->required_roles() );
	}

	/**
	 * When a user who must use two-factor authentication loses access to the
	 * dashboard until they set it up. Starts counting the first time the
	 * requirement is noticed for the user. Null when not required.
	 */
	public function deadline( \WP_User $user ): ?int {
		if ( ! $this->is_required( $user ) || $this->is_enabled( $user->ID ) ) {
			return null;
		}
		$since = (int) get_user_meta( $user->ID, self::META_REQUIRED, true );
		if ( $since <= 0 ) {
			$since = time();
			update_user_meta( $user->ID, self::META_REQUIRED, $since );
		}
		return $since + max( 0, (int) $this->settings->get( 'login', 'twofa_grace_days', 7 ) ) * DAY_IN_SECONDS;
	}

	public function is_overdue( \WP_User $user ): bool {
		if ( SafeMode::active() ) {
			return false;
		}
		$deadline = $this->deadline( $user );
		return null !== $deadline && time() >= $deadline;
	}

	/**
	 * @return array<string, mixed>
	 */
	public function status( \WP_User $user ): array {
		$secret   = get_user_meta( $user->ID, self::META_SECRET, true );
		$backup   = $this->backup( $user->ID );
		$deadline = $this->deadline( $user );
		return array(
			'enabled'        => is_array( $secret ),
			'enabled_at'     => (int) get_user_meta( $user->ID, self::META_ENABLED_AT, true ) ?: null,
			'key_changed'    => is_array( $secret ) && null === $this->box->open( $secret ),
			'backup_left'    => count( $backup['hashes'] ),
			'backup_created' => $backup['created'] ?: null,
			'required'       => $this->is_required( $user ),
			'deadline'       => $deadline,
			'overdue'        => null !== $deadline && time() >= $deadline,
			'safe_mode'      => SafeMode::active(),
		);
	}

	/**
	 * Start setup: create a secret that becomes active once a code from the
	 * app is confirmed.
	 *
	 * @return array{secret: string, uri: string, account: string, issuer: string}
	 */
	public function begin_setup( \WP_User $user ): array {
		// Also used to move to a new phone: the current secret stays active until the new one is confirmed.
		$secret  = Totp::new_secret();
		$pending = $this->box->seal( $secret );
		update_user_meta( $user->ID, self::META_PENDING, array_merge( $pending, array( 'at' => time() ) ) );
		$issuer  = self::issuer();
		$account = $user->user_login;
		return array(
			'secret'  => Totp::base32_encode( $secret ),
			'uri'     => Totp::uri( $secret, $account, $issuer ),
			'account' => $account,
			'issuer'  => $issuer,
		);
	}

	/**
	 * Confirm setup with a code from the app. Returns the backup codes,
	 * which are shown once.
	 *
	 * @return list<string>|\WP_Error
	 */
	public function confirm_setup( \WP_User $user, string $code ) {
		$pending = get_user_meta( $user->ID, self::META_PENDING, true );
		if ( ! is_array( $pending ) || (int) ( $pending['at'] ?? 0 ) < time() - self::SETUP_TTL ) {
			delete_user_meta( $user->ID, self::META_PENDING );
			return new \WP_Error( 'nsolsm_2fa_no_setup', __( 'The setup has expired. Please start again.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		$secret = $this->box->open( $pending );
		if ( null === $secret ) {
			return new \WP_Error( 'nsolsm_2fa_no_setup', __( 'The setup could not be read. Please start again.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		$counter = Totp::verify( $secret, $code, time() );
		if ( null === $counter ) {
			return new \WP_Error( 'nsolsm_2fa_wrong_code', __( 'That code is not correct. Check that the time on your phone is set automatically, then enter the current code.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		$replaced = $this->is_enabled( $user->ID );
		unset( $pending['at'] );
		update_user_meta( $user->ID, self::META_SECRET, $pending );
		update_user_meta( $user->ID, self::META_LAST, $counter );
		update_user_meta( $user->ID, self::META_ENABLED_AT, time() );
		delete_user_meta( $user->ID, self::META_PENDING );
		delete_user_meta( $user->ID, self::META_REQUIRED );
		$codes = $this->store_backup_codes( $user->ID );
		if ( $replaced ) {
			$this->logger->log(
				EventTypes::TWOFA_ENABLED,
				array(
					'user_id'     => $user->ID,
					'object_type' => 'user',
					'object_id'   => (string) $user->ID,
					/* translators: %s: username */
					'message'     => sprintf( __( '%s moved two-factor authentication to a new authenticator app. The old app and backup codes no longer work.', 'nsol-security-monitor' ), $user->user_login ),
					'meta'        => array( 'replaced' => true ),
				)
			);
			return $codes;
		}
		$this->logger->log(
			EventTypes::TWOFA_ENABLED,
			array(
				'user_id'     => $user->ID,
				'object_type' => 'user',
				'object_id'   => (string) $user->ID,
				/* translators: %s: username */
				'message'     => sprintf( __( '%s turned on two-factor authentication.', 'nsol-security-monitor' ), $user->user_login ),
			)
		);
		return $codes;
	}

	/**
	 * Check a code entered at login: a 6-digit app code or a backup code.
	 *
	 * @return 'totp'|'backup'|\WP_Error
	 */
	public function verify( \WP_User $user, string $code ) {
		$digits = (string) preg_replace( '/\s+/', '', $code );
		if ( preg_match( '/^\d{6}$/', $digits ) ) {
			$stored = get_user_meta( $user->ID, self::META_SECRET, true );
			$secret = $this->box->open( $stored );
			if ( null === $secret ) {
				return new \WP_Error( 'nsolsm_2fa_unreadable', __( 'Authenticator codes cannot be checked right now because this site\'s security keys were changed. Log in with one of your backup codes, then set up two-factor authentication again.', 'nsol-security-monitor' ) );
			}
			$last    = (int) get_user_meta( $user->ID, self::META_LAST, true );
			$counter = Totp::verify( $secret, $digits, time(), $last );
			if ( null === $counter ) {
				return new \WP_Error( 'nsolsm_2fa_wrong_code', __( 'The code is not correct or was already used. Enter the current code from your app.', 'nsol-security-monitor' ) );
			}
			update_user_meta( $user->ID, self::META_LAST, $counter );
			return 'totp';
		}
		$backup = $this->backup( $user->ID );
		$index  = BackupCodes::find( $backup['hashes'], $code, $backup['salt'] );
		if ( null === $index ) {
			return new \WP_Error( 'nsolsm_2fa_wrong_code', __( 'The code is not correct. Enter the 6-digit code from your app or one of your unused backup codes.', 'nsol-security-monitor' ) );
		}
		unset( $backup['hashes'][ $index ] );
		$backup['hashes'] = array_values( $backup['hashes'] );
		update_user_meta( $user->ID, self::META_BACKUP, $backup );
		$this->logger->log(
			EventTypes::TWOFA_BACKUP_USED,
			array(
				'user_id'     => $user->ID,
				'severity'    => EventTypes::SEVERITY_WARNING,
				'object_type' => 'user',
				'object_id'   => (string) $user->ID,
				/* translators: 1: username, 2: number of codes left */
				'message'     => sprintf( __( '%1$s logged in with a backup code (%2$d left).', 'nsol-security-monitor' ), $user->user_login, count( $backup['hashes'] ) ),
				'meta'        => array( 'left' => count( $backup['hashes'] ) ),
			)
		);
		return 'backup';
	}

	/**
	 * @return list<string>
	 */
	public function regenerate_codes( \WP_User $user ): array {
		$codes = $this->store_backup_codes( $user->ID );
		$this->logger->log(
			EventTypes::TWOFA_CODES_NEW,
			array(
				'user_id'     => $user->ID,
				'object_type' => 'user',
				'object_id'   => (string) $user->ID,
				/* translators: %s: username */
				'message'     => sprintf( __( '%s created new backup codes; the old ones no longer work.', 'nsol-security-monitor' ), $user->user_login ),
			)
		);
		return $codes;
	}

	/**
	 * Turn two-factor authentication off for a user.
	 *
	 * @param int $actor_id Who did it (the user themself, another administrator, or 0 for WP-CLI).
	 */
	public function disable( \WP_User $user, int $actor_id ): void {
		foreach ( self::ALL_META as $key ) {
			delete_user_meta( $user->ID, $key );
		}
		$self = $actor_id === $user->ID;
		$this->logger->log(
			$self ? EventTypes::TWOFA_DISABLED : EventTypes::TWOFA_RESET,
			array(
				'user_id'     => $actor_id,
				'severity'    => EventTypes::SEVERITY_WARNING,
				'object_type' => 'user',
				'object_id'   => (string) $user->ID,
				'message'     => $self
					/* translators: %s: username */
					? sprintf( __( '%s turned off two-factor authentication.', 'nsol-security-monitor' ), $user->user_login )
					/* translators: %s: username */
					: sprintf( __( 'Two-factor authentication of %s was reset. The user can log in with the password only until it is set up again.', 'nsol-security-monitor' ), $user->user_login ),
				'meta'        => array( 'actor' => $actor_id ),
			)
		);
	}

	/**
	 * @return list<string>
	 */
	private function store_backup_codes( int $user_id ): array {
		$codes = BackupCodes::generate();
		$salt  = BackupCodes::new_salt();
		update_user_meta(
			$user_id,
			self::META_BACKUP,
			array(
				'salt'    => $salt,
				'hashes'  => array_map( static fn( $c ) => BackupCodes::hash( $c, $salt ), $codes ),
				'created' => time(),
			)
		);
		return $codes;
	}

	/**
	 * @return array{salt: string, hashes: list<string>, created: int}
	 */
	private function backup( int $user_id ): array {
		$raw = get_user_meta( $user_id, self::META_BACKUP, true );
		$raw = is_array( $raw ) ? $raw : array();
		return array(
			'salt'    => (string) ( $raw['salt'] ?? '' ),
			'hashes'  => array_values( array_filter( (array) ( $raw['hashes'] ?? array() ), 'is_string' ) ),
			'created' => (int) ( $raw['created'] ?? 0 ),
		);
	}

	public static function issuer(): string {
		$name = trim( wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES ) );
		if ( '' === $name ) {
			$name = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		}
		return mb_substr( $name, 0, 60 );
	}
}
