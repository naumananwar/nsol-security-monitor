<?php
/**
 * Two-factor authentication in the WordPress dashboard:
 *
 * - the personal setup screen (Users > Two-Factor Authentication, or
 *   Profile > Two-Factor Authentication for users who cannot list users);
 * - required setup: a reminder during the grace period, and afterwards the
 *   dashboard only shows the setup screen until it is done;
 * - a status column on the Users screen and a reset button on other users'
 *   profiles for administrators.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Login\TwoFactor;

use NsolSecurityMonitor\Admin\Menu;
use NsolSecurityMonitor\Core\Capabilities;
use NsolSecurityMonitor\Login\SafeMode;

defined( 'ABSPATH' ) || exit;

final class TwoFactorAdmin {

	public const ROUTE = 'account';

	private const RESET_ACTION = 'nsolsm_2fa_reset';

	public function __construct( private TwoFactorManager $manager ) {}

	public function register(): void {
		add_action( 'admin_menu', array( $this, 'add_page' ) );
		add_action( 'user_admin_menu', array( $this, 'add_page' ) );
		add_action( 'admin_init', array( $this, 'enforce' ), 1 );
		add_action( 'admin_notices', array( $this, 'notice' ) );
		add_filter( 'manage_users_columns', array( $this, 'add_column' ) );
		add_filter( 'manage_users_custom_column', array( $this, 'column' ), 10, 3 );
		add_action( 'show_user_profile', array( $this, 'own_profile' ) );
		add_action( 'edit_user_profile', array( $this, 'other_profile' ) );
		add_action( 'admin_post_' . self::RESET_ACTION, array( $this, 'handle_reset' ) );
	}

	public static function page_slug(): string {
		return Menu::page_slug( self::ROUTE );
	}

	public static function url(): string {
		return admin_url( ( current_user_can( 'list_users' ) ? 'users.php' : 'profile.php' ) . '?page=' . self::page_slug() );
	}

	public function add_page(): void {
		add_users_page(
			__( 'Two-Factor Authentication', 'nsol-security-monitor' ),
			__( 'Two-Factor Authentication', 'nsol-security-monitor' ),
			'read',
			self::page_slug(),
			array( $this, 'render' )
		);
	}

	public function render(): void {
		printf(
			'<div class="wrap nsolsm-wrap"><h1 class="screen-reader-text">%1$s</h1><div id="nsolsm-root" data-route="%2$s"><noscript>%3$s</noscript><div class="nsolsm-boot">%4$s</div></div></div>',
			esc_html__( 'Two-Factor Authentication', 'nsol-security-monitor' ),
			esc_attr( self::ROUTE ),
			esc_html__( 'This screen needs JavaScript enabled.', 'nsol-security-monitor' ),
			esc_html__( 'Loading…', 'nsol-security-monitor' )
		);
	}

	/**
	 * After the grace period, users who must use two-factor authentication
	 * can only open the setup screen (and their profile, and log out).
	 */
	public function enforce(): void {
		if ( SafeMode::active() || wp_doing_ajax() || ! is_user_logged_in() ) {
			return;
		}
		$user = wp_get_current_user();
		if ( ! $this->manager->is_overdue( $user ) ) {
			return;
		}
		global $pagenow;
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only routing.
		$page = isset( $_GET['page'] ) && is_string( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		if ( self::page_slug() === $page || in_array( $pagenow, array( 'profile.php', 'admin-post.php', 'async-upload.php' ), true ) ) {
			return;
		}
		wp_safe_redirect( self::url() );
		exit;
	}

	public function notice(): void {
		if ( SafeMode::active() ) {
			if ( current_user_can( Capabilities::MANAGE ) ) {
				echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'NSOL Security Monitor safe mode is on.', 'nsol-security-monitor' ) . '</strong> ' . esc_html__( 'Login lockouts and two-factor authentication are turned off for everyone because NSOLSM_SAFE_MODE is set in wp-config.php. Remove that line as soon as you have regained access.', 'nsol-security-monitor' ) . '</p></div>';
			}
			return;
		}
		$user = wp_get_current_user();
		if ( ! $user->exists() ) {
			return;
		}
		$deadline = $this->manager->deadline( $user );
		if ( null === $deadline ) {
			return;
		}
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		$on_own = $screen && str_contains( (string) $screen->id, self::page_slug() );
		if ( $on_own && time() < $deadline ) {
			return;
		}
		$message = time() >= $deadline
			? __( 'Your role requires two-factor authentication. Set it up below to use the dashboard again.', 'nsol-security-monitor' )
			/* translators: %s: date */
			: sprintf( __( 'Your role requires two-factor authentication. Please set it up before %s; after that date you will only be able to reach the setup screen.', 'nsol-security-monitor' ), wp_date( (string) get_option( 'date_format' ), $deadline ) );
		printf(
			'<div class="notice notice-warning"><p>%1$s%2$s</p></div>',
			esc_html( $message ),
			$on_own ? '' : ' <a href="' . esc_url( self::url() ) . '">' . esc_html__( 'Set up now', 'nsol-security-monitor' ) . '</a>'
		);
	}

	/**
	 * @param array<string, string> $columns Columns.
	 * @return array<string, string>
	 */
	public function add_column( array $columns ): array {
		if ( current_user_can( Capabilities::MANAGE ) ) {
			$columns['nsolsm_2fa'] = __( 'Two-factor', 'nsol-security-monitor' );
		}
		return $columns;
	}

	/**
	 * @param string $output  Output.
	 * @param string $column  Column.
	 * @param int    $user_id User id.
	 */
	public function column( $output, $column, $user_id ): string {
		if ( 'nsolsm_2fa' !== $column ) {
			return (string) $output;
		}
		if ( $this->manager->is_enabled( (int) $user_id ) ) {
			return esc_html__( 'On', 'nsol-security-monitor' );
		}
		$user = get_userdata( (int) $user_id );
		if ( $user && $this->manager->is_required( $user ) ) {
			return '<span style="color:#b32d2e">' . esc_html__( 'Required, not set up', 'nsol-security-monitor' ) . '</span>';
		}
		return '<span aria-hidden="true">—</span><span class="screen-reader-text">' . esc_html__( 'Off', 'nsol-security-monitor' ) . '</span>';
	}

	public function own_profile( \WP_User $user ): void {
		$on = $this->manager->is_enabled( $user->ID );
		echo '<h2>' . esc_html__( 'Two-factor authentication', 'nsol-security-monitor' ) . '</h2><table class="form-table" role="presentation"><tr><th>' . esc_html__( 'Status', 'nsol-security-monitor' ) . '</th><td>';
		echo esc_html( $on ? __( 'On', 'nsol-security-monitor' ) : __( 'Off', 'nsol-security-monitor' ) ) . ' &middot; <a href="' . esc_url( self::url() ) . '">' . esc_html( $on ? __( 'Manage', 'nsol-security-monitor' ) : __( 'Set up', 'nsol-security-monitor' ) ) . '</a>';
		echo '</td></tr></table>';
	}

	public function other_profile( \WP_User $user ): void {
		if ( ! current_user_can( Capabilities::MANAGE ) || ! current_user_can( 'edit_user', $user->ID ) ) {
			return;
		}
		$status = $this->manager->status( $user );
		echo '<h2>' . esc_html__( 'Two-factor authentication', 'nsol-security-monitor' ) . '</h2><table class="form-table" role="presentation"><tr><th>' . esc_html__( 'Status', 'nsol-security-monitor' ) . '</th><td>';
		if ( $status['enabled'] ) {
			/* translators: %d: number of unused backup codes */
			echo esc_html( sprintf( __( 'On (%d unused backup codes)', 'nsol-security-monitor' ), (int) $status['backup_left'] ) );
			$url = wp_nonce_url( admin_url( 'admin-post.php?action=' . self::RESET_ACTION . '&user_id=' . $user->ID ), self::RESET_ACTION . '_' . $user->ID );
			echo '<p><a class="button" href="' . esc_url( $url ) . '" onclick="return confirm(' . esc_attr( wp_json_encode( __( 'Reset two-factor authentication for this user? They will be able to log in with the password only until they set it up again.', 'nsol-security-monitor' ) ) ) . ');">' . esc_html__( 'Reset two-factor authentication', 'nsol-security-monitor' ) . '</a></p>';
			echo '<p class="description">' . esc_html__( 'Use this when the user lost their phone and their backup codes. Confirm their identity first.', 'nsol-security-monitor' ) . '</p>';
		} else {
			echo esc_html( $status['required'] ? __( 'Required for this role, not set up yet', 'nsol-security-monitor' ) : __( 'Off', 'nsol-security-monitor' ) );
		}
		echo '</td></tr></table>';
	}

	public function handle_reset(): void {
		$user_id = isset( $_GET['user_id'] ) ? absint( $_GET['user_id'] ) : 0;
		check_admin_referer( self::RESET_ACTION . '_' . $user_id );
		if ( ! current_user_can( Capabilities::MANAGE ) || ! current_user_can( 'edit_user', $user_id ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'nsol-security-monitor' ), '', array( 'response' => 403 ) );
		}
		$user = get_userdata( $user_id );
		if ( $user ) {
			$this->manager->disable( $user, get_current_user_id() );
		}
		wp_safe_redirect( add_query_arg( 'updated', '1', get_edit_user_link( $user_id ) ) );
		exit;
	}
}
