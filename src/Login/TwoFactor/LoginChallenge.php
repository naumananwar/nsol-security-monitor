<?php
/**
 * The second login step.
 *
 * When a user with two-factor authentication enters the right password,
 * WordPress is stopped before it sets the login cookie. Instead a one-time
 * challenge is created (a random token, stored hashed, valid for ten minutes
 * and five attempts) and the browser is sent to wp-login.php?action=nsolsm_2fa,
 * where the code is entered. Only after a correct code is the login cookie
 * set and the normal wp_login action fired.
 *
 * Covered: wp-login.php (including the "session expired" pop-up) and any
 * form that logs in through wp_signon(), such as WooCommerce. XML-RPC logins
 * are refused for these users, and so are logins through AJAX or REST
 * requests, which cannot show a second step. Plugins that set login cookies
 * themselves without wp_signon() (some social login plugins) bypass this
 * step; see the readme.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Login\TwoFactor;

use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Login\BruteForceGuard;
use NsolSecurityMonitor\Login\SafeMode;

defined( 'ABSPATH' ) || exit;

final class LoginChallenge {

	public const ACTION = 'nsolsm_2fa';
	public const COOKIE = 'nsolsm_2fa';

	private const TTL       = 10 * MINUTE_IN_SECONDS;
	private const MAX_TRIES = 5;

	public function __construct( private TwoFactorManager $manager, private BruteForceGuard $guard, private EventLogger $logger ) {}

	public function register(): void {
		if ( SafeMode::active() ) {
			return;
		}
		add_filter( 'authenticate', array( $this, 'intercept' ), 100, 3 );
		add_action( 'login_form_' . self::ACTION, array( $this, 'handle' ) );
		add_filter( 'wp_login_errors', array( $this, 'login_messages' ) );
	}

	/**
	 * @param \WP_User|\WP_Error|null $user     Result so far.
	 * @param string                  $username Username.
	 * @param string                  $password Password.
	 * @return \WP_User|\WP_Error|null
	 */
	public function intercept( $user, $username = '', $password = '' ) {
		if ( ! $user instanceof \WP_User || ! $this->manager->is_enabled( $user->ID ) ) {
			return $user;
		}
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return $this->refuse( $user, 'xmlrpc', __( 'This account uses two-factor authentication, so it cannot log in through XML-RPC. Use an application password instead, if the site allows them.', 'nsol-security-monitor' ) );
		}
		if ( ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || wp_doing_ajax() || wp_doing_cron() || headers_sent() ) {
			return $this->refuse(
				$user,
				'no_second_step',
				sprintf(
					/* translators: %s: login page URL */
					__( 'This account uses two-factor authentication. Please log in on the login page: %s', 'nsol-security-monitor' ),
					wp_login_url()
				)
			);
		}

		$token = bin2hex( random_bytes( 32 ) );
		// phpcs:disable WordPress.Security.NonceVerification.Missing,WordPress.Security.NonceVerification.Recommended -- Part of the login form submission that WordPress itself handles.
		$redirect = '';
		if ( isset( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] ) ) {
			$redirect = esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) );
		} elseif ( isset( $_POST['redirect'] ) && is_string( $_POST['redirect'] ) ) {
			$redirect = esc_url_raw( wp_unslash( $_POST['redirect'] ) );
		}
		$challenge = array(
			'h'        => hash( 'sha256', $token ),
			'exp'      => time() + self::TTL,
			'tries'    => 0,
			'remember' => ! empty( $_POST['rememberme'] ),
			'redirect' => $redirect,
			'interim'  => isset( $_REQUEST['interim-login'] ),
		);
		// phpcs:enable
		update_user_meta( $user->ID, TwoFactorManager::META_CHALLENGE, $challenge );
		$this->set_cookie( $user->ID . '|' . $token, time() + self::TTL );

		wp_safe_redirect( $this->form_url( $challenge['interim'] ) );
		exit;
	}

	/**
	 * Show and process the code form (wp-login.php?action=nsolsm_2fa).
	 */
	public function handle(): void {
		$found = $this->load();
		if ( null === $found ) {
			$this->clear_cookie();
			wp_safe_redirect( add_query_arg( self::ACTION, 'expired', wp_login_url() ) );
			exit;
		}
		[ $user, $challenge ] = $found;

		$error = null;
		if ( isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) && 'POST' === strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) ) {
			$nonce = isset( $_POST['_wpnonce'] ) && is_string( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '';
			if ( ! wp_verify_nonce( $nonce, self::ACTION . '_' . $user->ID ) ) {
				$error = new \WP_Error( 'nsolsm_2fa_nonce', __( 'The form expired. Please enter the code again.', 'nsol-security-monitor' ) );
			} else {
				$blocked = $this->guard->check();
				if ( $blocked ) {
					$error = $blocked;
				} else {
					$code   = isset( $_POST['nsolsm_code'] ) && is_string( $_POST['nsolsm_code'] ) ? sanitize_text_field( wp_unslash( $_POST['nsolsm_code'] ) ) : '';
					$result = $this->manager->verify( $user, $code );
					if ( ! is_wp_error( $result ) ) {
						$this->complete( $user, $challenge );
					}
					$error = $result;
					$this->failed( $user, $challenge );
				}
			}
		}
		$this->render( $user, $challenge, $error );
		exit;
	}

	/**
	 * Messages on the normal login form after a challenge ended.
	 *
	 * @param \WP_Error $errors Errors.
	 */
	public function login_messages( $errors ): \WP_Error {
		$errors = $errors instanceof \WP_Error ? $errors : new \WP_Error();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		$state = isset( $_GET[ self::ACTION ] ) && is_string( $_GET[ self::ACTION ] ) ? sanitize_key( wp_unslash( $_GET[ self::ACTION ] ) ) : '';
		if ( 'expired' === $state ) {
			$errors->add( 'nsolsm_2fa_expired', __( 'The two-factor step expired or was already used. Please log in again.', 'nsol-security-monitor' ), 'message' );
		} elseif ( 'too_many' === $state ) {
			$errors->add( 'nsolsm_2fa_too_many', __( '<strong>Error:</strong> Too many wrong codes. Please log in again.', 'nsol-security-monitor' ) );
		}
		return $errors;
	}

	/**
	 * @param array<string, mixed> $challenge Challenge.
	 */
	private function complete( \WP_User $user, array $challenge ): void {
		delete_user_meta( $user->ID, TwoFactorManager::META_CHALLENGE );
		$this->clear_cookie();

		$secure = (bool) apply_filters( 'secure_signon_cookie', is_ssl(), array( 'user_login' => $user->user_login ) ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook, fired as core does after a completed login.
		wp_set_auth_cookie( $user->ID, ! empty( $challenge['remember'] ), $secure );
		/** This action is documented in wp-includes/user.php */
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook, fired as core does after a completed login.

		if ( ! empty( $challenge['interim'] ) ) {
			$GLOBALS['interim_login'] = 'success'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- wp-login.php reads this to close the "session expired" pop-up.
			login_header( '', '<p class="message">' . esc_html__( 'You have logged in successfully.', 'nsol-security-monitor' ) . '</p>' );
			echo '</div>';
			/** This action is documented in wp-login.php */
			do_action( 'login_footer' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook, fired as core does after a completed login.
			echo '</body></html>';
			exit;
		}

		$requested = (string) ( $challenge['redirect'] ?? '' );
		$redirect  = '' !== $requested ? $requested : admin_url();
		/** This filter is documented in wp-login.php */
		$redirect = (string) apply_filters( 'login_redirect', $redirect, $requested, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook, fired as core does after a completed login.
		if ( '' === $redirect || 'wp-admin/' === $redirect || admin_url() === $redirect ) {
			if ( is_multisite() && ! get_active_blog_for_user( $user->ID ) && ! is_super_admin( $user->ID ) ) {
				$redirect = user_admin_url();
			} elseif ( ! $user->has_cap( 'edit_posts' ) ) {
				$redirect = $user->has_cap( 'read' ) ? admin_url( 'profile.php' ) : home_url();
			}
		}
		wp_safe_redirect( $redirect );
		exit;
	}

	/**
	 * @param array<string, mixed> $challenge Challenge.
	 */
	private function failed( \WP_User $user, array $challenge ): void {
		$challenge['tries'] = (int) $challenge['tries'] + 1;
		$this->guard->record_failure( $user->user_login, $user->ID, '2fa' );
		$this->logger->log(
			EventTypes::TWOFA_FAILED,
			array(
				'user_id'     => $user->ID,
				'severity'    => EventTypes::SEVERITY_WARNING,
				'result'      => 'failure',
				'object_type' => 'user',
				'object_id'   => (string) $user->ID,
				/* translators: %s: username */
				'message'     => sprintf( __( 'Wrong two-factor code for %s (the password was correct).', 'nsol-security-monitor' ), $user->user_login ),
				'meta'        => array( 'tries' => $challenge['tries'] ),
			)
		);
		if ( $challenge['tries'] >= self::MAX_TRIES ) {
			delete_user_meta( $user->ID, TwoFactorManager::META_CHALLENGE );
			$this->clear_cookie();
			wp_safe_redirect( add_query_arg( self::ACTION, 'too_many', wp_login_url() ) );
			exit;
		}
		update_user_meta( $user->ID, TwoFactorManager::META_CHALLENGE, $challenge );
	}

	/**
	 * @param array<string, mixed> $challenge Challenge.
	 */
	private function render( \WP_User $user, array $challenge, ?\WP_Error $error ): void {
		$interim = ! empty( $challenge['interim'] );
		if ( $interim ) {
			$GLOBALS['interim_login'] = true; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Keeps the pop-up layout of wp-login.php.
		}
		login_header( __( 'Two-factor authentication', 'nsol-security-monitor' ), '', $error );
		?>
		<form name="nsolsm2fa" id="loginform" action="<?php echo esc_url( $this->form_url( $interim ) ); ?>" method="post" autocomplete="off">
			<p><?php esc_html_e( 'Enter the 6-digit code from your authenticator app.', 'nsol-security-monitor' ); ?></p>
			<p>
				<label for="nsolsm_code"><?php esc_html_e( 'Authentication code', 'nsol-security-monitor' ); ?></label>
				<input type="text" name="nsolsm_code" id="nsolsm_code" class="input" value="" size="20" autocomplete="one-time-code" inputmode="text" autocapitalize="off" spellcheck="false" required="required" autofocus="autofocus" />
			</p>
			<p class="description"><?php esc_html_e( 'No access to your app? Enter one of your backup codes instead.', 'nsol-security-monitor' ); ?></p>
			<?php wp_nonce_field( self::ACTION . '_' . $user->ID ); ?>
			<?php if ( $interim ) : ?>
				<input type="hidden" name="interim-login" value="1" />
			<?php endif; ?>
			<p class="submit">
				<input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="<?php esc_attr_e( 'Verify', 'nsol-security-monitor' ); ?>" />
			</p>
		</form>
		<p id="nav"><a href="<?php echo esc_url( wp_login_url() ); ?>"><?php esc_html_e( 'Back to login', 'nsol-security-monitor' ); ?></a></p>
		<?php
		login_footer( 'nsolsm_code' );
	}

	/**
	 * The user and challenge from the challenge cookie, if valid.
	 *
	 * @return array{0: \WP_User, 1: array<string, mixed>}|null
	 */
	private function load(): ?array {
		$raw = isset( $_COOKIE[ self::COOKIE ] ) && is_string( $_COOKIE[ self::COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE ] ) ) : '';
		if ( ! preg_match( '/^(\d{1,20})\|([a-f0-9]{64})$/', $raw, $m ) ) {
			return null;
		}
		$user = get_userdata( (int) $m[1] );
		if ( ! $user || ! $this->manager->is_enabled( $user->ID ) ) {
			return null;
		}
		$challenge = get_user_meta( $user->ID, TwoFactorManager::META_CHALLENGE, true );
		if ( ! is_array( $challenge ) || ! isset( $challenge['h'] ) || ! hash_equals( (string) $challenge['h'], hash( 'sha256', $m[2] ) ) ) {
			return null;
		}
		if ( (int) ( $challenge['exp'] ?? 0 ) < time() || (int) ( $challenge['tries'] ?? 0 ) >= self::MAX_TRIES ) {
			delete_user_meta( $user->ID, TwoFactorManager::META_CHALLENGE );
			return null;
		}
		return array( $user, $challenge );
	}

	private function refuse( \WP_User $user, string $why, string $message ): \WP_Error {
		$this->logger->log(
			EventTypes::TWOFA_REFUSED,
			array(
				'user_id'     => $user->ID,
				'severity'    => EventTypes::SEVERITY_WARNING,
				'result'      => 'blocked',
				'object_type' => 'user',
				'object_id'   => (string) $user->ID,
				'message'     => 'xmlrpc' === $why
					/* translators: %s: username */
					? sprintf( __( 'XML-RPC login for %s refused: the account uses two-factor authentication (the password was correct).', 'nsol-security-monitor' ), $user->user_login )
					/* translators: %s: username */
					: sprintf( __( 'Login for %s refused: it came from a request that cannot show the two-factor step (the password was correct).', 'nsol-security-monitor' ), $user->user_login ),
				'meta'        => array( 'reason' => $why ),
			)
		);
		return new \WP_Error( 'nsolsm_2fa_required', $message );
	}

	private function form_url( bool $interim ): string {
		$url = add_query_arg( 'action', self::ACTION, wp_login_url() );
		return $interim ? add_query_arg( 'interim-login', '1', $url ) : $url;
	}

	private function set_cookie( string $value, int $expires ): void {
		setcookie(
			self::COOKIE,
			$value,
			array(
				'expires'  => $expires,
				'path'     => SITECOOKIEPATH,
				'domain'   => (string) COOKIE_DOMAIN,
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	private function clear_cookie(): void {
		$this->set_cookie( '', time() - YEAR_IN_SECONDS );
	}
}
