<?php
/**
 * Sends one notification over one channel.
 *
 * Email goes to the configured recipients through wp_mail(). Slack and the
 * generic webhook use wp_safe_remote_post(), which refuses private and
 * local network addresses, so the webhook cannot be abused to reach
 * internal services. Webhook requests are signed (HMAC-SHA256 over the
 * timestamp and body) so the receiver can verify they came from this site.
 *
 * External channels receive a summary by default (title, severity, site
 * and a link to sign in and see details); the event description, which can
 * contain usernames and file paths, is included only when enabled.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Notifications;

use NsolSecurityMonitor\Events\EventTypes;

defined( 'ABSPATH' ) || exit;

final class Delivery {

	public function __construct( private ChannelConfig $config ) {}

	/**
	 * @param array<string, mixed> $n          Notification row.
	 * @param list<string>         $recipients Email recipients.
	 * @param bool                 $details    Include the description.
	 */
	public function email( array $n, array $recipients, bool $details ): bool|\WP_Error {
		$recipients = array_values( array_filter( $recipients, 'is_email' ) );
		if ( array() === $recipients ) {
			return new \WP_Error( 'nsolsm_no_recipients', __( 'No valid email recipients are configured.', 'nsol-security-monitor' ) );
		}
		$site    = self::site_name();
		$subject = sprintf( '[%1$s] %2$s', $site, $n['title'] );
		$lines   = array();
		/* translators: %s: severity name. */
		$lines[] = sprintf( __( 'Severity: %s', 'nsol-security-monitor' ), ucfirst( EventTypes::severity_name( (int) $n['severity'] ) ) );
		/* translators: %s: site address. */
		$lines[] = sprintf( __( 'Site: %s', 'nsol-security-monitor' ), home_url( '/' ) );
		$lines[] = '';
		if ( $details && '' !== (string) $n['body'] ) {
			$lines[] = (string) $n['body'];
			$lines[] = '';
		} elseif ( ! $details ) {
			$lines[] = __( 'Details are not included in email. Sign in to see them.', 'nsol-security-monitor' );
			$lines[] = '';
		}
		if ( (int) ( $n['repeats'] ?? 1 ) > 1 ) {
			/* translators: %d: number of times. */
			$lines[] = sprintf( __( 'This happened %d times; repeats are combined to avoid flooding your inbox.', 'nsol-security-monitor' ), (int) $n['repeats'] );
			$lines[] = '';
		}
		if ( '' !== (string) $n['link'] ) {
			$lines[] = __( 'Review:', 'nsol-security-monitor' ) . ' ' . $n['link'];
			$lines[] = '';
		}
		$lines[] = '-- ';
		$lines[] = __( 'Sent by NSOL Security Monitor. Change which alerts you receive under NSOL Security Monitor > Settings > Notifications.', 'nsol-security-monitor' );

		$error = null;
		$catch = static function ( $wp_error ) use ( &$error ): void {
			$error = $wp_error;
		};
		add_action( 'wp_mail_failed', $catch );
		$sent = wp_mail( $recipients, $subject, implode( "\n", $lines ) );
		remove_action( 'wp_mail_failed', $catch );
		if ( $sent ) {
			return true;
		}
		$msg = $error instanceof \WP_Error ? $error->get_error_message() : __( 'The mail system refused the message.', 'nsol-security-monitor' );
		return new \WP_Error( 'nsolsm_mail_failed', self::short( $msg ) );
	}

	/**
	 * @param array<string, mixed> $n       Notification row.
	 * @param bool                 $details Include the description.
	 */
	public function slack( array $n, bool $details ): bool|\WP_Error {
		$url = $this->config->slack_url();
		if ( '' === $url ) {
			return new \WP_Error( 'nsolsm_not_configured', __( 'Slack is not configured.', 'nsol-security-monitor' ) );
		}
		$icon = array(
			EventTypes::SEVERITY_CRITICAL => ':rotating_light:',
			EventTypes::SEVERITY_HIGH     => ':warning:',
			EventTypes::SEVERITY_WARNING  => ':large_yellow_circle:',
		)[ (int) $n['severity'] ] ?? ':information_source:';
		$text = sprintf( '%1$s *%2$s* (%3$s) on %4$s', $icon, self::slack_escape( (string) $n['title'] ), EventTypes::severity_name( (int) $n['severity'] ), self::slack_escape( self::site_name() ) );
		if ( $details && '' !== (string) $n['body'] ) {
			$text .= "\n" . self::slack_escape( mb_substr( (string) $n['body'], 0, 1500 ) );
		}
		if ( '' !== (string) $n['link'] ) {
			$text .= "\n<" . esc_url_raw( (string) $n['link'] ) . '|' . __( 'Review in WordPress', 'nsol-security-monitor' ) . '>';
		}
		return self::post( $url, (string) wp_json_encode( array( 'text' => $text ) ), array( 'Content-Type' => 'application/json' ) );
	}

	/**
	 * @param array<string, mixed> $n       Notification row.
	 * @param bool                 $details Include the description.
	 */
	public function webhook( array $n, bool $details ): bool|\WP_Error {
		$url    = $this->config->webhook_url();
		$secret = $this->config->webhook_secret();
		if ( '' === $url || '' === $secret ) {
			return new \WP_Error( 'nsolsm_not_configured', __( 'The webhook is not configured.', 'nsol-security-monitor' ) );
		}
		$body = (string) wp_json_encode( self::webhook_payload( $n, $details ), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
		$time = (string) time();
		return self::post(
			$url,
			$body,
			array(
				'Content-Type'       => 'application/json',
				'X-NSOLSM-Event'     => (string) $n['type'],
				'X-NSOLSM-Timestamp' => $time,
				'X-NSOLSM-Signature' => self::signature( $secret, $time, $body ),
			)
		);
	}

	/**
	 * @param array<string, mixed> $n       Notification row.
	 * @return array<string, mixed>
	 */
	public static function webhook_payload( array $n, bool $details ): array {
		$payload = array(
			'id'       => (int) ( $n['id'] ?? 0 ),
			'type'     => (string) $n['type'],
			'severity' => EventTypes::severity_name( (int) $n['severity'] ),
			'title'    => (string) $n['title'],
			'site'     => home_url( '/' ),
			'url'      => (string) $n['link'],
			'repeats'  => (int) ( $n['repeats'] ?? 1 ),
			'time'     => gmdate( 'c', (int) ( $n['created_at'] ?? time() ) ),
		);
		if ( $details ) {
			$payload['message'] = (string) $n['body'];
		}
		return $payload;
	}

	/**
	 * Signature header value: sha256=HMAC(secret, "timestamp.body").
	 */
	public static function signature( string $secret, string $timestamp, string $body ): string {
		return 'sha256=' . hash_hmac( 'sha256', $timestamp . '.' . $body, $secret );
	}

	/**
	 * @param array<string, string> $headers Headers.
	 */
	private static function post( string $url, string $body, array $headers ): bool|\WP_Error {
		$res = wp_safe_remote_post(
			$url,
			array(
				'timeout'     => 8,
				'redirection' => 0,
				'headers'     => $headers,
				'body'        => $body,
				'user-agent'  => 'NSOL-Security-Monitor/' . ( defined( 'NSOLSM_VERSION' ) ? NSOLSM_VERSION : '1' ),
			)
		);
		if ( is_wp_error( $res ) ) {
			return new \WP_Error( 'nsolsm_http', self::short( $res->get_error_message() ) );
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		if ( $code < 200 || $code >= 300 ) {
			/* translators: %d: HTTP status code. */
			return new \WP_Error( 'nsolsm_http_status', sprintf( __( 'The receiving server answered with HTTP status %d.', 'nsol-security-monitor' ), $code ) );
		}
		return true;
	}

	private static function slack_escape( string $text ): string {
		return str_replace( array( '&', '<', '>' ), array( '&amp;', '&lt;', '&gt;' ), $text );
	}

	private static function site_name(): string {
		$name = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		return '' !== $name ? $name : (string) wp_parse_url( home_url(), PHP_URL_HOST );
	}

	/**
	 * Errors are stored and shown to administrators; keep them short and
	 * free of URLs (a Slack URL in an error message would leak the credential).
	 */
	public static function short( string $message ): string {
		$message = (string) preg_replace( '#https?://\S+#i', '[url]', $message );
		return mb_substr( trim( wp_strip_all_tags( $message ) ), 0, 200 );
	}
}
