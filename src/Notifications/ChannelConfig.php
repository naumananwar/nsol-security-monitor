<?php
/**
 * Encrypted storage for the Slack and webhook endpoints.
 *
 * A Slack incoming-webhook URL is itself a credential (anyone who knows it
 * can post to the channel), and the webhook signing secret must stay
 * private, so both are encrypted at rest with the site key and never sent
 * back to the browser. The admin screen only learns whether a channel is
 * configured and the host it posts to.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Notifications;

use NsolSecurityMonitor\Login\TwoFactor\SecretBox;

defined( 'ABSPATH' ) || exit;

final class ChannelConfig {

	public const OPTION = 'nsolsm_notify_channels';

	public const SLACK_PREFIX = 'https://hooks.slack.com/services/';

	public function __construct( private SecretBox $box ) {}

	/**
	 * @return array<string, mixed>
	 */
	private function read(): array {
		$v = get_site_option( self::OPTION, array() );
		return is_array( $v ) ? $v : array();
	}

	/**
	 * @param array<string, mixed> $data Data.
	 */
	private function write( array $data ): void {
		update_site_option( self::OPTION, $data );
	}

	private function secret( string $key ): string {
		$data = $this->read();
		return isset( $data[ $key ] ) ? (string) $this->box->open( $data[ $key ] ) : '';
	}

	public function slack_url(): string {
		return $this->secret( 'slack' );
	}

	public function webhook_url(): string {
		return $this->secret( 'webhook_url' );
	}

	public function webhook_secret(): string {
		return $this->secret( 'webhook_secret' );
	}

	public function set_slack( string $url ): bool|\WP_Error {
		$url = trim( $url );
		if ( ! self::valid_slack_url( $url ) ) {
			return new \WP_Error( 'nsolsm_slack_url', __( 'Enter a Slack incoming webhook URL. It starts with https://hooks.slack.com/services/.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		$data          = $this->read();
		$data['slack'] = $this->box->seal( $url );
		$this->write( $data );
		return true;
	}

	/**
	 * Store the webhook URL. A new signing secret is generated when none
	 * exists (or when asked) and returned once so it can be copied into the
	 * receiving system; it is never shown again.
	 *
	 * @return string|\WP_Error The new secret, '' when the existing one was kept.
	 */
	public function set_webhook( string $url, bool $new_secret = false ): string|\WP_Error {
		$url = trim( $url );
		if ( ! self::valid_webhook_url( $url ) ) {
			return new \WP_Error( 'nsolsm_webhook_url', __( 'Enter a public HTTPS URL, for example https://monitoring.example.com/hooks/nsolsm.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
		}
		$data                = $this->read();
		$data['webhook_url'] = $this->box->seal( $url );
		$secret              = '';
		if ( $new_secret || '' === $this->webhook_secret() ) {
			$secret                 = bin2hex( random_bytes( 24 ) );
			$data['webhook_secret'] = $this->box->seal( $secret );
		}
		$this->write( $data );
		return $secret;
	}

	public function remove( string $channel ): void {
		$data = $this->read();
		if ( 'slack' === $channel ) {
			unset( $data['slack'] );
		} elseif ( 'webhook' === $channel ) {
			unset( $data['webhook_url'], $data['webhook_secret'] );
		}
		$this->write( $data );
	}

	public static function valid_slack_url( string $url ): bool {
		return str_starts_with( $url, self::SLACK_PREFIX ) && 1 === preg_match( '#^https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{10,200}$#', $url );
	}

	public static function valid_webhook_url( string $url ): bool {
		if ( strlen( $url ) > 500 || ! wp_http_validate_url( $url ) ) {
			return false;
		}
		$parts = wp_parse_url( $url );
		return is_array( $parts ) && 'https' === strtolower( (string) ( $parts['scheme'] ?? '' ) ) && empty( $parts['user'] ) && empty( $parts['pass'] );
	}

	/**
	 * What the admin screen may know about the channels: never the URLs.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public function public_state(): array {
		$data    = $this->read();
		$slack   = $this->slack_url();
		$webhook = $this->webhook_url();
		return array(
			'slack'   => array(
				'configured' => '' !== $slack,
				'unreadable' => isset( $data['slack'] ) && '' === $slack,
				'hint'       => '' !== $slack ? 'hooks.slack.com/services/…' . substr( $slack, -4 ) : '',
			),
			'webhook' => array(
				'configured' => '' !== $webhook,
				'unreadable' => isset( $data['webhook_url'] ) && '' === $webhook,
				'hint'       => '' !== $webhook ? (string) wp_parse_url( $webhook, PHP_URL_HOST ) : '',
			),
		);
	}
}
