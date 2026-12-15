<?php
/**
 * Integration with the WordPress privacy tools (Tools > Export / Erase
 * Personal Data) and the privacy policy guide.
 *
 * Export: every activity log event the person caused or that concerns their
 * account. Erase: the IP address, browser and the person's name, login and
 * email address are removed from those events; the events themselves are
 * kept as an anonymized security record until the retention period ends,
 * and the request result says so.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Events;

defined( 'ABSPATH' ) || exit;

final class Privacy {

	public const KEY  = 'nsol-security-monitor';
	public const PAGE = 100;

	/** Meta keys that can hold personal details and are removed on erasure. */
	private const PERSONAL_META = array( 'old_domain', 'new_domain', 'username_fingerprint', 'app', 'samples', 'email', 'user_agent', 'ip' );

	public function __construct( private EventRepository $events, private EventLogger $logger ) {}

	public function register(): void {
		add_filter( 'wp_privacy_personal_data_exporters', array( $this, 'add_exporter' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( $this, 'add_eraser' ) );
		add_action( 'admin_init', array( $this, 'policy_text' ) );
	}

	/**
	 * @param array<string, mixed> $exporters Exporters.
	 * @return array<string, mixed>
	 */
	public function add_exporter( $exporters ): array {
		$exporters              = is_array( $exporters ) ? $exporters : array();
		$exporters[ self::KEY ] = array(
			'exporter_friendly_name' => __( 'NSOL Security Monitor activity log', 'nsol-security-monitor' ),
			'callback'               => array( $this, 'export' ),
		);
		return $exporters;
	}

	/**
	 * @param array<string, mixed> $erasers Erasers.
	 * @return array<string, mixed>
	 */
	public function add_eraser( $erasers ): array {
		$erasers              = is_array( $erasers ) ? $erasers : array();
		$erasers[ self::KEY ] = array(
			'eraser_friendly_name' => __( 'NSOL Security Monitor activity log', 'nsol-security-monitor' ),
			'callback'             => array( $this, 'erase' ),
		);
		return $erasers;
	}

	/**
	 * @return array{data: list<array<string, mixed>>, done: bool}
	 */
	public function export( string $email, int $page = 1 ): array {
		$user = get_user_by( 'email', $email );
		if ( ! $user ) {
			return array(
				'data' => array(),
				'done' => true,
			);
		}
		$page   = max( 1, $page );
		$rows   = $this->events->for_subject( (int) $user->ID, self::PAGE, ( $page - 1 ) * self::PAGE );
		$labels = EventTypes::labels();
		$data   = array();
		foreach ( $rows as $e ) {
			$items = array(
				array(
					'name'  => __( 'Time (UTC)', 'nsol-security-monitor' ),
					'value' => (string) $e['created_at'],
				),
				array(
					'name'  => __( 'Event', 'nsol-security-monitor' ),
					'value' => $labels[ $e['type'] ] ?? (string) $e['type'],
				),
				array(
					'name'  => __( 'Description', 'nsol-security-monitor' ),
					'value' => (string) $e['message'],
				),
				array(
					'name'  => __( 'Result', 'nsol-security-monitor' ),
					'value' => (string) $e['result'],
				),
			);
			if ( '' !== $e['ip'] ) {
				$items[] = array(
					'name'  => __( 'IP address', 'nsol-security-monitor' ),
					'value' => (string) $e['ip'],
				);
			}
			if ( '' !== $e['user_agent'] ) {
				$items[] = array(
					'name'  => __( 'Browser (user agent)', 'nsol-security-monitor' ),
					'value' => (string) $e['user_agent'],
				);
			}
			$data[] = array(
				'group_id'          => 'nsolsm-activity',
				'group_label'       => __( 'Security activity log', 'nsol-security-monitor' ),
				'group_description' => __( 'Security events recorded by NSOL Security Monitor that you caused or that concern your account, such as logins and account changes.', 'nsol-security-monitor' ),
				'item_id'           => 'nsolsm-event-' . (int) $e['id'],
				'data'              => $items,
			);
		}
		return array(
			'data' => $data,
			'done' => count( $rows ) < self::PAGE,
		);
	}

	/**
	 * @return array{items_removed: bool, items_retained: bool, messages: list<string>, done: bool}
	 */
	public function erase( string $email, int $page = 1 ): array {
		$user = get_user_by( 'email', $email );
		if ( ! $user ) {
			return array(
				'items_removed'  => false,
				'items_retained' => false,
				'messages'       => array(),
				'done'           => true,
			);
		}
		// Rows stay in place (they are anonymized, not deleted), so always read
		// from the next unprocessed offset of this request.
		$page    = max( 1, $page );
		$rows    = $this->events->for_subject( (int) $user->ID, self::PAGE, ( $page - 1 ) * self::PAGE );
		$changed = 0;
		$needles = self::needles( $user );
		foreach ( $rows as $e ) {
			$message = self::scrub( (string) $e['message'], $needles );
			$meta    = self::scrub_meta( is_array( $e['meta'] ) ? $e['meta'] : array(), $needles );
			if ( $message === $e['message'] && '' === $e['ip'] && '' === $e['user_agent'] && $meta === $e['meta'] ) {
				continue;
			}
			if ( $this->events->anonymize( (int) $e['id'], $message, $meta ? (string) wp_json_encode( $meta ) : null ) ) {
				++$changed;
			}
		}
		$done = count( $rows ) < self::PAGE;
		if ( $done && 1 === $page && 0 === $changed && ! $rows ) {
			return array(
				'items_removed'  => false,
				'items_retained' => false,
				'messages'       => array(),
				'done'           => true,
			);
		}
		if ( $done ) {
			$this->logger->log(
				EventTypes::PRIVACY_ERASED,
				array(
					'severity'    => EventTypes::SEVERITY_INFO,
					// Not linked as a "user" object: this record is about the request (made by an administrator), not the person.
					'object_type' => 'privacy_request',
					'object_id'   => (string) $user->ID,
					'message'     => __( 'Personal data was removed from the activity log for a privacy erasure request.', 'nsol-security-monitor' ),
					'meta'        => array( 'pages' => $page ),
				)
			);
		}
		return array(
			'items_removed'  => $changed > 0,
			'items_retained' => (bool) $rows,
			'messages'       => $rows && $done ? array( __( 'NSOL Security Monitor removed IP addresses, browser details, the name, username and email address from this person\'s security events. The anonymized events are kept as a security record until the activity log retention period ends.', 'nsol-security-monitor' ) ) : array(),
			'done'           => $done,
		);
	}

	/**
	 * @return list<string> Values to remove, longest first.
	 */
	private static function needles( \WP_User $user ): array {
		$values = array_filter(
			array_unique(
				array(
					(string) $user->user_email,
					(string) $user->user_login,
					(string) $user->display_name,
					(string) $user->user_nicename,
				)
			),
			static fn( $v ) => strlen( $v ) >= 3
		);
		usort( $values, static fn( $a, $b ) => strlen( $b ) <=> strlen( $a ) );
		return $values;
	}

	/**
	 * @param list<string> $needles Values to remove.
	 */
	public static function scrub( string $text, array $needles ): string {
		foreach ( $needles as $n ) {
			$text = str_ireplace( $n, '[removed]', $text );
		}
		return $text;
	}

	/**
	 * @param array<string, mixed> $meta    Meta.
	 * @param list<string>         $needles Values to remove.
	 * @return array<string, mixed>
	 */
	public static function scrub_meta( array $meta, array $needles ): array {
		foreach ( $meta as $key => $value ) {
			if ( in_array( (string) $key, self::PERSONAL_META, true ) ) {
				unset( $meta[ $key ] );
			} elseif ( is_array( $value ) ) {
				$meta[ $key ] = self::scrub_meta( $value, $needles );
			} elseif ( is_string( $value ) ) {
				$meta[ $key ] = self::scrub( $value, $needles );
			}
		}
		return $meta;
	}

	public function policy_text(): void {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}
		$text = '<p class="privacy-policy-tutorial">' . esc_html__( 'Suggested text. Adjust it to the settings you use under NSOL Security Monitor > Settings > Activity log.', 'nsol-security-monitor' ) . '</p>'
			. '<p><strong class="privacy-policy-tutorial">' . esc_html__( 'Suggested text:', 'nsol-security-monitor' ) . ' </strong>'
			. esc_html__( 'To protect this website against attacks, we record security-relevant activity such as logins, failed logins, password resets and changes to user accounts, plugins and settings. These records contain the time, the account involved, the IP address and the browser identification (user agent). Usernames typed into the login form that do not exist are stored only as a short non-reversible fingerprint. Passwords are never recorded. Records are deleted automatically after a fixed period. They are stored on this website\'s own server and are not shared with third parties.', 'nsol-security-monitor' )
			. '</p>';
		wp_add_privacy_policy_content( 'NSOL Security Monitor', wp_kses_post( $text ) );
	}
}
