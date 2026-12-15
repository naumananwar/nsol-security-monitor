<?php
/**
 * Runs the hardening checklist, keeps the latest results, and raises an
 * alert when a check gets worse (for example somebody turns the file editor
 * back on or a backup file appears in the web root).
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Hardening;

use NsolSecurityMonitor\Setup\SetupState;

use NsolSecurityMonitor\Core\Plugin;
use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class HardeningManager {

	public const RESULTS_OPTION = 'nsolsm_hardening_results';

	public const POLICIES = array( 'disable_file_editor', 'security_headers', 'hsts', 'hide_generator', 'restrict_rest_users', 'block_author_scans' );

	private ?Checks $checks_instance = null;

	private ?ServerRules $rules_instance = null;

	public function __construct(
		private \Closure $checks_factory,
		private \Closure $rules_factory,
		private Policies $policies,
		private Settings $settings,
		private EventLogger $logger
	) {}

	public function register(): void {
		$this->policies->register();
		add_action( Plugin::CRON_DAILY, array( $this, 'daily' ) );
	}

	public function daily(): void {
		// The daily check requests pages of this site; only after setup.
		if ( ! SetupState::automatic_allowed() ) {
			return;
		}
		$this->run( true );
	}

	/**
	 * Run all checks, store the results and log regressions.
	 *
	 * @return array{checked_at: int, results: list<array<string, mixed>>, regressions: list<string>}
	 */
	public function run( bool $network = true ): array {
		$previous = $this->latest();
		$results  = $this->checks()->run( $network );
		$before   = array();
		foreach ( $previous['results'] as $r ) {
			$before[ (string) $r['id'] ] = (string) $r['status'];
		}
		$regressions = array();
		foreach ( $results as $r ) {
			$old = $before[ $r['id'] ] ?? null;
			if ( null !== $old && in_array( $old, array( Checks::PASS, Checks::INFO ), true ) && in_array( $r['status'], array( Checks::WARNING, Checks::FAIL ), true ) ) {
				$regressions[] = (string) $r['id'];
				$this->logger->log(
					EventTypes::HARDENING_REGRESSED,
					array(
						'severity'    => (int) $r['severity'],
						'result'      => 'info',
						'user_id'     => 0,
						'object_type' => 'hardening',
						'object_id'   => (string) $r['id'],
						/* translators: 1: check title, 2: finding. */
						'message'     => sprintf( __( '%1$s: %2$s', 'nsol-security-monitor' ), $r['title'], $r['summary'] ),
						'meta'        => array(
							'from' => $old,
							'to'   => $r['status'],
						),
					)
				);
			}
		}
		// Keep results of network checks when this run skipped them.
		if ( ! $network ) {
			$ids = array_column( $results, 'id' );
			foreach ( $previous['results'] as $r ) {
				if ( ! in_array( $r['id'], $ids, true ) ) {
					$results[] = $r;
				}
			}
		}
		$data = array(
			'checked_at'  => time(),
			'results'     => $results,
			'regressions' => $regressions,
		);
		update_site_option( self::RESULTS_OPTION, $data );
		return $data;
	}

	/**
	 * @return array{checked_at: int, results: list<array<string, mixed>>, regressions: list<string>}
	 */
	public function latest(): array {
		$v = get_site_option( self::RESULTS_OPTION, array() );
		$v = is_array( $v ) ? $v : array();
		return array(
			'checked_at'  => (int) ( $v['checked_at'] ?? 0 ),
			'results'     => isset( $v['results'] ) && is_array( $v['results'] ) ? array_values( $v['results'] ) : array(),
			'regressions' => isset( $v['regressions'] ) && is_array( $v['regressions'] ) ? $v['regressions'] : array(),
		);
	}

	/**
	 * @param list<array<string, mixed>> $results Results.
	 * @return array<string, int> Count per status.
	 */
	public static function counts( array $results ): array {
		$out = array_fill_keys( array( Checks::FAIL, Checks::WARNING, Checks::INFO, Checks::PASS, Checks::UNKNOWN ), 0 );
		foreach ( $results as $r ) {
			$s = (string) ( $r['status'] ?? '' );
			if ( isset( $out[ $s ] ) ) {
				++$out[ $s ];
			}
		}
		return $out;
	}

	/**
	 * Turn an opt-in policy on or off. Policies are settings, so the change
	 * is recorded in the activity log like every settings change.
	 */
	public function set_policy( string $policy, bool $enabled ): bool|\WP_Error {
		if ( ! in_array( $policy, self::POLICIES, true ) ) {
			return new \WP_Error( 'nsolsm_unknown_policy', __( 'Unknown hardening measure.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		$res = $this->settings->update( 'hardening', array( $policy => $enabled ) );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		return true;
	}

	/**
	 * @return array{applied: bool, health: array<string, mixed>, message: string}|\WP_Error
	 */
	public function apply_rule( string $rule, int $user_id ): array|\WP_Error {
		$res = $this->rules()->apply( $rule, $user_id );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		$this->logger->log(
			$res['applied'] ? EventTypes::HARDENING_APPLIED : EventTypes::HARDENING_REVERTED,
			array(
				'severity'    => $res['applied'] ? EventTypes::SEVERITY_INFO : EventTypes::SEVERITY_WARNING,
				'result'      => $res['applied'] ? 'success' : 'failure',
				'object_type' => 'hardening',
				'object_id'   => $rule,
				'message'     => $res['applied']
					/* translators: %s: rule name. */
					? sprintf( __( 'Server rule added: %s.', 'nsol-security-monitor' ), self::rule_label( $rule ) )
					/* translators: %s: rule name. */
					: sprintf( __( 'Server rule %s was undone automatically because the site returned errors.', 'nsol-security-monitor' ), self::rule_label( $rule ) ),
				'meta'        => array( 'health' => $res['health']['checks'] ?? array() ),
			)
		);
		return $res;
	}

	public function revert_rule( string $rule ): bool|\WP_Error {
		$res = $this->rules()->revert( $rule );
		if ( true === $res ) {
			$this->logger->log(
				EventTypes::HARDENING_REVERTED,
				array(
					'severity'    => EventTypes::SEVERITY_WARNING,
					'object_type' => 'hardening',
					'object_id'   => $rule,
					/* translators: %s: rule name. */
					'message'     => sprintf( __( 'Server rule removed: %s.', 'nsol-security-monitor' ), self::rule_label( $rule ) ),
				)
			);
		}
		return $res;
	}

	public static function policy_label( string $policy ): string {
		return array(
			'disable_file_editor' => __( 'Turn off the plugin and theme file editor', 'nsol-security-monitor' ),
			'security_headers'    => __( 'Send basic security headers', 'nsol-security-monitor' ),
			'hsts'                => __( 'Send Strict Transport Security (HSTS)', 'nsol-security-monitor' ),
			'hide_generator'      => __( 'Remove the WordPress version tag', 'nsol-security-monitor' ),
			'restrict_rest_users' => __( 'Hide the REST API user list from visitors', 'nsol-security-monitor' ),
			'block_author_scans'  => __( 'Block username discovery through ?author=N', 'nsol-security-monitor' ),
		)[ $policy ] ?? $policy;
	}

	public static function rule_label( string $rule ): string {
		return array(
			ServerRules::UPLOADS_PHP => __( 'Refuse PHP files in the uploads folder', 'nsol-security-monitor' ),
			ServerRules::NO_INDEXES  => __( 'Turn off folder listings', 'nsol-security-monitor' ),
		)[ $rule ] ?? $rule;
	}
	/**
	 * Built on first use, so ordinary page loads do not load its code.
	 */
	private function checks(): Checks {
		return $this->checks_instance ??= ( $this->checks_factory )();
	}

	/**
	 * Built on first use, so ordinary page loads do not load its code.
	 */
	private function rules(): ServerRules {
		return $this->rules_instance ??= ( $this->rules_factory )();
	}
}
