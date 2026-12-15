<?php
/**
 * Forwards licence actions from administrators to add-on licence providers.
 *
 * Core makes no licence requests of its own and keeps no keys: keys are
 * passed straight to the add-on's provider and are never logged, stored or
 * returned here. Nothing in core reads licence state to enable or disable
 * protection.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Licensing;

use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Extensions\AddonRegistry;

defined( 'ABSPATH' ) || exit;

final class LicenseManager {

	public function __construct( private AddonRegistry $registry, private EventLogger $logger ) {}

	/**
	 * Add-ons with their cached licence state.
	 *
	 * @return list<array<string, mixed>>
	 */
	public function overview(): array {
		$out = array();
		foreach ( $this->registry->describe() as $addon ) {
			$provider         = $this->registry->license( $addon['id'] );
			$addon['license'] = null;
			if ( $provider ) {
				try {
					$addon['license']     = $provider->status()->to_array();
					$addon['account_url'] = self::safe_url( $provider->account_url() );
				} catch ( \Throwable $e ) {
					$addon['license'] = ( new LicenseStatus( LicenseStatus::UNKNOWN, '', null, null, null, '', __( 'The add-on could not report its licence state.', 'nsol-security-monitor' ) ) )->to_array();
				}
			}
			$out[] = $addon;
		}
		return $out;
	}

	/**
	 * @param string $action activate | deactivate | refresh.
	 * @return array<string, mixed>|\WP_Error Updated licence state.
	 */
	public function act( string $addon_id, string $action, string $key = '' ) {
		$provider = $this->registry->license( $addon_id );
		if ( ! $provider ) {
			return new \WP_Error( 'nsolsm_no_license_provider', __( 'This add-on does not use a licence, or it is not active.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		if ( 'activate' === $action ) {
			$key = trim( $key );
			if ( '' === $key || strlen( $key ) > 200 || preg_match( '/[\x00-\x1F\x7F]/', $key ) ) {
				return new \WP_Error( 'nsolsm_bad_key', __( 'Enter the licence key exactly as shown in your account.', 'nsol-security-monitor' ), array( 'status' => 400 ) );
			}
		}
		try {
			$result = match ( $action ) {
				'activate'   => $provider->activate( $key ),
				'deactivate' => $provider->deactivate(),
				default      => $provider->refresh(),
			};
		} catch ( \Throwable $e ) {
			$result = new \WP_Error( 'nsolsm_license_failed', __( 'The add-on reported an error. Its licence state was not changed.', 'nsol-security-monitor' ), array( 'status' => 502 ) );
		}
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		if ( ! $result instanceof LicenseStatus ) {
			return new \WP_Error( 'nsolsm_license_failed', __( 'The add-on returned an unexpected answer.', 'nsol-security-monitor' ), array( 'status' => 502 ) );
		}
		$state = $result->to_array();
		if ( 'refresh' !== $action ) {
			$this->logger->log(
				EventTypes::LICENSE_CHANGED,
				array(
					'severity'    => EventTypes::SEVERITY_INFO,
					'object_type' => 'addon',
					'object_id'   => $addon_id,
					/* translators: 1: add-on id, 2: action, 3: resulting state. */
					'message'     => sprintf( __( 'Licence %2$s for %1$s: %3$s.', 'nsol-security-monitor' ), $addon_id, $action, $state['state'] ),
					'meta'        => array(
						'action' => $action,
						'state'  => $state['state'],
					),
				)
			);
		}
		return $state;
	}

	private static function safe_url( string $url ): string {
		return str_starts_with( $url, 'https://' ) && wp_http_validate_url( $url ) ? esc_url_raw( $url ) : '';
	}
}
