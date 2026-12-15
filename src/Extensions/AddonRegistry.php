<?php
/**
 * Registry for separately distributed add-ons (Pro, Agency, integrations).
 *
 * The free plugin is complete on its own: it contains no locked features,
 * no trial timers and no licence checks (WordPress.org guideline 5). Add-ons
 * register on the `nsolsm_register_addons` action:
 *
 *     add_action( 'nsolsm_register_addons', function ( $registry ) {
 *         $registry->add( array(
 *             'id'           => 'nsolsm-pro',
 *             'name'         => 'NSOL Security Monitor Pro',
 *             'version'      => '1.0.0',
 *             'edition'      => 'pro',
 *             'requires_api' => 1,
 *             'features'     => array( 'reports.white_label' ),
 *             'license'      => new My_License_Provider(),
 *             'boot'         => function ( $container ) { ... },
 *         ) );
 *     } );
 *
 * An add-on whose required API version is newer than this plugin's is
 * recorded as incompatible and its boot callback is not run, so a version
 * mismatch cannot break the site or the security features.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Extensions;

use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Licensing\LicenseProvider;

defined( 'ABSPATH' ) || exit;

final class AddonRegistry {

	/**
	 * Extension API version. Increase when a documented hook, filter or
	 * interface changes incompatibly.
	 */
	public const API_VERSION = 1;

	private const EDITION_RANK = array(
		'pro'    => 2,
		'agency' => 3,
	);

	/** @var array<string, array{id: string, name: string, version: string, edition: string, requires_api: int, features: list<string>, license: ?LicenseProvider, boot: ?callable, status: string, error: string}> */
	private array $addons = array();

	private bool $booted = false;

	/**
	 * Registers an add-on. Invalid definitions are recorded with an error so
	 * the administrator can see why an add-on did not load.
	 *
	 * @param array<string, mixed> $def Add-on definition (see class docblock).
	 */
	public function add( array $def ): bool {
		$id = isset( $def['id'] ) && is_string( $def['id'] ) ? sanitize_key( $def['id'] ) : '';
		if ( '' === $id || isset( $this->addons[ $id ] ) ) {
			return false;
		}
		$features = array();
		foreach ( (array) ( $def['features'] ?? array() ) as $f ) {
			if ( is_string( $f ) && preg_match( '/^[a-z0-9_.-]{1,64}$/', $f ) ) {
				$features[] = $f;
			}
		}
		$requires = isset( $def['requires_api'] ) ? (int) $def['requires_api'] : 1;
		$license  = $def['license'] ?? null;
		$boot     = $def['boot'] ?? null;
		$status   = 'active';
		$error    = '';
		if ( $requires > self::API_VERSION ) {
			$status = 'incompatible';
			/* translators: 1: required extension API version, 2: available version. */
			$error = sprintf( __( 'Needs a newer NSOL Security Monitor (extension API %1$d, this version provides %2$d). Update NSOL Security Monitor.', 'nsol-security-monitor' ), $requires, self::API_VERSION );
		} elseif ( null !== $license && ! $license instanceof LicenseProvider ) {
			$status  = 'invalid';
			$error   = __( 'The add-on supplied an invalid licence provider.', 'nsol-security-monitor' );
			$license = null;
		}
		$this->addons[ $id ] = array(
			'id'           => $id,
			'name'         => mb_substr( sanitize_text_field( (string) ( $def['name'] ?? $id ) ), 0, 80 ),
			'version'      => mb_substr( sanitize_text_field( (string) ( $def['version'] ?? '' ) ), 0, 20 ),
			'edition'      => sanitize_key( (string) ( $def['edition'] ?? '' ) ),
			'requires_api' => $requires,
			'features'     => 'active' === $status ? array_values( array_unique( $features ) ) : array(),
			'license'      => 'active' === $status ? $license : null,
			'boot'         => is_callable( $boot ) ? $boot : null,
			'status'       => $status,
			'error'        => $error,
		);
		return 'active' === $status;
	}

	/**
	 * Collects registrations and boots compatible add-ons. A failing add-on
	 * is isolated: its exception is recorded and the others still load.
	 */
	public function boot( Container $container ): void {
		if ( $this->booted ) {
			return;
		}
		$this->booted = true;
		/**
		 * Fires when add-ons should register themselves.
		 *
		 * @param AddonRegistry $registry Registry.
		 */
		do_action( 'nsolsm_register_addons', $this );
		foreach ( $this->addons as $id => $addon ) {
			if ( 'active' !== $addon['status'] || null === $addon['boot'] ) {
				continue;
			}
			try {
				( $addon['boot'] )( $container );
			} catch ( \Throwable $e ) {
				$this->addons[ $id ]['status']   = 'failed';
				$this->addons[ $id ]['features'] = array();
				$this->addons[ $id ]['license']  = null;
				$this->addons[ $id ]['error']    = __( 'The add-on failed to start. Check the PHP error log; NSOL Security Monitor keeps running without it.', 'nsol-security-monitor' );
			}
		}
	}

	/**
	 * @return list<string> Features provided by active add-ons.
	 */
	public function features(): array {
		$out = array();
		foreach ( $this->addons as $addon ) {
			if ( 'active' === $addon['status'] ) {
				$out = array_merge( $out, $addon['features'] );
			}
		}
		return array_values( array_unique( $out ) );
	}

	/**
	 * Highest edition provided by an active add-on, or "free".
	 */
	public function edition(): string {
		$best = 'free';
		$rank = 0;
		foreach ( $this->addons as $addon ) {
			$r = self::EDITION_RANK[ $addon['edition'] ] ?? 0;
			if ( 'active' === $addon['status'] && $r > $rank ) {
				$best = $addon['edition'];
				$rank = $r;
			}
		}
		return $best;
	}

	public function license( string $id ): ?LicenseProvider {
		return $this->addons[ $id ]['license'] ?? null;
	}

	/**
	 * Public description of registered add-ons (no callables, no keys).
	 *
	 * @return list<array{id: string, name: string, version: string, edition: string, requires_api: int, features: list<string>, status: string, error: string, has_license: bool}>
	 */
	public function describe(): array {
		$out = array();
		foreach ( $this->addons as $addon ) {
			$out[] = array(
				'id'           => $addon['id'],
				'name'         => $addon['name'],
				'version'      => $addon['version'],
				'edition'      => $addon['edition'],
				'requires_api' => $addon['requires_api'],
				'features'     => $addon['features'],
				'status'       => $addon['status'],
				'error'        => $addon['error'],
				'has_license'  => null !== $addon['license'],
			);
		}
		return $out;
	}
}
