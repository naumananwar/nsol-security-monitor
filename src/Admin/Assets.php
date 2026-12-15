<?php
/**
 * Enqueues the admin app only on NSOL Security Monitor screens.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Admin;

use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Core\Branding;
use NsolSecurityMonitor\Core\Capabilities;

defined( 'ABSPATH' ) || exit;

final class Assets {

	public function register(): void {
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue' ) );
		add_filter( 'admin_body_class', array( $this, 'body_class' ) );
	}

	private static function is_nsolsm_screen(): bool {
		$page = isset( $_GET['page'] ) && is_string( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only screen detection.
		$base = Branding::get( 'menu_slug' );
		return $page === $base || str_starts_with( $page, $base . '-' );
	}

	public function body_class( string $classes ): string {
		return self::is_nsolsm_screen() ? $classes . ' nsolsm-screen' : $classes;
	}

	public function enqueue(): void {
		if ( ! self::is_nsolsm_screen() ) {
			return;
		}
		$asset_file = NSOLSM_DIR . 'assets/build/index.asset.php';
		if ( ! is_file( $asset_file ) ) {
			add_action(
				'admin_notices',
				static function () {
					echo '<div class="notice notice-error"><p>' . esc_html__( 'NSOL Security Monitor admin assets are missing. Reinstall the plugin, or run "npm run build" in a development checkout.', 'nsol-security-monitor' ) . '</p></div>';
				}
			);
			return;
		}
		$asset = require $asset_file;

		wp_enqueue_script( 'nsolsm-admin', NSOLSM_URL . 'assets/build/index.js', $asset['dependencies'], $asset['version'], true );
		wp_set_script_translations( 'nsolsm-admin', 'nsol-security-monitor', NSOLSM_DIR . 'languages' );

		if ( is_file( NSOLSM_DIR . 'assets/build/index.css' ) ) {
			wp_enqueue_style( 'nsolsm-admin', NSOLSM_URL . 'assets/build/index.css', array( 'wp-components' ), $asset['version'] );
		}

		$network = Capabilities::is_network_mode();
		$routes  = array();
		foreach ( Menu::routes() as $route => $def ) {
			if ( current_user_can( $def['capability'] ) ) {
				$base_url         = 'admin.php?page=' . Menu::page_slug( $route );
				$routes[ $route ] = array(
					'title' => $def['title'],
					'url'   => $network ? network_admin_url( $base_url ) : admin_url( $base_url ),
				);
			}
		}

		$user = wp_get_current_user();
		wp_add_inline_script(
			'nsolsm-admin',
			'window.nsolsmConfig = ' . wp_json_encode(
				array(
					'restNamespace' => Router::NAMESPACE,
					'version'       => NSOLSM_VERSION,
					'branding'      => Branding::all(),
					'routes'        => $routes,
					'network'       => $network,
					'caps'          => array(
						'view'       => current_user_can( Capabilities::VIEW ),
						'manage'     => current_user_can( Capabilities::MANAGE ),
						'quarantine' => current_user_can( Capabilities::QUARANTINE ),
						'export'     => current_user_can( Capabilities::EXPORT ),
					),
					'user'          => array(
						'id'   => $user->ID,
						'name' => $user->display_name,
					),
					'timezone'      => wp_timezone_string(),
					'reports'       => current_user_can( Capabilities::EXPORT ) ? array(
						'url'    => admin_url( 'admin-post.php' ),
						'action' => \NsolSecurityMonitor\Reports\ReportHandler::ACTION,
						'nonce'  => wp_create_nonce( \NsolSecurityMonitor\Reports\ReportHandler::ACTION ),
					) : null,
					'locale'        => get_user_locale(),
				)
			) . ';',
			'before'
		);

		/**
		 * Fires after the NSOL Security Monitor admin app is enqueued. Add-ons enqueue their
		 * screen scripts here with "nsolsm-admin" as a dependency.
		 *
		 * @param string $route Current NSOL Security Monitor route.
		 */
		do_action( 'nsolsm_admin_enqueue', self::current_route() );
	}

	/**
	 * Route name of the current NSOL Security Monitor screen.
	 */
	public static function current_route(): string {
		$page = isset( $_GET['page'] ) && is_string( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only screen detection.
		$base = Branding::get( 'menu_slug' );
		return $page === $base ? 'dashboard' : (string) preg_replace( '/^' . preg_quote( $base . '-', '/' ) . '/', '', $page );
	}
}
