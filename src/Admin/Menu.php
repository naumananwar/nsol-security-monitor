<?php
/**
 * Admin menu. Each submenu renders the same React root with a route name, so
 * WordPress' native menu highlighting keeps working.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Admin;

use NsolSecurityMonitor\Core\Branding;
use NsolSecurityMonitor\Core\Capabilities;

defined( 'ABSPATH' ) || exit;

final class Menu {

	/** @var array<string, string> page hook suffix => route */
	private array $hooks = array();

	public function register(): void {
		add_action( Capabilities::is_network_mode() ? 'network_admin_menu' : 'admin_menu', array( $this, 'add_pages' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( NSOLSM_FILE ), array( $this, 'action_links' ) );
		add_filter( 'network_admin_plugin_action_links_' . plugin_basename( NSOLSM_FILE ), array( $this, 'action_links' ) );
	}

	/**
	 * Routes rendered by the admin app.
	 *
	 * @return array<string, array{title: string, capability: string}>
	 */
	public static function routes(): array {
		$routes = array(
			'dashboard'       => array(
				'title'      => __( 'Dashboard', 'nsol-security-monitor' ),
				'capability' => Capabilities::VIEW,
			),
			'scans'           => array(
				'title'      => __( 'Scans', 'nsol-security-monitor' ),
				'capability' => Capabilities::VIEW,
			),
			'findings'        => array(
				'title'      => __( 'Findings', 'nsol-security-monitor' ),
				'capability' => Capabilities::VIEW,
			),
			'integrity'       => array(
				'title'      => __( 'File Integrity', 'nsol-security-monitor' ),
				'capability' => Capabilities::VIEW,
			),
			'login'           => array(
				'title'      => __( 'Login Security', 'nsol-security-monitor' ),
				'capability' => Capabilities::VIEW,
			),
			'vulnerabilities' => array(
				'title'      => __( 'Vulnerabilities', 'nsol-security-monitor' ),
				'capability' => Capabilities::VIEW,
			),
			'quarantine'      => array(
				'title'      => __( 'Quarantine', 'nsol-security-monitor' ),
				'capability' => Capabilities::VIEW,
			),
			'activity'        => array(
				'title'      => __( 'Activity Log', 'nsol-security-monitor' ),
				'capability' => Capabilities::VIEW,
			),
			'reports'         => array(
				'title'      => __( 'Reports', 'nsol-security-monitor' ),
				'capability' => Capabilities::EXPORT,
			),
			'notifications'   => array(
				'title'      => __( 'Notifications', 'nsol-security-monitor' ),
				'capability' => Capabilities::VIEW,
			),
			'hardening'       => array(
				'title'      => __( 'Hardening', 'nsol-security-monitor' ),
				'capability' => Capabilities::VIEW,
			),
			'settings'        => array(
				'title'      => __( 'Settings', 'nsol-security-monitor' ),
				'capability' => Capabilities::MANAGE,
			),
			'system'          => array(
				'title'      => __( 'Diagnostics', 'nsol-security-monitor' ),
				'capability' => Capabilities::MANAGE,
			),
		);
		/**
		 * Filters admin routes. Modules add screens here and in the JS app.
		 *
		 * @param array<string, array{title: string, capability: string}> $routes Routes.
		 */
		return (array) apply_filters( 'nsolsm_admin_routes', $routes );
	}

	public static function page_slug( string $route ): string {
		$base = Branding::get( 'menu_slug' );
		return 'dashboard' === $route ? $base : $base . '-' . $route;
	}

	public function add_pages(): void {
		$base = Branding::get( 'menu_slug' );
		/**
		 * Filters the number shown next to the menu item (unread alerts).
		 *
		 * @param int $count Count.
		 */
		$badge = current_user_can( Capabilities::VIEW ) ? (int) apply_filters( 'nsolsm_menu_badge', 0 ) : 0;
		$title = Branding::get( 'short_name' );
		if ( $badge > 0 ) {
			$title .= sprintf( ' <span class="awaiting-mod count-%1$d"><span class="pending-count" aria-hidden="true">%1$d</span><span class="screen-reader-text">%2$s</span></span>', $badge, esc_html( sprintf( /* translators: %d: number of alerts. */ _n( '%d unread alert', '%d unread alerts', $badge, 'nsol-security-monitor' ), $badge ) ) );
		}
		$hook                          = add_menu_page(
			Branding::get( 'name' ),
			$title,
			Capabilities::VIEW,
			$base,
			array( $this, 'render' ),
			self::icon(),
			80
		);
		$this->hooks[ (string) $hook ] = 'dashboard';

		foreach ( self::routes() as $route => $def ) {
			$hook = add_submenu_page(
				$base,
				$def['title'] . ' - ' . Branding::get( 'name' ),
				$def['title'],
				$def['capability'],
				self::page_slug( $route ),
				array( $this, 'render' )
			);
			if ( $hook ) {
				$this->hooks[ $hook ] = $route;
			}
		}
	}

	/**
	 * @return array<string, string>
	 */
	public function hooks(): array {
		return $this->hooks;
	}

	public function render(): void {
		$screen = get_current_screen();
		$route  = $screen && isset( $this->hooks[ $screen->id ] ) ? $this->hooks[ $screen->id ] : 'dashboard';
		// Network screens carry a "-network" suffix.
		if ( $screen && ! isset( $this->hooks[ $screen->id ] ) && isset( $this->hooks[ preg_replace( '/-network$/', '', $screen->id ) ] ) ) {
			$route = $this->hooks[ preg_replace( '/-network$/', '', $screen->id ) ];
		}
		printf(
			'<div class="wrap nsolsm-wrap"><h1 class="screen-reader-text">%1$s</h1><div id="nsolsm-root" data-route="%2$s"><noscript>%3$s</noscript><div class="nsolsm-boot">%4$s</div></div></div>',
			esc_html( Branding::get( 'name' ) ),
			esc_attr( $route ),
			esc_html__( 'NSOL Security Monitor needs JavaScript enabled to display its dashboard.', 'nsol-security-monitor' ),
			esc_html__( 'Loading…', 'nsol-security-monitor' )
		);
	}

	/**
	 * @param string[] $links Links.
	 * @return string[]
	 */
	public function action_links( array $links ): array {
		$url = Capabilities::is_network_mode() ? network_admin_url( 'admin.php?page=' . Branding::get( 'menu_slug' ) ) : admin_url( 'admin.php?page=' . Branding::get( 'menu_slug' ) );
		array_unshift( $links, sprintf( '<a href="%s">%s</a>', esc_url( $url ), esc_html__( 'Dashboard', 'nsol-security-monitor' ) ) );
		return $links;
	}

	private static function icon(): string {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><path fill="black" d="M10 1.5 3 4.3v5.2c0 4.3 2.9 8 7 9 4.1-1 7-4.7 7-9V4.3L10 1.5Zm0 2.1 5 2v3.9c0 3.2-2.1 6-5 6.9V3.6Z"/></svg>';
		return 'data:image/svg+xml;base64,' . base64_encode( $svg ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Standard data URI for a menu icon.
	}
}
