<?php
/**
 * Plugin Name:       NSOL Security Monitor
 * Plugin URI:        https://wordpress.org/plugins/nsol-security-monitor/
 * Description:       Malware scanning, WordPress core and plugin verification, file integrity monitoring, login protection with two-factor authentication and a security activity log, with evidence for every finding.
 * Version:           1.0.0
 * Requires at least: 6.6
 * Requires PHP:      8.1
 * Author:            Nauman Anwar
 * Author URI:        https://profiles.wordpress.org/naumananwar/
 * License:           GPL v2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       nsol-security-monitor
 * Domain Path:       /languages
 * Network:           true
 *
 * This file must stay parseable on old PHP versions so that a site running an
 * unsupported PHP version gets a clear admin notice instead of a fatal error.
 * Do not use PHP 7+ syntax in this file.
 *
 * @package NsolSecurityMonitor
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'NSOLSM_VERSION', '1.0.0' );
define( 'NSOLSM_FILE', __FILE__ );
define( 'NSOLSM_DIR', plugin_dir_path( __FILE__ ) );
define( 'NSOLSM_URL', plugin_dir_url( __FILE__ ) );
define( 'NSOLSM_MIN_PHP', '8.1' );
define( 'NSOLSM_MIN_WP', '6.6' );

if ( version_compare( PHP_VERSION, NSOLSM_MIN_PHP, '<' ) || version_compare( get_bloginfo( 'version' ), NSOLSM_MIN_WP, '<' ) ) {
	add_action( 'admin_notices', 'nsolsm_requirements_notice' );
	add_action( 'network_admin_notices', 'nsolsm_requirements_notice' );
	return;
}

/**
 * Notice shown when the environment does not meet the minimum requirements.
 */
function nsolsm_requirements_notice() {
	if ( ! current_user_can( 'activate_plugins' ) ) {
		return;
	}
	printf(
		'<div class="notice notice-error"><p>%s</p></div>',
		esc_html(
			sprintf(
				/* translators: 1: required PHP version, 2: required WordPress version, 3: current PHP version, 4: current WordPress version. */
				__( 'NSOL Security Monitor requires PHP %1$s+ and WordPress %2$s+. This site runs PHP %3$s and WordPress %4$s, so protection is not active.', 'nsol-security-monitor' ),
				NSOLSM_MIN_PHP,
				NSOLSM_MIN_WP,
				PHP_VERSION,
				get_bloginfo( 'version' )
			)
		)
	);
}

require_once NSOLSM_DIR . 'src/Autoloader.php';
\NsolSecurityMonitor\Autoloader::register( NSOLSM_DIR . 'src/' );

register_activation_hook( __FILE__, array( '\NsolSecurityMonitor\Core\Activator', 'activate' ) );
register_deactivation_hook( __FILE__, array( '\NsolSecurityMonitor\Core\Deactivator', 'deactivate' ) );

// Boot on init (early), so settings labels and messages are translated only
// after WordPress loads translations. Every hook used fires at init or later.
add_action( 'init', array( '\NsolSecurityMonitor\Core\Plugin', 'boot' ), 0 );
