<?php
/**
 * Contract an add-on implements to connect to its licensing platform.
 *
 * NSOL Security Monitor core ships no licence server, no licence keys and no remote
 * licence calls. An add-on (for example a future Pro plugin) supplies an
 * implementation; core only shows its state and forwards activation
 * requests from administrators. Security features never depend on it.
 *
 * Implementations must:
 * - store keys encrypted or outside the database, never log them;
 * - talk only to their own HTTPS endpoint, with a short timeout;
 * - cache status and never call the server on ordinary page loads;
 * - keep protective features running when a licence lapses (a lapsed
 *   licence may stop updates or support, never protection).
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Licensing;

defined( 'ABSPATH' ) || exit;

interface LicenseProvider {

	/**
	 * Cached licence state. Must not make a remote request.
	 */
	public function status(): LicenseStatus;

	/**
	 * Activates this site with the given key.
	 *
	 * @param string $key Licence key entered by an administrator.
	 * @return LicenseStatus|\WP_Error
	 */
	public function activate( string $key );

	/**
	 * Releases this site's activation and forgets the key.
	 *
	 * @return LicenseStatus|\WP_Error
	 */
	public function deactivate();

	/**
	 * Re-checks the licence with the provider's server (on request only).
	 *
	 * @return LicenseStatus|\WP_Error
	 */
	public function refresh();

	/**
	 * HTTPS address of the account page where the user manages the licence,
	 * or an empty string.
	 */
	public function account_url(): string;
}
