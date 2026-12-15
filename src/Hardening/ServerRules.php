<?php
/**
 * Optional .htaccess rules for Apache and LiteSpeed servers.
 *
 * Rules are written only when an administrator applies them, inside a
 * clearly marked "NSOL Security Monitor" block (WordPress' own insert_with_markers), so
 * the rest of the file is untouched and removal restores it exactly. Before
 * writing, the current file is kept as a backup. Right after writing, the
 * site is requested over loopback; if it now returns server errors (for
 * example because the host does not allow the directive), the change is
 * undone automatically.
 *
 * Nothing is written on Nginx or IIS: those servers ignore .htaccess files,
 * and the Hardening screen shows the equivalent configuration to give to
 * the host instead.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Hardening;

use NsolSecurityMonitor\Core\Paths;

use NsolSecurityMonitor\Quarantine\HealthCheck;

defined( 'ABSPATH' ) || exit;

final class ServerRules {

	public const OPTION = 'nsolsm_hardening_rules';
	public const MARKER = 'NSOL Security Monitor';

	public const UPLOADS_PHP = 'uploads_php';
	public const NO_INDEXES  = 'directory_listing';

	public function __construct( private HealthCheck $health ) {}

	/**
	 * Whether this server reads .htaccess files.
	 */
	public static function supported(): bool {
		global $is_apache;
		if ( ! empty( $is_apache ) ) {
			return true;
		}
		$software = isset( $_SERVER['SERVER_SOFTWARE'] ) ? strtolower( sanitize_text_field( wp_unslash( (string) $_SERVER['SERVER_SOFTWARE'] ) ) ) : '';
		return str_contains( $software, 'apache' ) || str_contains( $software, 'litespeed' );
	}

	/**
	 * @return array<string, array{file: string, lines: list<string>, nginx: string}>
	 */
	public static function definitions(): array {
		$uploads = wp_get_upload_dir();
		// The uploads URL path as configured (not assumed to be /wp-content/uploads/).
		$upath = (string) wp_parse_url( (string) $uploads['baseurl'], PHP_URL_PATH );
		$upath = '/' . trim( '' !== $upath ? $upath : '/uploads', '/' ) . '/';
		return array(
			self::UPLOADS_PHP => array(
				'file'  => trailingslashit( (string) $uploads['basedir'] ) . '.htaccess',
				'lines' => array(
					'# Do not run PHP files in the uploads folder.',
					'<FilesMatch "\.(?i:php[0-9]?|phtml|phar|pht)$">',
					'  <IfModule mod_authz_core.c>',
					'    Require all denied',
					'  </IfModule>',
					'  <IfModule !mod_authz_core.c>',
					'    Order allow,deny',
					'    Deny from all',
					'  </IfModule>',
					'</FilesMatch>',
				),
				'nginx' => 'location ~* ^' . preg_quote( $upath, '#' ) . ".*\\.(php[0-9]?|phtml|phar|pht)$ {\n    deny all;\n}",
			),
			self::NO_INDEXES  => array(
				'file'  => Paths::home_root() . '/.htaccess',
				'lines' => array(
					'# Do not list folder contents.',
					'Options -Indexes',
				),
				'nginx' => 'autoindex off;',
			),
		);
	}

	/**
	 * @return array<string, array<string, mixed>> Applied rules with time and user.
	 */
	public function state(): array {
		$v = get_site_option( self::OPTION, array() );
		return is_array( $v ) ? $v : array();
	}

	public function applied( string $id ): bool {
		$def = self::definitions()[ $id ] ?? null;
		if ( null === $def || ! is_readable( $def['file'] ) ) {
			return false;
		}
		// Not loaded in REST, cron and front-end requests.
		\NsolSecurityMonitor\Core\Paths::admin_include( 'misc.php' );
		return array() !== extract_from_markers( $def['file'], self::MARKER . ' ' . $id );
	}

	/**
	 * @return array{applied: bool, health: array<string, mixed>, message: string}|\WP_Error
	 */
	public function apply( string $id, int $user_id ): array|\WP_Error {
		$def = self::definitions()[ $id ] ?? null;
		if ( null === $def ) {
			return new \WP_Error( 'nsolsm_unknown_rule', __( 'Unknown rule.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		if ( ! self::supported() ) {
			return new \WP_Error( 'nsolsm_unsupported', __( 'This server does not use .htaccess files. Ask your host to add the configuration shown on this screen.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		\NsolSecurityMonitor\Core\Paths::admin_include( 'misc.php' );
		$file   = $def['file'];
		$exists = file_exists( $file );
		if ( ( $exists && ! wp_is_writable( $file ) ) || ( ! $exists && ! wp_is_writable( dirname( $file ) ) ) ) {
			return new \WP_Error( 'nsolsm_not_writable', __( 'The .htaccess file cannot be written. Add the rule yourself or ask your host.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		$before = $this->health->run();
		$backup = $exists ? (string) file_get_contents( $file ) : null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		if ( ! insert_with_markers( $file, self::MARKER . ' ' . $id, $def['lines'] ) ) {
			return new \WP_Error( 'nsolsm_write_failed', __( 'The .htaccess file could not be updated.', 'nsol-security-monitor' ), array( 'status' => 500 ) );
		}
		$after = $this->health->run();
		if ( HealthCheck::BROKEN === $after['result'] && HealthCheck::BROKEN !== $before['result'] ) {
			$this->restore( $file, $backup );
			return array(
				'applied' => false,
				'health'  => $after,
				'message' => __( 'The site returned server errors with this rule (the host probably does not allow it), so the change was undone automatically. Nothing else was changed.', 'nsol-security-monitor' ),
			);
		}
		$state        = $this->state();
		$state[ $id ] = array(
			'at'      => time(),
			'user_id' => $user_id,
			'file'    => $file,
			'health'  => $after['result'],
		);
		update_site_option( self::OPTION, $state );
		return array(
			'applied' => true,
			'health'  => $after,
			'message' => HealthCheck::UNKNOWN === $after['result']
				? __( 'Rule added. The site could not be tested automatically on this server; open it in a new browser tab to make sure it still works.', 'nsol-security-monitor' )
				: __( 'Rule added and the site still works.', 'nsol-security-monitor' ),
		);
	}

	public function revert( string $id ): bool|\WP_Error {
		$def = self::definitions()[ $id ] ?? null;
		if ( null === $def ) {
			return new \WP_Error( 'nsolsm_unknown_rule', __( 'Unknown rule.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		\NsolSecurityMonitor\Core\Paths::admin_include( 'misc.php' );
		$file = $def['file'];
		if ( file_exists( $file ) && array() !== extract_from_markers( $file, self::MARKER . ' ' . $id ) ) {
			if ( ! wp_is_writable( $file ) || ! self::remove_block( $file, self::MARKER . ' ' . $id ) ) {
				return new \WP_Error( 'nsolsm_write_failed', __( 'The .htaccess file could not be updated. Remove the "NSOL Security Monitor" block yourself.', 'nsol-security-monitor' ), array( 'status' => 500 ) );
			}
		}
		$state = $this->state();
		unset( $state[ $id ] );
		update_site_option( self::OPTION, $state );
		return true;
	}

	/**
	 * Remove a marker block including the BEGIN/END lines (insert_with_markers
	 * with no lines would leave an empty block behind).
	 */
	public static function remove_block( string $file, string $marker ): bool {
		$content = (string) file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		$updated = self::strip_block( $content, $marker );
		if ( $updated === $content ) {
			return true;
		}
		if ( '' === trim( $updated ) && str_contains( $file, 'uploads' ) ) {
			return wp_delete_file_from_directory( $file, dirname( $file ) ) || ! file_exists( $file );
		}
		return false !== file_put_contents( $file, $updated, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Same mechanism as insert_with_markers().
	}

	public static function strip_block( string $content, string $marker ): string {
		// Whole lines only: the block's own line breaks go, the surrounding lines stay separate.
		$block = '^# BEGIN ' . preg_quote( $marker, '/' ) . '[ \t]*\R.*?^# END ' . preg_quote( $marker, '/' ) . '[ \t]*(?:\R|\z)';
		// At the end of the file, a blank separator line before the block goes too.
		$stripped = (string) preg_replace( '/(?:^[ \t]*\R)?' . $block . '\z/ms', '', $content, 1, $count );
		if ( $count > 0 ) {
			return $stripped;
		}
		return (string) preg_replace( '/' . $block . '/ms', '', $content );
	}

	private function restore( string $file, ?string $backup ): void {
		if ( null === $backup ) {
			wp_delete_file( $file );
			return;
		}
		file_put_contents( $file, $backup, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Restoring the exact previous content.
	}
}
