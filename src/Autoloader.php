<?php
/**
 * PSR-4 autoloader for the NSOL Security Monitor namespace.
 *
 * Composer's autoloader is used in development; this loader ships with the
 * plugin so production installs need no vendor directory.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor;

defined( 'ABSPATH' ) || exit;

final class Autoloader {

	private const PREFIX = 'NsolSecurityMonitor\\';

	private static string $base = '';

	public static function register( string $base_dir ): void {
		self::$base = rtrim( $base_dir, '/\\' ) . '/';
		spl_autoload_register( array( self::class, 'load' ) );
	}

	public static function load( string $class_name ): void {
		if ( 0 !== strncmp( $class_name, self::PREFIX, strlen( self::PREFIX ) ) ) {
			return;
		}
		$relative = substr( $class_name, strlen( self::PREFIX ) );
		// Only allow namespace-safe characters so a crafted class name can never escape the src directory.
		if ( ! preg_match( '/^[A-Za-z0-9_\\\\]+$/', $relative ) ) {
			return;
		}
		$file = self::$base . str_replace( '\\', '/', $relative ) . '.php';
		if ( is_file( $file ) ) {
			require_once $file;
		}
	}
}
