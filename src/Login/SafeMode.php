<?php
/**
 * Emergency switch for locked-out site owners.
 *
 * Adding `define( 'NSOLSM_SAFE_MODE', true );` to wp-config.php turns off
 * lockouts, username slow-downs, two-factor prompts and two-factor
 * enforcement. Editing wp-config.php requires file access, which is the
 * proof of ownership; there is deliberately no recovery link or web form.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Login;

defined( 'ABSPATH' ) || exit;

final class SafeMode {

	public static function active(): bool {
		return defined( 'NSOLSM_SAFE_MODE' ) && true === constant( 'NSOLSM_SAFE_MODE' );
	}
}
