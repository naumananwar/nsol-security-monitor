<?php
/**
 * Deactivation routine. Keeps all data; uninstall.php handles removal.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Core;

use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Jobs\Lock;

defined( 'ABSPATH' ) || exit;

final class Deactivator {

	public static function deactivate(): void {
		wp_clear_scheduled_hook( Plugin::CRON_DAILY );
		wp_clear_scheduled_hook( \NsolSecurityMonitor\Scanner\ScanManager::CRON_SCHEDULED );
		wp_clear_scheduled_hook( \NsolSecurityMonitor\Integrity\IntegrityManager::CRON_SCHEDULED );
		wp_clear_scheduled_hook( \NsolSecurityMonitor\Integrity\IntegrityManager::CRON_AFTER_UPDATE );
		wp_clear_scheduled_hook( \NsolSecurityMonitor\Integrity\IntegrityManager::CRON_RETRY );
		wp_unschedule_hook( \NsolSecurityMonitor\Jobs\Dispatcher::HOOK );
		wp_clear_scheduled_hook( \NsolSecurityMonitor\Vulnerabilities\VulnerabilityManager::CRON_DAILY );
		wp_clear_scheduled_hook( \NsolSecurityMonitor\Vulnerabilities\VulnerabilityManager::CRON_TICK );
		wp_clear_scheduled_hook( \NsolSecurityMonitor\Vulnerabilities\VulnerabilityManager::CRON_REMATCH );
		delete_site_option( \NsolSecurityMonitor\Vulnerabilities\VulnerabilityManager::JOB_OPTION );
		wp_clear_scheduled_hook( \NsolSecurityMonitor\Quarantine\QuarantineManager::CRON );
		wp_clear_scheduled_hook( \NsolSecurityMonitor\Notifications\NotificationCenter::HOOK );
		Lock::release_all();

		$logger = Plugin::container()->get( EventLogger::class );
		$logger->log(
			EventTypes::PLUGIN_SELF_DEACTIVATED,
			array(
				// High: switching off the security plugin is a common step after a break-in, so it is emailed by default.
				'severity' => EventTypes::SEVERITY_HIGH,
				'message'  => 'NSOL Security Monitor deactivated. Security monitoring is off.',
			)
		);
		$logger->flush();
	}
}
