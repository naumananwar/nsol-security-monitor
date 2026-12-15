<?php
/**
 * Activation routine.
 *
 * Activation never changes security behaviour on its own: it creates tables,
 * schedules maintenance and records the event. Protective features are opted
 * into from the onboarding screen.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Core;

use NsolSecurityMonitor\Database\Migrator;
use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;

defined( 'ABSPATH' ) || exit;

final class Activator {

	public static function activate( bool $network_wide = false ): void {
		$c = Plugin::container();

		// Tables use the network base prefix, so one migration covers every site.
		$c->get( Migrator::class )->migrate();

		if ( ! wp_next_scheduled( Plugin::CRON_DAILY ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', Plugin::CRON_DAILY );
		}

		// Login history starts now; the inactive-administrator check needs to know since when.
		if ( false === get_site_option( 'nsolsm_login_tracking_since' ) ) {
			update_site_option( 'nsolsm_login_tracking_since', time() );
		}

		$logger = $c->get( EventLogger::class );
		$logger->log(
			EventTypes::PLUGIN_SELF_ACTIVATED,
			array(
				'severity' => EventTypes::SEVERITY_INFO,
				'message'  => $network_wide ? 'NSOL Security Monitor network-activated.' : 'NSOL Security Monitor activated.',
				'meta'     => array( 'version' => NSOLSM_VERSION ),
			)
		);
		$logger->flush();
	}
}
