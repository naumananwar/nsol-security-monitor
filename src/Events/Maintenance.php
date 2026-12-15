<?php
/**
 * Daily maintenance: log retention.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Events;

use NsolSecurityMonitor\Core\Plugin;
use NsolSecurityMonitor\Jobs\Lock;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class Maintenance {

	public function __construct( private EventRepository $events, private Settings $settings ) {}

	public function register(): void {
		add_action( Plugin::CRON_DAILY, array( $this, 'run_scheduled' ) );
		// Self-heal if the schedule was lost (e.g. cron table reset).
		add_action( 'admin_init', array( $this, 'ensure_scheduled' ) );
	}

	public function ensure_scheduled(): void {
		if ( ! wp_next_scheduled( Plugin::CRON_DAILY ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', Plugin::CRON_DAILY );
		}
	}

	public function run_scheduled(): void {
		$this->run();
	}

	/**
	 * Retention periods in days: [all events, high and critical events].
	 *
	 * @return array{0: int, 1: int}
	 */
	public function periods(): array {
		$days      = max( 1, (int) $this->settings->get( 'logging', 'retention_days', 90 ) );
		$important = max( $days, (int) $this->settings->get( 'logging', 'retention_days_important', 365 ) );
		return array( $days, $important );
	}

	/**
	 * @return int Events deleted.
	 */
	public function run(): int {
		$lock = new Lock( 'maintenance', 600 );
		if ( ! $lock->acquire() ) {
			return 0;
		}
		try {
			[ $days, $important ] = $this->periods();
			$cutoff               = gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS );
			$deleted              = $this->events->delete_older_than( $cutoff, 1000, 50, $important > $days ? EventTypes::SEVERITY_HIGH : null );
			if ( $important > $days ) {
				$deleted += $this->events->delete_older_than( gmdate( 'Y-m-d H:i:s', time() - $important * DAY_IN_SECONDS ) );
			}
			update_site_option( 'nsolsm_last_maintenance', time() );
			if ( $deleted > 0 ) {
				$logger = Plugin::container()->get( EventLogger::class );
				$logger->log(
					EventTypes::EVENTS_PURGED,
					array(
						'user_id' => 0,
						'result'  => 'info',
						'message' => $important > $days
							/* translators: 1: number of events, 2: days, 3: days for high and critical events. */
							? sprintf( __( 'Deleted %1$d events older than %2$d days (high and critical events: %3$d days).', 'nsol-security-monitor' ), $deleted, $days, $important )
							/* translators: 1: number of events, 2: days. */
							: sprintf( __( 'Deleted %1$d events older than %2$d days.', 'nsol-security-monitor' ), $deleted, $days ),
						'meta'    => array(
							'deleted'        => $deleted,
							'days'           => $days,
							'important_days' => $important,
						),
					)
				);
				$logger->flush();
			}
			return $deleted;
		} finally {
			$lock->release();
		}
	}
}
