<?php
/**
 * Registers REST controllers under nsolsm/v1.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api;

use NsolSecurityMonitor\Api\Controllers\AccountController;
use NsolSecurityMonitor\Api\Controllers\DashboardController;
use NsolSecurityMonitor\Api\Controllers\EventsController;
use NsolSecurityMonitor\Api\Controllers\FindingsController;
use NsolSecurityMonitor\Api\Controllers\IntegrityController;
use NsolSecurityMonitor\Api\Controllers\LoginController;
use NsolSecurityMonitor\Api\Controllers\ScansController;
use NsolSecurityMonitor\Api\Controllers\SettingsController;
use NsolSecurityMonitor\Api\Controllers\SystemController;
use NsolSecurityMonitor\Api\Controllers\VulnerabilitiesController;
use NsolSecurityMonitor\Api\Controllers\QuarantineController;
use NsolSecurityMonitor\Api\Controllers\NotificationsController;
use NsolSecurityMonitor\Api\Controllers\HardeningController;
use NsolSecurityMonitor\Api\Controllers\AddonsController;
use NsolSecurityMonitor\Api\Controllers\SetupController;
use NsolSecurityMonitor\Core\Container;

defined( 'ABSPATH' ) || exit;

final class Router {

	public const NAMESPACE = 'nsolsm/v1';

	public function __construct( private Container $container ) {}

	public function register(): void {
		add_action( 'rest_api_init', array( $this, 'register_routes' ) );
	}

	public function register_routes(): void {
		$controllers = array(
			new DashboardController( $this->container ),
			new EventsController( $this->container ),
			new ScansController( $this->container ),
			new FindingsController( $this->container ),
			new IntegrityController( $this->container ),
			new LoginController( $this->container ),
			new VulnerabilitiesController( $this->container ),
			new QuarantineController( $this->container ),
			new NotificationsController( $this->container ),
			new HardeningController( $this->container ),
			new AccountController( $this->container ),
			new SettingsController( $this->container ),
			new SystemController( $this->container ),
			new AddonsController( $this->container ),
			new SetupController( $this->container ),
		);

		/**
		 * Filters REST controllers. Modules append their own controllers.
		 *
		 * @param Controller[] $controllers Controllers.
		 * @param Container    $container   Service container.
		 */
		$controllers = apply_filters( 'nsolsm_rest_controllers', $controllers, $this->container );

		foreach ( $controllers as $controller ) {
			if ( $controller instanceof Controller ) {
				$controller->register_routes();
			}
		}
	}
}
