<?php
/**
 * Plugin kernel: wires services and modules.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Core;

defined( 'ABSPATH' ) || exit;

use NsolSecurityMonitor\Admin\Assets;
use NsolSecurityMonitor\Admin\Menu;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Cli\Commands;
use NsolSecurityMonitor\Database\Migrator;
use NsolSecurityMonitor\Database\Tables;
use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventRepository;
use NsolSecurityMonitor\Events\EventSubscriber;
use NsolSecurityMonitor\Events\ConfigSubscriber;
use NsolSecurityMonitor\Events\ProbeMonitor;
use NsolSecurityMonitor\Events\LogExporter;
use NsolSecurityMonitor\Events\Privacy;
use NsolSecurityMonitor\Events\Maintenance;
use NsolSecurityMonitor\Integrity\ChangeRepository;
use NsolSecurityMonitor\Integrity\IndexRepository;
use NsolSecurityMonitor\Integrity\IntegrityManager;
use NsolSecurityMonitor\Integrity\IntegrityRunner;
use NsolSecurityMonitor\Integrity\SnapshotStore;
use NsolSecurityMonitor\Integrity\UpdateEvents;
use NsolSecurityMonitor\Jobs\Dispatcher;
use NsolSecurityMonitor\Login\AdminWatch;
use NsolSecurityMonitor\Login\AttemptRepository;
use NsolSecurityMonitor\Login\BruteForceGuard;
use NsolSecurityMonitor\Login\LockoutRepository;
use NsolSecurityMonitor\Login\LoginManager;
use NsolSecurityMonitor\Login\LoginMonitor;
use NsolSecurityMonitor\Login\TwoFactor\LoginChallenge;
use NsolSecurityMonitor\Login\TwoFactor\SecretBox;
use NsolSecurityMonitor\Login\TwoFactor\TwoFactorAdmin;
use NsolSecurityMonitor\Login\TwoFactor\TwoFactorManager;
use NsolSecurityMonitor\Scanner\FindingRepository;
use NsolSecurityMonitor\Scanner\ScanManager;
use NsolSecurityMonitor\Scanner\ScanRepository;
use NsolSecurityMonitor\Scanner\ScanRunner;
use NsolSecurityMonitor\Security\IpResolver;
use NsolSecurityMonitor\Security\RateLimiter;
use NsolSecurityMonitor\Settings\Schema;
use NsolSecurityMonitor\Settings\Settings;
use NsolSecurityMonitor\Vulnerabilities\Directory;
use NsolSecurityMonitor\Vulnerabilities\FindingRepository as VulnFindingRepository;
use NsolSecurityMonitor\Vulnerabilities\Providers\WordfenceProvider;
use NsolSecurityMonitor\Vulnerabilities\RecordRepository;
use NsolSecurityMonitor\Vulnerabilities\VulnerabilityManager;
use NsolSecurityMonitor\Quarantine\HealthCheck;
use NsolSecurityMonitor\Quarantine\OfficialSource;
use NsolSecurityMonitor\Quarantine\QuarantineManager;
use NsolSecurityMonitor\Quarantine\QuarantineRepository;
use NsolSecurityMonitor\Quarantine\Vault;
use NsolSecurityMonitor\Notifications\ChannelConfig;
use NsolSecurityMonitor\Hardening\Checks as HardeningChecks;
use NsolSecurityMonitor\Hardening\HardeningManager;
use NsolSecurityMonitor\Hardening\Policies as HardeningPolicies;
use NsolSecurityMonitor\Hardening\Probe as HardeningProbe;
use NsolSecurityMonitor\Hardening\ServerRules;
use NsolSecurityMonitor\Notifications\Delivery;
use NsolSecurityMonitor\Notifications\NotificationCenter;
use NsolSecurityMonitor\Notifications\NotificationRepository;

final class Plugin {

	public const CRON_DAILY = 'nsolsm_daily_maintenance';

	private static ?Plugin $instance = null;

	private Container $container;

	private function __construct() {
		$this->container = new Container();
		$this->register_services();
	}

	public static function instance(): Plugin {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public static function container(): Container {
		return self::instance()->container;
	}

	/**
	 * Entry point on init (priority 0).
	 */
	public static function boot(): void {
		$plugin = self::instance();
		$c      = $plugin->container;

		$c->get( Capabilities::class )->register();

		// Upgrades without re-activation (e.g. plugin updated via FTP or auto-update).
		$c->get( Migrator::class )->maybe_migrate();

		$c->get( EventLogger::class )->register();
		$c->get( EventSubscriber::class )->register();
		$c->get( ConfigSubscriber::class )->register();
		$c->get( ProbeMonitor::class )->register();
		$c->get( Privacy::class )->register();
		$c->get( Maintenance::class )->register();
		$c->get( ScanManager::class )->register();
		$c->get( IntegrityManager::class )->register();
		$c->get( BruteForceGuard::class )->register();
		$c->get( LoginChallenge::class )->register();
		$c->get( LoginMonitor::class )->register();
		$c->get( AdminWatch::class )->register();
		$c->get( VulnerabilityManager::class )->register();
		$c->get( QuarantineManager::class )->register();
		$c->get( NotificationCenter::class )->register();
		$c->get( HardeningManager::class )->register();
		add_action(
			self::CRON_DAILY,
			static function () use ( $c ): void {
				$c->get( NotificationCenter::class )->purge();
			}
		);
		add_action( self::CRON_DAILY, static fn() => $c->get( LoginManager::class )->purge() );
		add_action( self::CRON_DAILY, static fn() => $c->get( VulnerabilityManager::class )->purge() );
		$c->get( Router::class )->register();

		if ( is_admin() ) {
			// Download handlers only answer admin-post.php, which is an admin request.
			$c->get( LogExporter::class )->register();
			$c->get( \NsolSecurityMonitor\Reports\ReportHandler::class )->register();
			$c->get( Menu::class )->register();
			$c->get( Assets::class )->register();
			$c->get( TwoFactorAdmin::class )->register();
		}

		if ( defined( 'WP_CLI' ) && WP_CLI && class_exists( '\WP_CLI' ) ) {
			\WP_CLI::add_command( 'nsolsm', new Commands( $c ) );
			\WP_CLI::add_command( 'nsolsm integrity', new \NsolSecurityMonitor\Cli\IntegrityCommands( $c ) );
			\WP_CLI::add_command( 'nsolsm login', new \NsolSecurityMonitor\Cli\LoginCommands( $c ) );
			\WP_CLI::add_command( 'nsolsm 2fa', new \NsolSecurityMonitor\Cli\TwoFactorCommands( $c ) );
			\WP_CLI::add_command( 'nsolsm vuln', new \NsolSecurityMonitor\Cli\VulnCommands( $c ) );
			\WP_CLI::add_command( 'nsolsm quarantine', new \NsolSecurityMonitor\Cli\QuarantineCommands( $c ) );
			\WP_CLI::add_command( 'nsolsm notify', new \NsolSecurityMonitor\Cli\NotifyCommands( $c ) );
			\WP_CLI::add_command( 'nsolsm hardening', new \NsolSecurityMonitor\Cli\HardeningCommands( $c ) );
			\WP_CLI::add_command( 'nsolsm report', array( new \NsolSecurityMonitor\Cli\ReportCommands( $c ), 'create' ) );
		}

		// Add-ons register and boot after core, so a broken add-on cannot stop core protection.
		$c->get( \NsolSecurityMonitor\Extensions\AddonRegistry::class )->boot( $c );

		/**
		 * Fires once NSOL Security Monitor core services and add-ons are ready.
		 *
		 * @param Container $container Service container.
		 */
		do_action( 'nsolsm_loaded', $c );
	}

	private function register_services(): void {
		$c = $this->container;

		$c->set( Capabilities::class, static fn() => new Capabilities() );
		$c->set( Tables::class, static fn() => new Tables() );
		$c->set( Migrator::class, static fn( Container $c ) => new Migrator( $c->get( Tables::class ) ) );
		$c->set( Schema::class, static fn() => new Schema() );
		$c->set( Settings::class, static fn( Container $c ) => new Settings( $c->get( Schema::class ) ) );
		$c->set( IpResolver::class, static fn( Container $c ) => IpResolver::from_settings( $c->get( Settings::class ) ) );
		$c->set( RateLimiter::class, static fn() => new RateLimiter() );
		$c->set( EventRepository::class, static fn( Container $c ) => new EventRepository( $c->get( Tables::class ) ) );
		$c->set(
			EventLogger::class,
			static fn( Container $c ) => new EventLogger( $c->get( EventRepository::class ), $c->get( IpResolver::class ), $c->get( Settings::class ) )
		);
		$c->set( EventSubscriber::class, static fn( Container $c ) => new EventSubscriber( $c->get( EventLogger::class ) ) );
		$c->set( ConfigSubscriber::class, static fn( Container $c ) => new ConfigSubscriber( $c->get( EventLogger::class ) ) );
		$c->set( ProbeMonitor::class, static fn( Container $c ) => new ProbeMonitor( $c->get( EventLogger::class ), $c->get( IpResolver::class ), $c->get( Settings::class ) ) );
		$c->set( LogExporter::class, static fn( Container $c ) => new LogExporter( $c->get( EventRepository::class ), $c->get( EventLogger::class ), $c->get( RateLimiter::class ) ) );
		$c->set( Privacy::class, static fn( Container $c ) => new Privacy( $c->get( EventRepository::class ), $c->get( EventLogger::class ) ) );
		$c->set(
			Maintenance::class,
			static fn( Container $c ) => new Maintenance( $c->get( EventRepository::class ), $c->get( Settings::class ) )
		);
		$c->set( ScanRepository::class, static fn( Container $c ) => new ScanRepository( $c->get( Tables::class ) ) );
		$c->set( FindingRepository::class, static fn( Container $c ) => new FindingRepository( $c->get( Tables::class ) ) );
		$c->set( Dispatcher::class, static fn() => new Dispatcher() );
		$c->set( IndexRepository::class, static fn( Container $c ) => new IndexRepository( $c->get( Tables::class ) ) );
		$c->set( ChangeRepository::class, static fn( Container $c ) => new ChangeRepository( $c->get( Tables::class ) ) );
		$c->set( SnapshotStore::class, static fn( Container $c ) => new SnapshotStore( $c->get( Tables::class ) ) );
		$c->set(
			UpdateEvents::class,
			// The manager is resolved lazily: it depends on UpdateEvents itself.
			static fn( Container $c ) => new UpdateEvents( static fn() => $c->get( IntegrityManager::class )->schedule_after_update() )
		);
		$c->set(
			IntegrityRunner::class,
			static fn( Container $c ) => new IntegrityRunner(
				$c->get( ScanRepository::class ),
				$c->get( IndexRepository::class ),
				$c->get( ChangeRepository::class ),
				$c->get( SnapshotStore::class ),
				$c->get( UpdateEvents::class ),
				$c->get( Settings::class ),
				$c->get( EventLogger::class ),
				$c->get( Dispatcher::class )
			)
		);
		$c->set(
			IntegrityManager::class,
			static fn( Container $c ) => new IntegrityManager(
				$c->get( ScanRepository::class ),
				$c->get( IndexRepository::class ),
				$c->get( ChangeRepository::class ),
				$c->get( SnapshotStore::class ),
				$c->get( UpdateEvents::class ),
				$c->get( Dispatcher::class ),
				$c->get( Settings::class ),
				$c->get( EventLogger::class )
			)
		);
		$c->set(
			ScanRunner::class,
			static fn( Container $c ) => new ScanRunner(
				$c->get( ScanRepository::class ),
				$c->get( FindingRepository::class ),
				$c->get( Settings::class ),
				$c->get( EventLogger::class ),
				$c->get( Dispatcher::class ),
				$c->get( IntegrityRunner::class )
			)
		);
		$c->set(
			ScanManager::class,
			static fn( Container $c ) => new ScanManager(
				$c->get( ScanRepository::class ),
				static fn() => $c->get( ScanRunner::class ),
				$c->get( Dispatcher::class ),
				$c->get( Settings::class ),
				$c->get( EventLogger::class )
			)
		);
		$c->set( AttemptRepository::class, static fn( Container $c ) => new AttemptRepository( $c->get( Tables::class ) ) );
		$c->set( LockoutRepository::class, static fn( Container $c ) => new LockoutRepository( $c->get( Tables::class ) ) );
		$c->set(
			BruteForceGuard::class,
			static fn( Container $c ) => new BruteForceGuard(
				$c->get( AttemptRepository::class ),
				$c->get( LockoutRepository::class ),
				$c->get( IpResolver::class ),
				$c->get( Settings::class ),
				$c->get( EventLogger::class )
			)
		);
		$c->set( SecretBox::class, static fn() => new SecretBox() );
		$c->set( TwoFactorManager::class, static fn( Container $c ) => new TwoFactorManager( $c->get( SecretBox::class ), $c->get( Settings::class ), $c->get( EventLogger::class ) ) );
		$c->set( LoginChallenge::class, static fn( Container $c ) => new LoginChallenge( $c->get( TwoFactorManager::class ), $c->get( BruteForceGuard::class ), $c->get( EventLogger::class ) ) );
		$c->set( TwoFactorAdmin::class, static fn( Container $c ) => new TwoFactorAdmin( $c->get( TwoFactorManager::class ) ) );
		$c->set( LoginMonitor::class, static fn( Container $c ) => new LoginMonitor( $c->get( IpResolver::class ), $c->get( Settings::class ), $c->get( EventLogger::class ) ) );
		$c->set( AdminWatch::class, static fn( Container $c ) => new AdminWatch( $c->get( EventLogger::class ) ) );
		$c->set(
			LoginManager::class,
			static fn( Container $c ) => new LoginManager(
				$c->get( AttemptRepository::class ),
				$c->get( LockoutRepository::class ),
				$c->get( TwoFactorManager::class ),
				$c->get( IpResolver::class ),
				$c->get( Settings::class ),
				$c->get( EventLogger::class ),
				$c->get( EventRepository::class )
			)
		);
		$c->set( RecordRepository::class, static fn( Container $c ) => new RecordRepository( $c->get( Tables::class ) ) );
		$c->set( VulnFindingRepository::class, static fn( Container $c ) => new VulnFindingRepository( $c->get( Tables::class ) ) );
		$c->set( Directory::class, static fn() => new Directory() );
		$c->set( WordfenceProvider::class, static fn( Container $c ) => new WordfenceProvider( $c->get( SecretBox::class ) ) );
		$c->set(
			VulnerabilityManager::class,
			static fn( Container $c ) => new VulnerabilityManager(
				static fn() => $c->get( RecordRepository::class ),
				$c->get( VulnFindingRepository::class ),
				static fn() => $c->get( Directory::class ),
				static fn() => $c->get( WordfenceProvider::class ),
				$c->get( Settings::class ),
				$c->get( EventLogger::class ),
				$c->get( Dispatcher::class )
			)
		);
		$c->set( QuarantineRepository::class, static fn( Container $c ) => new QuarantineRepository( $c->get( Tables::class ) ) );
		$c->set( Vault::class, static fn() => new Vault() );
		$c->set( OfficialSource::class, static fn() => new OfficialSource() );
		$c->set( HealthCheck::class, static fn() => new HealthCheck() );
		$c->set(
			QuarantineManager::class,
			static fn( Container $c ) => new QuarantineManager(
				$c->get( QuarantineRepository::class ),
				static fn() => $c->get( Vault::class ),
				$c->get( FindingRepository::class ),
				static fn() => $c->get( OfficialSource::class ),
				static fn() => $c->get( HealthCheck::class ),
				$c->get( Settings::class ),
				$c->get( EventLogger::class )
			)
		);
		$c->set( NotificationRepository::class, static fn( Container $c ) => new NotificationRepository( $c->get( Tables::class ) ) );
		$c->set( ChannelConfig::class, static fn( Container $c ) => new ChannelConfig( $c->get( SecretBox::class ) ) );
		$c->set( Delivery::class, static fn( Container $c ) => new Delivery( $c->get( ChannelConfig::class ) ) );
		$c->set(
			NotificationCenter::class,
			static fn( Container $c ) => new NotificationCenter(
				$c->get( NotificationRepository::class ),
				$c->get( Delivery::class ),
				$c->get( ChannelConfig::class ),
				$c->get( Settings::class ),
				$c->get( Dispatcher::class )
			)
		);
		$c->set( HardeningPolicies::class, static fn( Container $c ) => new HardeningPolicies( $c->get( Settings::class ) ) );
		$c->set( HardeningProbe::class, static fn() => new HardeningProbe() );
		$c->set( ServerRules::class, static fn( Container $c ) => new ServerRules( $c->get( HealthCheck::class ) ) );
		$c->set(
			HardeningChecks::class,
			static fn( Container $c ) => new HardeningChecks(
				$c->get( Settings::class ),
				$c->get( TwoFactorManager::class ),
				$c->get( ServerRules::class ),
				$c->get( HardeningProbe::class )
			)
		);
		$c->set(
			HardeningManager::class,
			static fn( Container $c ) => new HardeningManager(
				static fn() => $c->get( HardeningChecks::class ),
				static fn() => $c->get( ServerRules::class ),
				$c->get( HardeningPolicies::class ),
				$c->get( Settings::class ),
				$c->get( EventLogger::class )
			)
		);
		$c->set( \NsolSecurityMonitor\Extensions\AddonRegistry::class, static fn() => new \NsolSecurityMonitor\Extensions\AddonRegistry() );
		$c->set( \NsolSecurityMonitor\Licensing\LicenseManager::class, static fn( Container $c ) => new \NsolSecurityMonitor\Licensing\LicenseManager( $c->get( \NsolSecurityMonitor\Extensions\AddonRegistry::class ), $c->get( EventLogger::class ) ) );
		$c->set( \NsolSecurityMonitor\Reports\ReportBuilder::class, static fn( Container $c ) => new \NsolSecurityMonitor\Reports\ReportBuilder( $c ) );
		$c->set( \NsolSecurityMonitor\Reports\ReportRenderer::class, static fn() => new \NsolSecurityMonitor\Reports\ReportRenderer() );
		$c->set( \NsolSecurityMonitor\Reports\ReportHandler::class, static fn( Container $c ) => new \NsolSecurityMonitor\Reports\ReportHandler( $c->get( \NsolSecurityMonitor\Reports\ReportBuilder::class ), $c->get( \NsolSecurityMonitor\Reports\ReportRenderer::class ), $c->get( RateLimiter::class ), $c->get( EventLogger::class ) ) );
		$c->set( Router::class, static fn( Container $c ) => new Router( $c ) );
		$c->set( Menu::class, static fn() => new Menu() );
		$c->set( Assets::class, static fn() => new Assets() );
	}
}
