<?php
/**
 * Setup wizard: environment check, protection choices, completion.
 *
 * The wizard only changes ordinary NSOL Security Monitor settings. It never applies
 * hardening measures, never quarantines files and never deletes anything.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Api\Controllers;

use NsolSecurityMonitor\Api\Controller;
use NsolSecurityMonitor\Api\Router;
use NsolSecurityMonitor\Core\Diagnostics;
use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Hardening\Checks;
use NsolSecurityMonitor\Integrity\IntegrityRunner;
use NsolSecurityMonitor\Settings\Settings;
use NsolSecurityMonitor\Setup\SetupState;

defined( 'ABSPATH' ) || exit;

final class SetupController extends Controller {

	public function register_routes(): void {
		$ns = Router::NAMESPACE;
		register_rest_route(
			$ns,
			'/setup',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'index' ),
				'permission_callback' => $this->can_manage(),
			)
		);
		register_rest_route(
			$ns,
			'/setup/protection',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'protection' ),
				'permission_callback' => $this->can_manage(),
				'args'                => array(
					'login'            => array(
						'type'     => 'boolean',
						'required' => true,
					),
					'integrity'        => array(
						'type'     => 'string',
						'enum'     => array( 'off', 'hourly', 'twicedaily', 'daily' ),
						'required' => true,
					),
					'scanner'          => array(
						'type'     => 'string',
						'enum'     => array( 'off', 'daily', 'weekly' ),
						'required' => true,
					),
					'vulnerabilities'  => array(
						'type'     => 'boolean',
						'required' => true,
					),
					'email_alerts'     => array(
						'type'     => 'boolean',
						'required' => true,
					),
					'email_recipients' => array(
						'type'    => 'string',
						'default' => '',
					),
				),
			)
		);
		register_rest_route(
			$ns,
			'/setup/(?P<action>complete|dismiss|restart)',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'state' ),
				'permission_callback' => $this->can_manage(),
			)
		);
	}

	public function index(): \WP_REST_Response {
		if ( ! function_exists( 'get_plugins' ) ) {
			\NsolSecurityMonitor\Core\Paths::admin_include( 'plugin.php' );
		}
		$plugins = get_plugins();
		$active  = 0;
		foreach ( array_keys( $plugins ) as $file ) {
			if ( is_plugin_active( $file ) ) {
				++$active;
			}
		}
		$themes = wp_get_themes();
		$php    = Checks::php_support( PHP_VERSION, time() );
		$diag   = ( new Diagnostics( $this->container ) )->report();
		$checks = array();
		foreach ( $diag as $group ) {
			foreach ( $group['items'] as $item ) {
				if ( in_array( $item['id'], array( 'memory', 'exec', 'disk', 'fs', 'content_writable', 'sodium', 'zip', 'openssl', 'wp_cron' ), true ) ) {
					$checks[] = $item;
				}
			}
		}
		$s = $this->container->get( Settings::class );
		return $this->respond(
			array(
				'state'       => SetupState::get(),
				'environment' => array(
					'wordpress' => get_bloginfo( 'version' ),
					'php'       => PHP_VERSION,
					'php_note'  => '' === $php['eol'] ? '' : sprintf(
						/* translators: 1: PHP branch, 2: date. */
						Checks::FAIL === $php['status'] ? __( 'PHP %1$s stopped receiving security fixes on %2$s.', 'nsol-security-monitor' ) : __( 'PHP %1$s receives security fixes until %2$s.', 'nsol-security-monitor' ),
						$php['branch'],
						$php['eol']
					),
					'php_ok'    => Checks::PASS === $php['status'],
					'plugins'   => array(
						'total'  => count( $plugins ),
						'active' => $active,
					),
					'themes'    => count( $themes ),
					'theme'     => wp_get_theme()->get( 'Name' ),
					'multisite' => is_multisite(),
					'checks'    => $checks,
				),
				'protection'  => array(
					'login'            => (bool) $s->get( 'login', 'protection' ),
					'integrity'        => (string) $s->get( 'integrity', 'schedule' ),
					'scanner'          => (string) $s->get( 'scanner', 'schedule' ),
					'vulnerabilities'  => (bool) $s->get( 'vulnerabilities', 'enabled' ),
					'email_alerts'     => (bool) $s->get( 'notifications', 'email_enabled' ),
					'email_recipients' => implode( ', ', (array) $s->get( 'notifications', 'email_recipients' ) ),
					'auto_quarantine'  => (bool) $s->get( 'quarantine', 'auto' ),
				),
				'baseline'    => IntegrityRunner::baseline_info(),
			)
		);
	}

	/**
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function protection( \WP_REST_Request $request ) {
		$s       = $this->container->get( Settings::class );
		$updates = array(
			'login'           => array( 'protection' => (bool) $request['login'] ),
			'integrity'       => array( 'schedule' => (string) $request['integrity'] ),
			'scanner'         => array( 'schedule' => (string) $request['scanner'] ),
			'vulnerabilities' => array( 'enabled' => (bool) $request['vulnerabilities'] ),
			'notifications'   => array( 'email_enabled' => (bool) $request['email_alerts'] ),
		);
		SetupState::consent();
		$recipients = trim( (string) $request['email_recipients'] );
		if ( '' !== $recipients ) {
			$updates['notifications']['email_recipients'] = $recipients;
		}
		foreach ( $updates as $section => $values ) {
			$result = $s->update( $section, $values );
			if ( is_wp_error( $result ) ) {
				return $result;
			}
		}
		return $this->index();
	}

	public function state( \WP_REST_Request $request ): \WP_REST_Response {
		$action = (string) $request['action'];
		if ( 'complete' === $action ) {
			SetupState::complete();
			$this->container->get( EventLogger::class )->log(
				EventTypes::SETUP_COMPLETED,
				array(
					'severity' => EventTypes::SEVERITY_INFO,
					'message'  => __( 'The setup wizard was completed.', 'nsol-security-monitor' ),
				)
			);
		} else {
			SetupState::dismiss( 'dismiss' === $action );
		}
		return $this->respond( array( 'state' => SetupState::get() ) );
	}
}
