<?php
/**
 * Serves security reports to authorized administrators.
 *
 * POST to admin-post.php with the export capability and a nonce. The report
 * is shown inline (print to PDF from the browser) or downloaded as HTML.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Reports;

use NsolSecurityMonitor\Core\Capabilities;
use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Security\RateLimiter;

defined( 'ABSPATH' ) || exit;

final class ReportHandler {

	public const ACTION = 'nsolsm_report';

	public function __construct( private ReportBuilder $builder, private ReportRenderer $renderer, private RateLimiter $limiter, private EventLogger $logger ) {}

	public function register(): void {
		add_action( 'admin_post_' . self::ACTION, array( $this, 'handle' ) );
	}

	public function handle(): void {
		if ( ! current_user_can( Capabilities::EXPORT ) ) {
			wp_die( esc_html__( 'You are not allowed to create security reports.', 'nsol-security-monitor' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( self::ACTION );
		if ( ! $this->limiter->hit( 'report:' . get_current_user_id(), 10, 300 ) ) {
			wp_die( esc_html__( 'Too many reports in a short time. Please wait a few minutes and try again.', 'nsol-security-monitor' ), '', array( 'response' => 429 ) );
		}
		$input   = map_deep( wp_unslash( $_POST ), 'sanitize_textarea_field' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified above with check_admin_referer().
		$input   = is_array( $input ) ? $input : array();
		$options = ReportBuilder::options( $input, time() );
		if ( is_wp_error( $options ) ) {
			wp_die( esc_html( $options->get_error_message() ), '', array( 'response' => 400 ) );
		}
		$html     = $this->renderer->render( $this->builder->build( $options ) );
		$download = ! empty( $input['download'] );
		$this->log( $options, $download ? 'download' : 'view', 'admin' );
		$this->logger->flush();

		nocache_headers();
		header( 'Content-Type: text/html; charset=utf-8' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Referrer-Policy: no-referrer' );
		header( "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src https: data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" );
		header( 'Content-Disposition: ' . ( $download ? 'attachment' : 'inline' ) . '; filename="security-report-' . gmdate( 'Y-m-d', $options['to'] ) . '.html"' );
		echo $html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Every value is escaped by ReportRenderer.
		exit;
	}

	/**
	 * Records that a report was created (period and sections only).
	 *
	 * @param array{from: int, to: int, sections: list<string>} $options Options.
	 */
	public function log( array $options, string $mode, string $channel ): void {
		$this->logger->log(
			EventTypes::REPORT_CREATED,
			array(
				'severity' => EventTypes::SEVERITY_INFO,
				/* translators: 1: start date, 2: end date. */
				'message'  => sprintf( __( 'Security report created for %1$s to %2$s.', 'nsol-security-monitor' ), gmdate( 'Y-m-d', $options['from'] ), gmdate( 'Y-m-d', $options['to'] ) ),
				'meta'     => array(
					'mode'     => $mode,
					'channel'  => $channel,
					'sections' => $options['sections'],
				),
			)
		);
	}
}
