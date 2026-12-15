<?php
/**
 * WP-CLI command to create a security report.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Cli;

use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Reports\ReportBuilder;
use NsolSecurityMonitor\Reports\ReportHandler;
use NsolSecurityMonitor\Reports\ReportRenderer;

defined( 'ABSPATH' ) || exit;

final class ReportCommands {

	public function __construct( private Container $container ) {}

	/**
	 * Create a security report as HTML (or JSON) on standard output.
	 *
	 * ## OPTIONS
	 *
	 * [--days=<days>]
	 * : Period length ending now.
	 * ---
	 * default: 30
	 * ---
	 *
	 * [--from=<date>]
	 * : Start date (YYYY-MM-DD). Overrides --days.
	 *
	 * [--to=<date>]
	 * : End date (YYYY-MM-DD), default today.
	 *
	 * [--prepared-for=<text>]
	 * : Client or recipient name shown on the report.
	 *
	 * [--prepared-by=<text>]
	 * : Author shown on the report.
	 *
	 * [--sections=<list>]
	 * : Comma-separated: health, malware, vulnerabilities, integrity, logins, quarantine, hardening, events.
	 *
	 * [--format=<format>]
	 * : html or json.
	 * ---
	 * default: html
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp nsolsm report --days=30 --prepared-for="Example Ltd" > report.html
	 *
	 * @param list<string>          $args       Positional args.
	 * @param array<string, string> $assoc_args Assoc args.
	 */
	public function create( array $args, array $assoc_args ): void {
		$input = array(
			'days'         => $assoc_args['days'] ?? 30,
			'from'         => $assoc_args['from'] ?? '',
			'to'           => $assoc_args['to'] ?? '',
			'prepared_for' => $assoc_args['prepared-for'] ?? '',
			'prepared_by'  => $assoc_args['prepared-by'] ?? '',
		);
		if ( ! empty( $assoc_args['sections'] ) ) {
			$input['sections'] = array_map( 'trim', explode( ',', (string) $assoc_args['sections'] ) );
		}
		$options = ReportBuilder::options( $input, time() );
		if ( is_wp_error( $options ) ) {
			\WP_CLI::error( $options->get_error_message() );
		}
		$data   = $this->container->get( ReportBuilder::class )->build( $options );
		$format = 'json' === ( $assoc_args['format'] ?? 'html' ) ? 'json' : 'html';
		$output = 'json' === $format ? (string) wp_json_encode( $data, JSON_PRETTY_PRINT ) : $this->container->get( ReportRenderer::class )->render( $data );
		$this->container->get( ReportHandler::class )->log( $options, $format, 'cli' );

		\WP_CLI::line( $output );
	}
}
