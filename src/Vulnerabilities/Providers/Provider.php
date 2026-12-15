<?php
/**
 * A source of vulnerability records.
 *
 * Providers normalize their data into NSOL Security Monitor's record shape and only
 * pass on records for software installed on this site. They never invent
 * records: every record carries the source's identifier and a reference.
 * Additional sources (for example commercial databases with the site
 * owner's own API key) are added through the `nsolsm_vulnerability_providers`
 * filter.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Vulnerabilities\Providers;

defined( 'ABSPATH' ) || exit;

interface Provider {

	/** Short machine name, stored with each record. */
	public function id(): string;

	public function label(): string;

	/** Whether the provider can run (for example an API key is set). */
	public function configured(): bool;

	/**
	 * Attribution shown wherever this source's records are displayed.
	 *
	 * @return array{text: string, url: string}
	 */
	public function attribution(): array;

	/**
	 * Minimum seconds between downloads, to respect the source's limits.
	 */
	public function min_interval(): int;

	/**
	 * Fetch records in steps. Called repeatedly with the returned state
	 * until `done` is true.
	 *
	 * @param array<string, mixed>                 $state       State from the previous call ([] at the start).
	 * @param array<string, true>                  $wanted      Inventory keys: "type:slug" for plugins, themes and core.
	 * @param array<string, string>                $installed   Inventory key => installed version.
	 * @param callable(array<string, mixed>): void $store       Receives each normalized record.
	 * @param callable(): bool                     $should_stop True when the time budget is used up.
	 * @return array{done: bool, state: array<string, mixed>, result: string, error: string, etag?: string}
	 *         result: "ok" (records replaced), "not_modified" (keep existing), "error".
	 */
	public function fetch( array $state, array $wanted, array $installed, callable $store, callable $should_stop ): array;
}
