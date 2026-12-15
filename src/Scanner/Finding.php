<?php
/**
 * A single detection produced by an analyzer for one file.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Scanner;

defined( 'ABSPATH' ) || exit;

final class Finding {

	/**
	 * @param string                     $rule_id        Stable rule identifier, e.g. NSM-PHP-0002 or NSM-HEUR.
	 * @param string                     $method         signature|heuristic|integrity|location.
	 * @param string                     $classification Classification::* constant.
	 * @param int                        $severity       Classification::SEVERITY_*.
	 * @param int                        $confidence     0-100.
	 * @param string                     $title          Short human title (threat name where known).
	 * @param string                     $description    Why this was flagged.
	 * @param string                     $recommendation What to do next.
	 * @param list<array<string, mixed>> $evidence       Evidence items (line, excerpt, detail).
	 */
	public function __construct(
		public readonly string $rule_id,
		public readonly string $method,
		public readonly string $classification,
		public readonly int $severity,
		public readonly int $confidence,
		public readonly string $title,
		public readonly string $description,
		public readonly string $recommendation,
		public readonly array $evidence = array()
	) {}
}
