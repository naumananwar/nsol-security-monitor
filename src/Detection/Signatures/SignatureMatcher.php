<?php
/**
 * Runs signatures over file content.
 *
 * Literal prefilters reject almost every file before any regex runs. Regex
 * errors (backtracking or JIT limits hit on hostile input) disable that rule
 * for the rest of the run instead of hanging the scan; disabled rules are
 * reported in the scan stats.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Detection\Signatures;

use NsolSecurityMonitor\Detection\Text;
use NsolSecurityMonitor\Scanner\Finding;

defined( 'ABSPATH' ) || exit;

final class SignatureMatcher {

	/** @var array<string, string> rule id => error name */
	private array $disabled = array();

	/**
	 * @param list<Signature> $signatures Signatures.
	 */
	public function __construct( private array $signatures ) {}

	/**
	 * Match one chunk of content.
	 *
	 * @param string                     $content    Chunk content.
	 * @param string                     $extension  Lowercase file extension.
	 * @param int                        $line_base  Number of lines before this chunk (for absolute line numbers).
	 * @param array<string, true>        $already Rule ids already matched in earlier chunks of this file.
	 * @param (callable(int): bool)|null $ignore Returns true for byte offsets to disregard
	 *                                          (e.g. inside PHP comments); matching continues after them.
	 * @return list<Finding>
	 */
	public function match( string $content, string $extension, int $line_base = 0, array $already = array(), ?callable $ignore = null ): array {
		if ( '' === $content ) {
			return array();
		}
		$lower    = strtolower( $content );
		$findings = array();

		foreach ( $this->signatures as $sig ) {
			if ( isset( $already[ $sig->id ] ) || isset( $this->disabled[ $sig->id ] ) ) {
				continue;
			}
			if ( ! $sig->applies_to( $extension ) || ! $sig->prefilter_passes( $lower ) ) {
				continue;
			}
			$m        = array();
			$from     = 0;
			$attempts = 0;
			do {
				$result = @preg_match( $sig->pattern, $content, $m, PREG_OFFSET_CAPTURE, $from ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Errors are handled via preg_last_error().
				if ( 1 !== $result || null === $ignore || ! $ignore( (int) $m[0][1] ) ) {
					break;
				}
				// Match lies in an ignored region (a comment): look further on.
				$from   = (int) $m[0][1] + max( 1, strlen( (string) $m[0][0] ) );
				$result = 0;
			} while ( ++$attempts < 20 );
			if ( false === $result || PREG_NO_ERROR !== preg_last_error() ) {
				$this->disabled[ $sig->id ] = preg_last_error_msg();
				continue;
			}
			if ( 1 !== $result ) {
				continue;
			}
			$offset     = (int) $m[0][1];
			$matched    = (string) $m[0][0];
			$findings[] = new Finding(
				$sig->id,
				'signature',
				$sig->classification,
				$sig->severity,
				$sig->confidence,
				$sig->name,
				$sig->description,
				$sig->recommended_action,
				array(
					array(
						'type'    => 'signature',
						'line'    => $line_base + Text::line_at( $content, $offset ),
						'excerpt' => Text::excerpt( $content, $offset, strlen( $matched ) ),
						'matched' => Text::clean( $matched, 120 ),
						'detail'  => $sig->false_positives,
						'version' => $sig->version,
					),
				)
			);
		}
		return $findings;
	}

	/**
	 * @return array<string, string>
	 */
	public function disabled_rules(): array {
		return $this->disabled;
	}

	public function count(): int {
		return count( $this->signatures );
	}
}
