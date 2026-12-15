<?php
/**
 * Compares installed software with vulnerability records.
 *
 * Pure logic, no database or network access. A version that cannot be
 * compared with a record's ranges is reported as "unknown", never as safe.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Vulnerabilities;

defined( 'ABSPATH' ) || exit;

final class Matcher {

	public const MATCH_AFFECTED = 'affected';
	public const MATCH_UNKNOWN  = 'unknown';

	/**
	 * @param list<array<string, mixed>> $inventory            Inventory items (key, type, slug, name, version).
	 * @param list<array<string, mixed>> $records              Current records (id, software_type, slug, affected, informational).
	 * @param bool                       $include_informational Whether informational records count.
	 * @return array<string, array{record_id: int, software_type: string, slug: string, software_name: string, installed_version: string, match_type: string}>
	 *         Keyed "record_id|type:slug", so a product never gets two findings for one record.
	 */
	public static function match( array $inventory, array $records, bool $include_informational ): array {
		$by_key = array();
		foreach ( $inventory as $item ) {
			$by_key[ (string) $item['key'] ] = $item;
		}
		$out = array();
		foreach ( $records as $r ) {
			if ( ! empty( $r['informational'] ) && ! $include_informational ) {
				continue;
			}
			$key = $r['software_type'] . ':' . $r['slug'];
			if ( ! isset( $by_key[ $key ] ) ) {
				continue;
			}
			$item    = $by_key[ $key ];
			$version = (string) $item['version'];
			$ranges  = self::ranges( is_array( $r['affected'] ?? null ) ? $r['affected'] : array() );
			if ( array() === $ranges ) {
				continue;
			}
			$hit = '' === trim( $version ) ? null : Version::affected( $version, $ranges );
			if ( false === $hit ) {
				continue;
			}
			$out[ (int) $r['id'] . '|' . $key ] = array(
				'record_id'         => (int) $r['id'],
				'software_type'     => (string) $r['software_type'],
				'slug'              => (string) $r['slug'],
				'software_name'     => (string) $item['name'],
				'installed_version' => $version,
				'match_type'        => true === $hit ? self::MATCH_AFFECTED : self::MATCH_UNKNOWN,
			);
		}
		return $out;
	}

	/**
	 * Validate stored ranges.
	 *
	 * @param array<mixed> $raw Stored ranges.
	 * @return list<array{from: string, from_inclusive: bool, to: string, to_inclusive: bool}>
	 */
	public static function ranges( array $raw ): array {
		$out = array();
		foreach ( $raw as $r ) {
			if ( ! is_array( $r ) ) {
				continue;
			}
			$out[] = array(
				'from'           => isset( $r['from'] ) ? (string) $r['from'] : Version::ANY,
				'from_inclusive' => ! empty( $r['from_inclusive'] ),
				'to'             => isset( $r['to'] ) ? (string) $r['to'] : Version::ANY,
				'to_inclusive'   => ! empty( $r['to_inclusive'] ),
			);
		}
		return $out;
	}

	/**
	 * Why an open finding no longer matches.
	 *
	 * @param array<string, mixed>                $finding   Existing finding.
	 * @param array<string, array<string, mixed>> $inventory Inventory keyed by "type:slug".
	 * @param array<int, true>                    $current   Ids of current (not withdrawn) records.
	 * @return array{reason: string, version: string}
	 */
	public static function resolution( array $finding, array $inventory, array $current ): array {
		$key = $finding['software_type'] . ':' . $finding['slug'];
		if ( ! isset( $inventory[ $key ] ) ) {
			return array(
				'reason'  => 'removed',
				'version' => '',
			);
		}
		if ( ! isset( $current[ (int) $finding['record_id'] ] ) ) {
			return array(
				'reason'  => 'source_removed',
				'version' => '',
			);
		}
		$now = (string) $inventory[ $key ]['version'];
		if ( $now !== (string) $finding['installed_version'] ) {
			return array(
				'reason'  => 'updated',
				'version' => $now,
			);
		}
		return array(
			'reason'  => 'record_changed',
			'version' => '',
		);
	}
}
