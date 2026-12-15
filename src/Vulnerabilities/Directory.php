<?php
/**
 * WordPress.org directory status of installed plugins and themes.
 *
 * Tells whether a plugin was closed on WordPress.org (and why, when the
 * directory says), and when it was last updated, to flag software that
 * looks abandoned. Only products that WordPress identifies as coming from
 * WordPress.org are trusted outright. Other products without their own
 * update server are looked up too, but the result is used only if the
 * directory's name matches the installed name, because a custom plugin can
 * share a folder name with an unrelated directory plugin.
 *
 * Results are cached: 24 hours for products found, 7 days for products
 * that are not in the directory.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Vulnerabilities;

defined( 'ABSPATH' ) || exit;

final class Directory {

	public const OPTION = 'nsolsm_wporg_status';

	private const TTL_FOUND   = DAY_IN_SECONDS;
	private const TTL_MISSING = 7 * DAY_IN_SECONDS;
	private const TTL_ERROR   = 6 * HOUR_IN_SECONDS;

	private const PLUGIN_API = 'https://api.wordpress.org/plugins/info/1.2/';
	private const THEME_API  = 'https://api.wordpress.org/themes/info/1.2/';

	/**
	 * @return array<string, array<string, mixed>> Keyed "type:slug".
	 */
	public function all(): array {
		$v = get_site_option( self::OPTION, array() );
		return is_array( $v ) ? $v : array();
	}

	/**
	 * Products that are due for a lookup.
	 *
	 * @param list<array<string, mixed>> $inventory Inventory items.
	 * @return list<array<string, mixed>>
	 */
	public function due( array $inventory, bool $force = false ): array {
		$cache = $this->all();
		$now   = time();
		$out   = array();
		foreach ( $inventory as $item ) {
			if ( ! self::eligible( $item ) ) {
				continue;
			}
			$c = $cache[ (string) $item['key'] ] ?? null;
			if ( $force || ! is_array( $c ) || (int) ( $c['expires'] ?? 0 ) <= $now ) {
				$out[] = $item;
			}
		}
		return $out;
	}

	/**
	 * Products we may look up: plugins and themes without a third-party update server.
	 *
	 * @param array<string, mixed> $item Inventory item.
	 */
	public static function eligible( array $item ): bool {
		if ( ! in_array( $item['type'] ?? '', array( 'plugin', 'theme' ), true ) || '' === (string) ( $item['slug'] ?? '' ) ) {
			return false;
		}
		if ( ! empty( $item['wporg'] ) ) {
			return true;
		}
		$uri = (string) ( $item['update_uri'] ?? '' );
		if ( '' === $uri ) {
			return true;
		}
		$host = (string) wp_parse_url( str_contains( $uri, '://' ) ? $uri : 'https://' . $uri, PHP_URL_HOST );
		return in_array( strtolower( $host ), array( 'wordpress.org', 'w.org' ), true );
	}

	/**
	 * Look up due products until the budget runs out.
	 *
	 * @param list<array<string, mixed>> $due         From due().
	 * @param callable(): bool           $should_stop Budget check.
	 * @return array{checked: int, remaining: int, closed: list<array<string, mixed>>, errors: int}
	 */
	public function refresh( array $due, callable $should_stop ): array {
		$cache   = $this->all();
		$checked = 0;
		$errors  = 0;
		$closed  = array();
		$seen    = get_site_option( Inventory::SEEN_OPTION, array() );
		$seen    = is_array( $seen ) ? $seen : array();
		$left    = count( $due );

		foreach ( $due as $item ) {
			if ( $should_stop() ) {
				break;
			}
			--$left;
			$key   = (string) $item['key'];
			$prev  = $cache[ $key ] ?? array();
			$entry = $this->lookup( $item );
			++$checked;
			if ( ! empty( $entry['error'] ) ) {
				++$errors;
				// Keep the last good answer; retry sooner.
				if ( is_array( $prev ) && ! empty( $prev['checked'] ) && empty( $prev['error'] ) ) {
					$prev['expires'] = time() + self::TTL_ERROR;
					$cache[ $key ]   = $prev;
					continue;
				}
			}
			if ( ! empty( $entry['closed'] ) && empty( $prev['closed'] ) ) {
				$closed[] = $entry + array( 'name' => (string) $item['name'] );
			}
			if ( 'plugin' === $item['type'] && ! empty( $entry['found'] ) && ! empty( $entry['trusted'] ) ) {
				$seen[ (string) $item['slug'] ] = time();
			}
			$cache[ $key ] = $entry;
		}

		// Forget products no longer installed would need the inventory; entries just expire unused.
		update_site_option( self::OPTION, $cache );
		update_site_option( Inventory::SEEN_OPTION, $seen );
		return array(
			'checked'   => $checked,
			'remaining' => max( 0, $left ),
			'closed'    => $closed,
			'errors'    => $errors,
		);
	}

	/**
	 * Drop cached entries for products that are no longer installed.
	 *
	 * @param list<string> $keys Installed "type:slug" keys.
	 */
	public function forget_missing( array $keys ): void {
		$cache = $this->all();
		$keep  = array_intersect_key( $cache, array_flip( $keys ) );
		if ( count( $keep ) !== count( $cache ) ) {
			update_site_option( self::OPTION, $keep );
		}
	}

	/**
	 * @param array<string, mixed> $item Inventory item.
	 * @return array<string, mixed>
	 */
	private function lookup( array $item ): array {
		$is_plugin = 'plugin' === $item['type'];
		$url       = add_query_arg(
			array(
				'action'  => $is_plugin ? 'plugin_information' : 'theme_information',
				'request' => array(
					'slug'   => (string) $item['slug'],
					'fields' => array(
						'sections'     => 0,
						'versions'     => 0,
						'screenshots'  => 0,
						'reviews'      => 0,
						'banners'      => 0,
						'contributors' => 0,
						'ratings'      => 0,
						'tags'         => 0,
						'description'  => 0,
					),
				),
			),
			$is_plugin ? self::PLUGIN_API : self::THEME_API
		);
		$now       = time();
		$response  = wp_safe_remote_get( $url, array( 'timeout' => 10 ) );
		$code      = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
		$data      = is_wp_error( $response ) ? null : json_decode( (string) wp_remote_retrieve_body( $response ), true );

		// The plugin API answers 404 for missing and closed plugins, with a JSON body.
		if ( ! is_array( $data ) || ( 200 !== $code && 404 !== $code ) ) {
			return array(
				'checked' => $now,
				'expires' => $now + self::TTL_ERROR,
				'error'   => true,
			);
		}

		return self::interpret( $item, $data, $now );
	}

	/**
	 * Turn an API answer into a cache entry.
	 *
	 * @param array<string, mixed> $item Inventory item.
	 * @param array<string, mixed> $data Decoded API answer.
	 * @return array<string, mixed>
	 */
	public static function interpret( array $item, array $data, int $now ): array {
		$trusted = ! empty( $item['wporg'] );

		if ( isset( $data['error'] ) ) {
			$is_closed = ! empty( $data['closed'] ) || 'closed' === $data['error'];
			if ( ! $is_closed ) {
				return array(
					'checked' => $now,
					'expires' => $now + self::TTL_MISSING,
					'found'   => false,
				);
			}
			$name    = isset( $data['name'] ) ? (string) $data['name'] : '';
			$trusted = $trusted || self::same_name( (string) $item['name'], $name );
			if ( ! $trusted ) {
				return array(
					'checked'  => $now,
					'expires'  => $now + self::TTL_MISSING,
					'found'    => false,
					'mismatch' => true,
				);
			}
			return array(
				'checked'     => $now,
				'expires'     => $now + self::TTL_FOUND,
				'found'       => true,
				'trusted'     => true,
				'closed'      => true,
				'closed_date' => isset( $data['closed_date'] ) ? (string) $data['closed_date'] : '',
				'reason'      => isset( $data['reason'] ) ? sanitize_key( (string) $data['reason'] ) : '',
				'reason_text' => isset( $data['reason_text'] ) ? sanitize_text_field( (string) $data['reason_text'] ) : '',
				'slug'        => (string) $item['slug'],
				'type'        => (string) $item['type'],
			);
		}

		$name    = isset( $data['name'] ) ? wp_strip_all_tags( (string) $data['name'] ) : '';
		$trusted = $trusted || self::same_name( (string) $item['name'], $name );
		if ( ! $trusted ) {
			return array(
				'checked'  => $now,
				'expires'  => $now + self::TTL_MISSING,
				'found'    => false,
				'mismatch' => true,
			);
		}
		$updated = 0;
		if ( isset( $data['last_updated_time'] ) && is_string( $data['last_updated_time'] ) ) {
			$updated = (int) strtotime( $data['last_updated_time'] . ' UTC' );
		} elseif ( isset( $data['last_updated'] ) && is_string( $data['last_updated'] ) ) {
			$updated = (int) strtotime( $data['last_updated'] );
		}
		return array(
			'checked'      => $now,
			'expires'      => $now + self::TTL_FOUND,
			'found'        => true,
			'trusted'      => true,
			'closed'       => false,
			'last_updated' => max( 0, $updated ),
			'version'      => isset( $data['version'] ) ? sanitize_text_field( (string) $data['version'] ) : '',
			'tested'       => isset( $data['tested'] ) ? sanitize_text_field( (string) $data['tested'] ) : '',
		);
	}

	/**
	 * Compare product names loosely: case, punctuation and a trailing
	 * description after a separator ("Akismet Anti-spam: Spam Protection").
	 */
	public static function same_name( string $installed, string $directory ): bool {
		$a = self::name_key( $installed );
		$b = self::name_key( $directory );
		if ( '' === $a || '' === $b ) {
			return false;
		}
		if ( $a === $b ) {
			return true;
		}
		$a_short = self::name_key( (string) preg_split( '/\s[\-\x{2013}\x{2014}:|]\s?|:\s/u', $installed )[0] );
		$b_short = self::name_key( (string) preg_split( '/\s[\-\x{2013}\x{2014}:|]\s?|:\s/u', $directory )[0] );
		return '' !== $a_short && $a_short === $b_short;
	}

	private static function name_key( string $name ): string {
		$name = strtolower( html_entity_decode( wp_strip_all_tags( $name ), ENT_QUOTES, 'UTF-8' ) );
		return (string) preg_replace( '/[^a-z0-9]+/', '', $name );
	}

	/**
	 * Health of one product, from the cache.
	 *
	 * @param array<string, mixed> $item Inventory item.
	 * @return array{checked: int, in_directory: bool, closed: bool, closed_date: string, closed_reason: string, security_closure: bool, last_updated: int, abandoned: bool}
	 */
	public function health( array $item, int $abandoned_years ): array {
		$c = $this->all()[ (string) $item['key'] ] ?? array();
		return self::health_from( is_array( $c ) ? $c : array(), $abandoned_years, time() );
	}

	/**
	 * @param array<string, mixed> $c Cache entry.
	 * @return array{checked: int, in_directory: bool, closed: bool, closed_date: string, closed_reason: string, security_closure: bool, last_updated: int, abandoned: bool}
	 */
	public static function health_from( array $c, int $abandoned_years, int $now ): array {
		$found   = ! empty( $c['found'] ) && ! empty( $c['trusted'] );
		$closed  = $found && ! empty( $c['closed'] );
		$updated = (int) ( $c['last_updated'] ?? 0 );
		return array(
			'checked'          => (int) ( $c['checked'] ?? 0 ),
			'in_directory'     => $found,
			'closed'           => $closed,
			'closed_date'      => $closed ? (string) ( $c['closed_date'] ?? '' ) : '',
			'closed_reason'    => $closed ? (string) ( $c['reason_text'] ?? '' ) : '',
			'security_closure' => $closed && ( str_contains( (string) ( $c['reason'] ?? '' ), 'security' ) || str_contains( strtolower( (string) ( $c['reason_text'] ?? '' ) ), 'security' ) ),
			'last_updated'     => $updated,
			'abandoned'        => $found && ! $closed && $updated > 0 && $updated < $now - $abandoned_years * YEAR_IN_SECONDS,
		);
	}
}
