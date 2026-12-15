<?php
/**
 * Installed software: WordPress core, plugins and themes, with versions,
 * activation state, origin (WordPress.org or unknown) and available updates.
 *
 * Read entirely from WordPress itself (get_plugins, wp_get_themes and the
 * update transients WordPress maintains); building it makes no requests.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Vulnerabilities;

defined( 'ABSPATH' ) || exit;

final class Inventory {

	/** Folder names of plugins once identified as WordPress.org plugins (closed plugins disappear from update checks). */
	public const SEEN_OPTION = 'nsolsm_wporg_seen';

	/** Slug used for WordPress core (lowercase: a key, not the product name). */
	public const CORE_SLUG = 'wordpress'; // phpcs:ignore WordPress.WP.CapitalPDangit -- Identifier, not prose.

	/**
	 * @return list<array{key: string, type: string, slug: string, name: string, version: string, file: string, active: bool, wporg: bool, update: string, update_uri: string, parent: string}>
	 */
	public static function build(): array {
		$items   = array();
		$items[] = self::core();
		foreach ( self::plugins() as $p ) {
			$items[] = $p;
		}
		foreach ( self::themes() as $t ) {
			$items[] = $t;
		}
		return $items;
	}

	/**
	 * @return array{key: string, type: string, slug: string, name: string, version: string, file: string, active: bool, wporg: bool, update: string, update_uri: string, parent: string}
	 */
	public static function core(): array {
		$version = (string) get_bloginfo( 'version' );
		$update  = '';
		$core    = get_site_transient( 'update_core' );
		if ( is_object( $core ) && isset( $core->updates ) && is_array( $core->updates ) ) {
			foreach ( $core->updates as $offer ) {
				$offer = (array) $offer;
				if ( 'upgrade' === ( $offer['response'] ?? '' ) && isset( $offer['current'] ) && 1 === Version::compare( (string) $offer['current'], $version ) ) {
					if ( '' === $update || 1 === Version::compare( (string) $offer['current'], $update ) ) {
						$update = (string) $offer['current'];
					}
				}
			}
		}
		return array(
			'key'        => 'core:wordpress',
			'type'       => 'core',
			'slug'       => 'wordpress',
			'name'       => 'WordPress',
			'version'    => $version,
			'file'       => '',
			'active'     => true,
			'wporg'      => true,
			'update'     => $update,
			'update_uri' => '',
			'parent'     => '',
		);
	}

	/**
	 * @return list<array{key: string, type: string, slug: string, name: string, version: string, file: string, active: bool, wporg: bool, update: string, update_uri: string, parent: string}>
	 */
	public static function plugins(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			\NsolSecurityMonitor\Core\Paths::admin_include( 'plugin.php' );
		}
		$transient = get_site_transient( 'update_plugins' );
		$wporg     = array();
		$updates   = array();
		if ( is_object( $transient ) ) {
			foreach ( array( 'response', 'no_update' ) as $list_key ) {
				$list = isset( $transient->$list_key ) && is_array( $transient->$list_key ) ? $transient->$list_key : array();
				foreach ( $list as $file => $info ) {
					$info = (array) $info;
					if ( str_starts_with( (string) ( $info['id'] ?? '' ), 'w.org/plugins/' ) ) {
						$wporg[ (string) $file ] = true;
					}
					if ( 'response' === $list_key && isset( $info['new_version'] ) ) {
						$updates[ (string) $file ] = (string) $info['new_version'];
					}
				}
			}
		}
		$seen    = get_site_option( self::SEEN_OPTION, array() );
		$seen    = is_array( $seen ) ? $seen : array();
		$changed = false;
		$active  = (array) get_option( 'active_plugins', array() );
		$network = is_multisite() ? array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) : array();
		$out     = array();
		foreach ( get_plugins() as $file => $data ) {
			$file = (string) $file;
			$slug = str_contains( $file, '/' ) ? (string) strstr( $file, '/', true ) : (string) preg_replace( '/\.php$/', '', $file );
			$slug = strtolower( $slug );
			if ( isset( $wporg[ $file ] ) && ! isset( $seen[ $slug ] ) ) {
				$seen[ $slug ] = time();
				$changed       = true;
			}
			$out[] = array(
				'key'        => 'plugin:' . $slug,
				'type'       => 'plugin',
				'slug'       => $slug,
				'name'       => wp_strip_all_tags( (string) ( $data['Name'] ?? $slug ) ),
				'version'    => (string) ( $data['Version'] ?? '' ),
				'file'       => $file,
				'active'     => in_array( $file, $active, true ) || in_array( $file, $network, true ),
				'wporg'      => isset( $wporg[ $file ] ) || isset( $seen[ $slug ] ),
				'update'     => $updates[ $file ] ?? '',
				'update_uri' => (string) ( $data['UpdateURI'] ?? '' ),
				'parent'     => '',
			);
		}
		if ( $changed ) {
			update_site_option( self::SEEN_OPTION, $seen );
		}
		return $out;
	}

	/**
	 * @return list<array{key: string, type: string, slug: string, name: string, version: string, file: string, active: bool, wporg: bool, update: string, update_uri: string, parent: string}>
	 */
	public static function themes(): array {
		$transient = get_site_transient( 'update_themes' );
		$updates   = array();
		$wporg     = array();
		if ( is_object( $transient ) ) {
			foreach ( array( 'response', 'no_update' ) as $list_key ) {
				$list = isset( $transient->$list_key ) && is_array( $transient->$list_key ) ? $transient->$list_key : array();
				foreach ( $list as $stylesheet => $info ) {
					$info = (array) $info;
					// WordPress.org themes carry a wordpress.org URL in the update data.
					if ( str_contains( (string) ( $info['url'] ?? '' ), 'wordpress.org/themes/' ) ) {
						$wporg[ (string) $stylesheet ] = true;
					}
					if ( 'response' === $list_key && isset( $info['new_version'] ) ) {
						$updates[ (string) $stylesheet ] = (string) $info['new_version'];
					}
				}
			}
		}
		$current = get_stylesheet();
		$parent  = get_template();
		$out     = array();
		foreach ( wp_get_themes() as $stylesheet => $theme ) {
			$stylesheet = (string) $stylesheet;
			$out[]      = array(
				'key'        => 'theme:' . strtolower( $stylesheet ),
				'type'       => 'theme',
				'slug'       => strtolower( $stylesheet ),
				'name'       => wp_strip_all_tags( (string) $theme->get( 'Name' ) ),
				'version'    => (string) $theme->get( 'Version' ),
				'file'       => $stylesheet,
				'active'     => $stylesheet === $current || $stylesheet === $parent,
				'wporg'      => isset( $wporg[ $stylesheet ] ),
				'update'     => $updates[ $stylesheet ] ?? '',
				'update_uri' => (string) $theme->get( 'UpdateURI' ),
				'parent'     => (string) $theme->get( 'Template' ) !== $stylesheet ? (string) $theme->get( 'Template' ) : '',
			);
		}
		return $out;
	}

	/**
	 * Keys ("type:slug") of the inventory, for selecting records.
	 *
	 * @param list<array{key: string}> $items Inventory.
	 * @return array<string, true>
	 */
	public static function keys( array $items ): array {
		$out = array();
		foreach ( $items as $i ) {
			$out[ $i['key'] ] = true;
		}
		return $out;
	}
}
