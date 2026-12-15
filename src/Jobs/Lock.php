<?php
/**
 * Cross-request mutex built on the options table.
 *
 * add_option() is atomic (INSERT fails on a duplicate key), so only one request
 * can create the lock row. A TTL protects against locks orphaned by crashes.
 * Object caches are bypassed for the read path so stale cache entries cannot
 * produce two holders.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Jobs;

defined( 'ABSPATH' ) || exit;

final class Lock {

	private const PREFIX = 'nsolsm_lock_';

	private string $option;

	private string $token;

	private bool $held = false;

	public function __construct( string $name, private int $ttl = 120 ) {
		$this->option = self::PREFIX . sanitize_key( $name );
		$this->token  = wp_generate_password( 20, false );
	}

	public function acquire(): bool {
		global $wpdb;
		$value = $this->token . '|' . ( time() + $this->ttl );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Atomic insert is the point of this class.
		$inserted = $wpdb->query(
			$wpdb->prepare(
				"INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
				$this->option,
				$value
			)
		);
		if ( 1 === $inserted ) {
			$this->held = true;
			return true;
		}

		// Existing lock: take it over only if expired, using a conditional update.
		$current = $this->read();
		if ( null === $current ) {
			return false;
		}
		[ , $expires ] = array_pad( explode( '|', $current, 2 ), 2, '0' );
		if ( (int) $expires > time() ) {
			return false;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$updated    = $wpdb->query(
			$wpdb->prepare(
				"UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s",
				$value,
				$this->option,
				$current
			)
		);
		$this->held = 1 === $updated;
		if ( $this->held ) {
			wp_cache_delete( $this->option, 'options' );
		}
		return $this->held;
	}

	/**
	 * Extend the TTL while a long job is still working.
	 */
	public function heartbeat(): bool {
		global $wpdb;
		if ( ! $this->held ) {
			return false;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$updated = $wpdb->query(
			$wpdb->prepare(
				"UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value LIKE %s",
				$this->token . '|' . ( time() + $this->ttl ),
				$this->option,
				$wpdb->esc_like( $this->token . '|' ) . '%'
			)
		);
		return false !== $updated;
	}

	public function release(): void {
		global $wpdb;
		if ( ! $this->held ) {
			return;
		}
		// Only delete our own lock, never one taken over after expiry.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value LIKE %s",
				$this->option,
				$wpdb->esc_like( $this->token . '|' ) . '%'
			)
		);
		wp_cache_delete( $this->option, 'options' );
		$this->held = false;
	}

	public function is_held(): bool {
		return $this->held;
	}

	/**
	 * Is any request currently holding this named lock?
	 */
	public static function is_locked( string $name ): bool {
		$lock    = new self( $name );
		$current = $lock->read();
		if ( null === $current ) {
			return false;
		}
		[ , $expires ] = array_pad( explode( '|', $current, 2 ), 2, '0' );
		return (int) $expires > time();
	}

	public static function release_all(): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query(
			$wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( self::PREFIX ) . '%' )
		);
	}

	private function read(): ?string {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$value = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $this->option ) );
		return is_string( $value ) ? $value : null;
	}
}
