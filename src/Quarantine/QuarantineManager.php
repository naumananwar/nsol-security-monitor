<?php
/**
 * Quarantine and recovery workflow.
 *
 * Quarantine: check the target (blockers and warnings), copy the file into
 * the encrypted vault, verify the copy by decrypting it and comparing
 * SHA-256, record it, only then remove the original, and probe the site. If
 * the site worked before and fails afterwards, the file is put back
 * automatically.
 *
 * Restore: verify the vault copy, check the destination (inside WordPress,
 * folder still exists, not a symbolic link), detect conflicts with a file
 * that now exists at the path (that file is quarantined first, never
 * overwritten), refuse known malware without an explicit override, write to
 * a temporary file, verify it, then move it into place.
 *
 * Interrupted operations are recognised by their intermediate status
 * (pending, restoring) and finished or rolled back by reconcile().
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Quarantine;

use NsolSecurityMonitor\Core\Paths;

use NsolSecurityMonitor\Events\EventLogger;
use NsolSecurityMonitor\Events\EventTypes;
use NsolSecurityMonitor\Integrity\LineDiff;
use NsolSecurityMonitor\Integrity\SecretRedactor;
use NsolSecurityMonitor\Jobs\Lock;
use NsolSecurityMonitor\Scanner\Classification;
use NsolSecurityMonitor\Scanner\FindingRepository;
use NsolSecurityMonitor\Security\SafePath;
use NsolSecurityMonitor\Settings\Settings;

defined( 'ABSPATH' ) || exit;

final class QuarantineManager {

	public const CRON          = 'nsolsm_quarantine_maintenance';
	public const DOWNLOAD      = 'nsolsm_quarantine_download';
	public const EMERGENCY_OPT = 'nsolsm_emergency_restore';

	public const MAX_BYTES      = 64 * 1048576;
	public const AUTO_MIN_CONF  = 95;
	public const AUTO_MAX_FILES = 10;
	private const COMPARE_BYTES = 1048576;
	private const HISTORY_DAYS  = 365;
	private const STALE_SECONDS = 300;

	/** Confirmation codes that require an explicit acknowledgement. */
	public const CONFIRM_LOADED  = 'loaded';
	public const CONFIRM_MAIN    = 'main_file';
	public const CONFIRM_CHANGED = 'changed';
	public const CONFIRM_MALWARE = 'malware';
	public const CONFIRM_REPLACE = 'overwrite';

	private ?Vault $vault_instance = null;

	private ?OfficialSource $official_instance = null;

	private ?HealthCheck $health_instance = null;

	public function __construct(
		private QuarantineRepository $repo,
		private \Closure $vault_factory,
		private FindingRepository $findings,
		private \Closure $official_factory,
		private \Closure $health_factory,
		private Settings $settings,
		private EventLogger $logger
	) {}

	public function register(): void {
		add_action( 'nsolsm_scan_completed', array( $this, 'on_scan_completed' ), 10, 1 );
		add_action( self::CRON, array( $this, 'maintenance' ) );
		add_action( 'admin_post_' . self::DOWNLOAD, array( $this, 'handle_download' ) );
		if ( ! wp_next_scheduled( self::CRON ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON );
		}
		if ( defined( 'NSOLSM_RESTORE' ) ) {
			$this->emergency_restore();
			add_action( 'admin_notices', array( $this, 'emergency_notice' ) );
			add_action( 'network_admin_notices', array( $this, 'emergency_notice' ) );
		}
	}

	// ----- Checks -----

	/**
	 * Roots a quarantined or restored file may live in.
	 *
	 * @return list<string>
	 */
	public static function roots(): array {
		return Paths::site_roots();
	}

	/**
	 * Resolve a path from a request (absolute or relative to the WordPress folder).
	 */
	public function resolve_input( string $path ): ?string {
		$path = trim( wp_unslash( $path ) );
		if ( '' === $path || ! SafePath::is_syntactically_safe( $path ) ) {
			return null;
		}
		$norm = wp_normalize_path( $path );
		$abs  = str_starts_with( $norm, '/' ) || preg_match( '#^[a-zA-Z]:/#', $norm ) ? $norm : Paths::core_root() . '/' . ltrim( $norm, '/' );
		if ( is_link( $abs ) ) {
			return null;
		}
		$real = SafePath::resolve_within( $abs, self::roots() );
		return null === $real ? null : wp_normalize_path( $real );
	}

	/**
	 * Decide whether a file may be quarantined and what the administrator
	 * must know or confirm first.
	 *
	 * @param array<string, mixed>|null $finding Finding row, if any.
	 * @return array{allowed: bool, path: string, size: int, sha256: string, blockers: list<array{code: string, message: string}>, warnings: list<array{code: string, message: string, confirm: bool}>, official: array{label: string, kind: string, matches: bool}|null, classification: string}
	 */
	public function preflight( string $abs, ?array $finding = null ): array {
		$abs      = wp_normalize_path( $abs );
		$blockers = array();
		$warnings = array();
		$exists   = is_file( $abs ) && ! is_link( $abs );
		$size     = $exists ? (int) @filesize( $abs ) : 0; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file.
		$sha      = $exists ? (string) @hash_file( 'sha256', $abs ) : ''; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file.
		$block    = static function ( string $code, string $message ) use ( &$blockers ): void {
			$blockers[] = array(
				'code'    => $code,
				'message' => $message,
			);
		};
		$warn     = static function ( string $code, string $message, bool $confirm ) use ( &$warnings ): void {
			$warnings[] = array(
				'code'    => $code,
				'message' => $message,
				'confirm' => $confirm,
			);
		};

		$official = null;
		$loc      = $this->official()->locate( $abs );
		if ( null !== $loc ) {
			$official = array(
				'label'   => $loc['label'],
				'kind'    => $loc['kind'],
				'matches' => $exists && OfficialSource::file_matches( $abs, $loc ),
			);
		}

		$safe = null !== SafePath::resolve_within( $abs, self::roots() );
		if ( ! $exists || ! $safe ) {
			$block( 'missing', is_link( $abs ) ? __( 'Symbolic links are not quarantined. Remove the link itself if it is unwanted.', 'nsol-security-monitor' ) : __( 'The file does not exist (any more) or is outside the WordPress folder.', 'nsol-security-monitor' ) );
		} else {
			$base = strtolower( basename( $abs ) );
			if ( 'wp-config.php' === $base && ( Paths::wp_config_file() === $abs || in_array( dirname( $abs ), array( Paths::core_root(), dirname( Paths::core_root() ), Paths::home_root() ), true ) ) ) {
				$block( 'config', __( 'wp-config.php holds your database connection and keys; WordPress cannot run without it. Remove injected code from it manually (compare it with a backup) instead of quarantining it.', 'nsol-security-monitor' ) );
			}
			$own   = trailingslashit( wp_normalize_path( NSOLSM_DIR ) );
			$vault = $this->vault()->dir();
			if ( str_starts_with( $abs, $own ) ) {
				$block( 'self', __( 'NSOL Security Monitor does not quarantine its own files. If you suspect NSOL Security Monitor itself, delete the plugin and reinstall it from WordPress.org.', 'nsol-security-monitor' ) );
			} elseif ( null !== $vault && str_starts_with( $abs, trailingslashit( wp_normalize_path( $vault ) ) ) ) {
				$block( 'vault', __( 'This file is part of the quarantine folder.', 'nsol-security-monitor' ) );
			}
			if ( null !== $loc && 'core' === $loc['kind'] ) {
				if ( $official && $official['matches'] ) {
					$block( 'core_clean', __( 'This WordPress core file matches the official release; there is nothing to quarantine.', 'nsol-security-monitor' ) );
				} else {
					$block( 'core', __( 'This is a WordPress core file: removing it would break WordPress. To restore the original, re-install WordPress from Dashboard > Updates.', 'nsol-security-monitor' ) );
				}
			}
			if ( $size > self::MAX_BYTES ) {
				$block( 'too_large', __( 'Files larger than 64 MB are not quarantined. Remove or replace the file manually.', 'nsol-security-monitor' ) );
			}
			if ( ! wp_is_writable( dirname( $abs ) ) ) {
				$block( 'readonly', __( 'WordPress cannot remove files from this folder (no write permission), so the file cannot be quarantined.', 'nsol-security-monitor' ) );
			}
			if ( '' === $sha ) {
				$block( 'unreadable', __( 'The file cannot be read.', 'nsol-security-monitor' ) );
			}
			$active = $this->repo->active_for_path( $abs );
			if ( $active && in_array( $active['status'], array( 'pending', 'restoring' ), true ) ) {
				$block( 'busy', __( 'Another quarantine or restore of this file is in progress.', 'nsol-security-monitor' ) );
			}
		}
		if ( ! function_exists( 'sodium_crypto_secretstream_xchacha20poly1305_init_push' ) ) {
			$block( 'sodium', __( 'The libsodium functions needed to encrypt quarantined files are not available on this server.', 'nsol-security-monitor' ) );
		}

		if ( $exists && $safe ) {
			if ( in_array( $abs, array_map( 'wp_normalize_path', get_included_files() ), true ) ) {
				$warn( self::CONFIRM_LOADED, __( 'WordPress loads this file on every request. Removing it is likely to break your site or the plugin or theme that uses it. NSOL Security Monitor checks the site right afterwards and puts the file back automatically if the site stops working, but if this is infected plugin or theme code, replacing the plugin or theme with a clean copy is usually the better fix.', 'nsol-security-monitor' ), true );
			}
			$main = $this->main_file_of( $abs );
			if ( '' !== $main ) {
				$warn( self::CONFIRM_MAIN, $main, true );
			}
			if ( $finding && '' !== (string) ( $finding['file_hash'] ?? '' ) && '' !== $sha && ! hash_equals( (string) $finding['file_hash'], $sha ) ) {
				$warn( self::CONFIRM_CHANGED, __( 'The file has changed since it was scanned. The current version will be quarantined; consider scanning it again first.', 'nsol-security-monitor' ), true );
			}
			$classification = (string) ( $finding['classification'] ?? '' );
			if ( Classification::KNOWN_MALWARE !== $classification ) {
				$warn( 'uncertain', $finding ? __( 'This finding is not confirmed malware: heuristics and integrity checks can flag legitimate code. Quarantine keeps the file, so you can restore it if something stops working.', 'nsol-security-monitor' ) : __( 'No scan finding is linked to this file. Quarantine keeps the file, so you can restore it if something stops working.', 'nsol-security-monitor' ), false );
			}
			if ( null !== $loc && 'plugin' === $loc['kind'] && ! $official['matches'] ) {
				$warn( 'official_available', __( 'This file differs from the official WordPress.org release of the plugin. Re-installing the plugin restores the original files and keeps the plugin working.', 'nsol-security-monitor' ), false );
			}
		}

		return array(
			'allowed'        => ! $blockers,
			'path'           => SafePath::relative_to_abspath( $abs ),
			'size'           => $size,
			'sha256'         => $sha,
			'blockers'       => $blockers,
			'warnings'       => $warnings,
			'official'       => $official,
			'classification' => (string) ( $finding['classification'] ?? '' ),
		);
	}

	/**
	 * A warning message when the file is the main file of an active plugin or
	 * the functions.php / index.php of an active theme, else ''.
	 */
	private function main_file_of( string $abs ): string {
		$plugins = trailingslashit( Paths::plugins_dir() );
		if ( str_starts_with( $abs, $plugins ) ) {
			$basename = substr( $abs, strlen( $plugins ) );
			$active   = array_merge( (array) get_option( 'active_plugins', array() ), array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) );
			if ( in_array( $basename, $active, true ) ) {
				return __( 'This is the main file of an active plugin. WordPress will deactivate the plugin when the file is gone.', 'nsol-security-monitor' );
			}
		}
		foreach ( array_unique( array( get_stylesheet_directory(), get_template_directory() ) ) as $dir ) {
			$dir = trailingslashit( wp_normalize_path( $dir ) );
			if ( in_array( $abs, array( $dir . 'functions.php', $dir . 'index.php', $dir . 'style.css' ), true ) ) {
				return __( 'This is a core file of the active theme. Removing it can break the theme or make WordPress switch to another theme.', 'nsol-security-monitor' );
			}
		}
		return '';
	}

	// ----- Quarantine -----

	/**
	 * Quarantine a file.
	 *
	 * @param array<string, mixed>|null                                                                   $finding Finding row, if any.
	 * @param array{confirm?: list<string>, note?: string, reason?: string, user_id?: int, health?: bool} $opts Options.
	 * @return array<string, mixed>|\WP_Error Result with the record and health check.
	 */
	public function quarantine( string $abs, ?array $finding = null, array $opts = array() ): array|\WP_Error {
		$abs     = wp_normalize_path( $abs );
		$user_id = (int) ( $opts['user_id'] ?? get_current_user_id() );
		$reason  = (string) ( $opts['reason'] ?? 'manual' );
		$check   = $this->preflight( $abs, $finding );
		if ( ! $check['allowed'] ) {
			return $this->refuse( $abs, $check['blockers'][0]['message'] ?? '', 'blocked', $user_id, $check );
		}
		$need = array();
		foreach ( $check['warnings'] as $w ) {
			if ( $w['confirm'] && ! in_array( $w['code'], (array) ( $opts['confirm'] ?? array() ), true ) ) {
				$need[] = $w['code'];
			}
		}
		if ( $need ) {
			return new \WP_Error(
				'nsolsm_confirm_required',
				__( 'Please confirm the warnings before quarantining this file.', 'nsol-security-monitor' ),
				array(
					'status'    => 409,
					'confirm'   => $need,
					'preflight' => $check,
				)
			);
		}

		$lock = new Lock( 'quarantine', 120 );
		if ( ! $lock->acquire() ) {
			return new \WP_Error( 'nsolsm_busy', __( 'Another quarantine operation is running. Try again in a moment.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		try {
			$this->reconcile();
			$probe  = ( $opts['health'] ?? true ) && $this->may_affect_site( $abs, $check );
			$before = $probe ? $this->health()->run() : null;

			$result = $this->isolate( $abs, $finding, $reason, (string) ( $opts['note'] ?? '' ), $user_id );
			if ( is_wp_error( $result ) ) {
				$this->notify_failure( $abs, $result, $user_id, $reason );
				return $result;
			}
			$record = $result;
			$health = null;
			if ( null !== $before ) {
				$after  = $this->health()->run();
				$health = array(
					'before' => $before,
					'after'  => $after,
				);
				if ( HealthCheck::OK === $before['result'] && HealthCheck::BROKEN === $after['result'] ) {
					$rolled = $this->rollback( $record, $user_id, $after );
					return array(
						'record'      => $this->present( $this->repo->get( (int) $record['id'] ) ?? $record ),
						'rolled_back' => ! is_wp_error( $rolled ),
						'health'      => $health,
						'message'     => is_wp_error( $rolled ) ? $rolled->get_error_message() : __( 'The site returned errors after the file was removed, so it was put back automatically. The file is unchanged; replace the plugin or theme it belongs to with a clean copy, or deactivate it first and quarantine again.', 'nsol-security-monitor' ),
					);
				}
			}
			$this->logger->log(
				EventTypes::QUARANTINE_DONE,
				array(
					'user_id'     => $user_id,
					'severity'    => 'auto' === $reason ? EventTypes::SEVERITY_HIGH : EventTypes::SEVERITY_WARNING,
					'result'      => 'success',
					'object_type' => 'quarantine',
					'object_id'   => (string) $record['id'],
					'message'     => sprintf(
						/* translators: 1: file path, 2: quarantine code. */
						'auto' === $reason ? __( '%1$s was quarantined automatically (known malware, %2$s).', 'nsol-security-monitor' ) : __( '%1$s was quarantined (%2$s).', 'nsol-security-monitor' ),
						SafePath::relative_to_abspath( $abs ),
						self::code( $record )
					),
					'meta'        => array(
						'sha256' => $record['original_sha256'],
						'rule'   => $record['rule_id'],
						'reason' => $reason,
					),
				)
			);
			$this->logger->flush();
			return array(
				'record'      => $this->present( $record ),
				'rolled_back' => false,
				'health'      => $health,
				'message'     => null !== $health && HealthCheck::UNKNOWN === $health['after']['result'] ? __( 'The file was quarantined. NSOL Security Monitor could not check your site over loopback afterwards; open your site to make sure it still works.', 'nsol-security-monitor' ) : __( 'The file was quarantined and the quarantined copy verified.', 'nsol-security-monitor' ),
			);
		} finally {
			$lock->release();
		}
	}

	/**
	 * Copy into the vault, verify, record, remove the original. No policy checks.
	 *
	 * @param array<string, mixed>|null $finding Finding row.
	 * @return array<string, mixed>|\WP_Error Record.
	 */
	private function isolate( string $abs, ?array $finding, string $reason, string $note, int $user_id ): array|\WP_Error {
		clearstatcache( true, $abs );
		$sha   = (string) @hash_file( 'sha256', $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file handled below.
		$size  = (int) @filesize( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file.
		$perms = (int) @fileperms( $abs ) & 0777; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file.
		$mtime = (int) @filemtime( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file.
		if ( '' === $sha ) {
			return new \WP_Error( 'nsolsm_unreadable', __( 'The file could not be read.', 'nsol-security-monitor' ) );
		}
		$uuid     = wp_generate_uuid4();
		$evidence = $finding ? array(
			'finding_id'     => (int) $finding['id'],
			'title'          => (string) ( $finding['title'] ?? '' ),
			'rule_id'        => (string) ( $finding['rule_id'] ?? '' ),
			'method'         => (string) ( $finding['method'] ?? '' ),
			'classification' => (string) ( $finding['classification'] ?? '' ),
			'confidence'     => (int) ( $finding['confidence'] ?? 0 ),
			'severity'       => (int) ( $finding['severity'] ?? 0 ),
			'detected'       => (string) ( $finding['last_seen'] ?? '' ),
			'detected_hash'  => (string) ( $finding['file_hash'] ?? '' ),
			'excerpt'        => self::evidence_excerpt( $finding ),
		) : array();
		$meta     = array(
			'v'              => 1,
			'uuid'           => $uuid,
			'path'           => $abs,
			'relative'       => SafePath::relative_to_abspath( $abs ),
			'sha256'         => $sha,
			'size'           => $size,
			'perms'          => $perms,
			'mtime'          => $mtime,
			'quarantined_at' => time(),
			'reason'         => $reason,
			'evidence'       => $evidence,
			'site'           => home_url(),
		);
		$stored   = $this->vault()->store( $abs, $meta );
		if ( is_wp_error( $stored ) ) {
			return $stored;
		}
		// Verify the vault copy by decrypting it.
		$verify = $this->vault()->read( $stored['file'] );
		if ( is_wp_error( $verify ) || ! hash_equals( $sha, $verify['sha256'] ) || ! hash_equals( $sha, $stored['sha256'] ) ) {
			$this->vault()->delete( $stored['file'] );
			return new \WP_Error( 'nsolsm_verify_failed', __( 'The quarantined copy could not be verified (the file may have changed while it was copied). The original was not touched.', 'nsol-security-monitor' ) );
		}
		$id = $this->repo->insert(
			array(
				'uuid'            => $uuid,
				'original_path'   => $abs,
				'path_hash'       => sha1( $abs ),
				'original_sha256' => $sha,
				'original_size'   => $size,
				'original_perms'  => $perms,
				'original_mtime'  => $mtime,
				'vault_file'      => $stored['file'],
				'vault_sha256'    => $stored['vault_sha256'],
				'finding_id'      => $finding ? (int) $finding['id'] : 0,
				'classification'  => (string) ( $finding['classification'] ?? '' ),
				'rule_id'         => mb_substr( (string) ( $finding['rule_id'] ?? '' ), 0, 64 ),
				'severity'        => (int) ( $finding['severity'] ?? 0 ),
				'reason'          => $reason,
				'evidence'        => $evidence,
				'note'            => mb_substr( sanitize_text_field( $note ), 0, 191 ),
				'status'          => 'pending',
				'created_by'      => $user_id,
			)
		);
		if ( 0 === $id ) {
			$this->vault()->delete( $stored['file'] );
			return new \WP_Error( 'nsolsm_db', __( 'The quarantine record could not be saved. The original was not touched.', 'nsol-security-monitor' ) );
		}
		// The file must not have changed between copying and removing it.
		clearstatcache( true, $abs );
		if ( ! hash_equals( $sha, (string) @hash_file( 'sha256', $abs ) ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Vanished file handled as changed.
			$this->repo->transition( $id, 'pending', 'cancelled' );
			$this->vault()->delete( $stored['file'] );
			$this->repo->log( $id, 'quarantine', 'failed', $abs, __( 'The file changed while it was being quarantined; nothing was removed.', 'nsol-security-monitor' ), array(), $user_id );
			return new \WP_Error( 'nsolsm_changed', __( 'The file changed while it was being quarantined; nothing was removed. Scan it again.', 'nsol-security-monitor' ) );
		}
		wp_delete_file( $abs );
		clearstatcache( true, $abs );
		if ( file_exists( $abs ) ) {
			$this->repo->transition( $id, 'pending', 'cancelled' );
			$this->vault()->delete( $stored['file'] );
			$this->repo->log( $id, 'quarantine', 'failed', $abs, __( 'The original file could not be removed (permissions). The quarantined copy was discarded.', 'nsol-security-monitor' ), array(), $user_id );
			return new \WP_Error( 'nsolsm_remove_failed', __( 'The original file could not be removed (permissions). Nothing was changed.', 'nsol-security-monitor' ) );
		}
		$this->repo->transition( $id, 'pending', 'quarantined' );
		$this->findings->set_status_for_path( $abs, array( 'open', 'ignored', 'false_positive' ), 'quarantined', $user_id );
		$this->repo->log(
			$id,
			'quarantine',
			'success',
			$abs,
			'auto' === $reason ? __( 'Quarantined automatically (known malware policy). Copy verified.', 'nsol-security-monitor' ) : ( 'replaced' === $reason ? __( 'Quarantined before replacement. Copy verified.', 'nsol-security-monitor' ) : __( 'Quarantined. Copy verified.', 'nsol-security-monitor' ) ),
			array(
				'sha256' => $sha,
				'size'   => $size,
			),
			$user_id
		);
		return $this->repo->get( $id ) ?? array();
	}

	/**
	 * Put a just-quarantined file back because the site broke.
	 *
	 * @param array<string, mixed> $record Record.
	 * @param array<string, mixed> $after  Health result.
	 */
	private function rollback( array $record, int $user_id, array $after ): bool|\WP_Error {
		$id = (int) $record['id'];
		if ( ! $this->repo->transition( $id, 'quarantined', 'restoring' ) ) {
			return new \WP_Error( 'nsolsm_state', __( 'The quarantine could not be rolled back automatically. Restore the file from the Quarantine screen.', 'nsol-security-monitor' ) );
		}
		$written = $this->write_back( $record, (string) $record['original_path'] );
		if ( is_wp_error( $written ) ) {
			$this->repo->transition( $id, 'restoring', 'quarantined' );
			$this->repo->log( $id, 'rollback', 'failed', (string) $record['original_path'], $written->get_error_message(), array( 'health' => $after ), $user_id );
			return $written;
		}
		$this->repo->transition(
			$id,
			'restoring',
			'restored',
			array(
				'restored_by' => $user_id,
				'restored_at' => time(),
				'note'        => __( 'Rolled back automatically: the site failed after removal.', 'nsol-security-monitor' ),
			)
		);
		$this->findings->set_status_for_path( (string) $record['original_path'], array( 'quarantined' ), 'open', 0 );
		$this->repo->log( $id, 'rollback', 'success', (string) $record['original_path'], __( 'The site returned server errors after the file was removed; the file was put back automatically.', 'nsol-security-monitor' ), array( 'health' => $after ), $user_id );
		$this->logger->log(
			EventTypes::QUARANTINE_ROLLBACK,
			array(
				'user_id'     => $user_id,
				'severity'    => EventTypes::SEVERITY_HIGH,
				'result'      => 'failure',
				'object_type' => 'quarantine',
				'object_id'   => (string) $id,
				/* translators: %s: file path. */
				'message'     => sprintf( __( 'Quarantine of %s was rolled back because the site returned server errors without it.', 'nsol-security-monitor' ), SafePath::relative_to_abspath( (string) $record['original_path'] ) ),
				'meta'        => array( 'reason' => (string) ( $record['reason'] ?? 'manual' ) ),
			)
		);
		$this->logger->flush();
		return true;
	}

	/**
	 * Only PHP-like files in code locations can break a site when removed.
	 *
	 * @param array<string, mixed> $check Preflight result.
	 */
	private function may_affect_site( string $abs, array $check ): bool {
		foreach ( $check['warnings'] as $w ) {
			if ( in_array( $w['code'], array( self::CONFIRM_LOADED, self::CONFIRM_MAIN ), true ) ) {
				return true;
			}
		}
		$ext = strtolower( pathinfo( $abs, PATHINFO_EXTENSION ) );
		if ( in_array( strtolower( basename( $abs ) ), array( '.htaccess', '.user.ini', 'php.ini' ), true ) ) {
			return true;
		}
		if ( ! in_array( $ext, array( 'php', 'phtml', 'inc', 'php5', 'php7', 'php8' ), true ) ) {
			return false;
		}
		$uploads = wp_get_upload_dir();
		return ! str_starts_with( $abs, trailingslashit( wp_normalize_path( (string) $uploads['basedir'] ) ) );
	}

	// ----- Restore -----

	/**
	 * What a restore would do.
	 *
	 * @param array<string, mixed> $record Record.
	 * @return array{allowed: bool, blockers: list<array{code: string, message: string}>, warnings: list<array{code: string, message: string, confirm: bool}>, conflict: array<string, mixed>|null, identical: bool, verified: bool}
	 */
	public function restore_preflight( array $record ): array {
		$blockers  = array();
		$warnings  = array();
		$conflict  = null;
		$identical = false;
		$verified  = false;
		$block     = static function ( string $code, string $message ) use ( &$blockers ): void {
			$blockers[] = array(
				'code'    => $code,
				'message' => $message,
			);
		};

		if ( 'quarantined' !== $record['status'] ) {
			$block( 'status', __( 'Only files that are currently in quarantine can be restored.', 'nsol-security-monitor' ) );
		} else {
			$integrity = $this->check_integrity( $record );
			$verified  = true === $integrity;
			if ( true !== $integrity ) {
				$block( 'integrity', $integrity );
			}
			$path = (string) $record['original_path'];
			$dest = SafePath::is_syntactically_safe( $path ) ? SafePath::resolve_new_within( $path, self::roots() ) : null;
			if ( null === $dest || wp_normalize_path( $dest ) !== wp_normalize_path( $path ) ) {
				$block( 'destination', is_dir( dirname( $path ) ) ? __( 'The original location is no longer inside the WordPress folder.', 'nsol-security-monitor' ) : __( 'The original folder no longer exists (was the plugin or theme removed or updated?). Restoring would recreate a lone file, so it is not done; download the file instead if you need it.', 'nsol-security-monitor' ) );
			} elseif ( is_link( $path ) || is_dir( $path ) ) {
				$block( 'destination', __( 'Something other than a regular file (a folder or symbolic link) now exists at the original location.', 'nsol-security-monitor' ) );
			} elseif ( ! wp_is_writable( dirname( $path ) ) ) {
				$block( 'readonly', __( 'WordPress cannot write to the original folder.', 'nsol-security-monitor' ) );
			} elseif ( is_file( $path ) ) {
				$current = (string) @hash_file( 'sha256', $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file.
				if ( '' !== $current && hash_equals( (string) $record['original_sha256'], $current ) ) {
					$identical = true;
				} else {
					$mtime      = (int) @filemtime( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file.
					$conflict   = array(
						'size'     => (int) @filesize( $path ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file.
						'modified' => $mtime ? gmdate( 'c', $mtime ) : null,
						'sha256'   => $current,
						'newer'    => $mtime > (int) $record['created_at'],
					);
					$warnings[] = array(
						'code'    => self::CONFIRM_REPLACE,
						'message' => $conflict['newer'] ? __( 'A newer file now exists at the original location (for example from an update or a reinstall). Restoring replaces it; the newer file is quarantined first, so nothing is lost. Compare the two before deciding.', 'nsol-security-monitor' ) : __( 'A different file now exists at the original location. Restoring replaces it; that file is quarantined first, so nothing is lost.', 'nsol-security-monitor' ),
						'confirm' => true,
					);
				}
			}
			if ( Classification::KNOWN_MALWARE === $record['classification'] ) {
				$warnings[] = array(
					'code'    => self::CONFIRM_MALWARE,
					'message' => __( 'This file matched a known malware signature. Restoring it puts malicious code back on your site. Only continue if you have verified that the detection is wrong.', 'nsol-security-monitor' ),
					'confirm' => true,
				);
			}
		}
		return array(
			'allowed'   => ! $blockers,
			'blockers'  => $blockers,
			'warnings'  => $warnings,
			'conflict'  => $conflict,
			'identical' => $identical,
			'verified'  => $verified,
		);
	}

	/**
	 * Restore a quarantined file to its original location.
	 *
	 * @param array{confirm?: list<string>, false_positive?: bool, user_id?: int, via?: string} $opts Options.
	 * @return array<string, mixed>|\WP_Error
	 */
	public function restore( int $id, array $opts = array() ): array|\WP_Error {
		$user_id = (int) ( $opts['user_id'] ?? get_current_user_id() );
		$record  = $this->repo->get( $id );
		if ( ! $record ) {
			return new \WP_Error( 'nsolsm_not_found', __( 'Quarantine record not found.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		$path  = (string) $record['original_path'];
		$check = $this->restore_preflight( $record );
		if ( ! $check['allowed'] ) {
			$this->repo->log( $id, 'restore', 'blocked', $path, $check['blockers'][0]['message'] ?? '', array(), $user_id, (string) ( $opts['via'] ?? '' ) );
			return new \WP_Error(
				'nsolsm_restore_blocked',
				$check['blockers'][0]['message'] ?? __( 'The file cannot be restored.', 'nsol-security-monitor' ),
				array(
					'status'    => 409,
					'preflight' => $check,
				)
			);
		}
		$need = array();
		foreach ( $check['warnings'] as $w ) {
			if ( $w['confirm'] && ! in_array( $w['code'], (array) ( $opts['confirm'] ?? array() ), true ) ) {
				$need[] = $w['code'];
			}
		}
		if ( $need ) {
			return new \WP_Error(
				'nsolsm_confirm_required',
				__( 'Please confirm the warnings before restoring this file.', 'nsol-security-monitor' ),
				array(
					'status'    => 409,
					'confirm'   => $need,
					'preflight' => $check,
				)
			);
		}

		$lock = new Lock( 'quarantine', 120 );
		if ( ! $lock->acquire() ) {
			return new \WP_Error( 'nsolsm_busy', __( 'Another quarantine operation is running. Try again in a moment.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		try {
			if ( ! $this->repo->transition( $id, 'quarantined', 'restoring' ) ) {
				return new \WP_Error( 'nsolsm_state', __( 'This file is no longer in quarantine.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
			}
			$replaced = null;
			if ( null !== $check['conflict'] ) {
				$replaced = $this->isolate( $path, null, 'replaced', __( 'Replaced by a restore from quarantine.', 'nsol-security-monitor' ), $user_id );
				if ( is_wp_error( $replaced ) ) {
					$this->repo->transition( $id, 'restoring', 'quarantined' );
					$this->fail_restore( $record, $replaced, $user_id, $opts );
					return $replaced;
				}
			}
			if ( ! $check['identical'] ) {
				$written = $this->write_back( $record, $path );
				if ( is_wp_error( $written ) ) {
					$this->repo->transition( $id, 'restoring', 'quarantined' );
					if ( is_array( $replaced ) ) {
						$this->write_back( $replaced, $path );
						$this->repo->transition( (int) $replaced['id'], 'quarantined', 'restored' );
					}
					$this->fail_restore( $record, $written, $user_id, $opts );
					return $written;
				}
			}
			$this->repo->transition(
				$id,
				'restoring',
				'restored',
				array(
					'restored_by' => $user_id,
					'restored_at' => time(),
				)
			);
			$malware = in_array( self::CONFIRM_MALWARE, (array) ( $opts['confirm'] ?? array() ), true ) && Classification::KNOWN_MALWARE === $record['classification'];
			$fp      = ! empty( $opts['false_positive'] );
			if ( $fp ) {
				$this->findings->set_status_for_path( $path, array( 'quarantined', 'open' ), 'false_positive', $user_id );
				if ( (int) $record['finding_id'] > 0 ) {
					$this->findings->set_file_hash( (int) $record['finding_id'], (string) $record['original_sha256'] );
				}
			} else {
				$this->findings->set_status_for_path( $path, array( 'quarantined' ), 'open', $user_id );
			}
			$details = array(
				'sha256'           => $record['original_sha256'],
				'false_positive'   => $fp,
				'malware_override' => $malware,
				'replaced'         => is_array( $replaced ) ? self::code( $replaced ) : null,
			);
			$message = $check['identical'] ? __( 'The identical file was already back in place; the record was marked as restored.', 'nsol-security-monitor' ) : __( 'Restored to the original location. Hash verified.', 'nsol-security-monitor' );
			if ( is_array( $replaced ) ) {
				/* translators: %s: quarantine code. */
				$message .= ' ' . sprintf( __( 'The file that was there was quarantined first (%s).', 'nsol-security-monitor' ), self::code( $replaced ) );
			}
			if ( $malware ) {
				$message .= ' ' . __( 'Restored despite a known malware detection (administrator override).', 'nsol-security-monitor' );
			}
			$this->repo->log( $id, 'restore', 'success', $path, $message, $details, $user_id, (string) ( $opts['via'] ?? '' ) );
			$this->logger->log(
				EventTypes::RECOVERY_DONE,
				array(
					'user_id'     => $user_id,
					'severity'    => $malware ? EventTypes::SEVERITY_CRITICAL : EventTypes::SEVERITY_WARNING,
					'result'      => 'success',
					'object_type' => 'quarantine',
					'object_id'   => (string) $id,
					'message'     => sprintf(
						/* translators: 1: file path, 2: quarantine code. */
						$malware ? __( '%1$s (%2$s) was restored from quarantine despite a known malware detection.', 'nsol-security-monitor' ) : __( '%1$s (%2$s) was restored from quarantine.', 'nsol-security-monitor' ),
						SafePath::relative_to_abspath( $path ),
						self::code( $record )
					),
					'meta'        => $details,
				)
			);
			$this->logger->flush();
			return array(
				'record'  => $this->present( $this->repo->get( $id ) ?? $record ),
				'message' => $message,
			);
		} finally {
			$lock->release();
		}
	}

	/**
	 * Decrypt into a temporary file next to the destination, verify, move into place.
	 *
	 * @param array<string, mixed> $record Record.
	 */
	private function write_back( array $record, string $path ): bool|\WP_Error {
		$dir = dirname( $path );
		$tmp = $dir . '/.nsolsm-restore-' . strtolower( wp_generate_password( 12, false ) );
		$res = $this->vault()->extract( (string) $record['vault_file'], $tmp );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		if ( ! hash_equals( (string) $record['original_sha256'], $res['sha256'] ) || ! hash_equals( (string) $record['original_sha256'], (string) hash_file( 'sha256', $tmp ) ) ) {
			wp_delete_file( $tmp );
			return new \WP_Error( 'nsolsm_verify_failed', __( 'The restored file did not match the original hash, so it was not put in place.', 'nsol-security-monitor' ) );
		}
		$perms = (int) $record['original_perms'];
		@chmod( $tmp, $perms > 0 ? ( $perms & 0777 ) : 0644 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Best effort.
		if ( (int) $record['original_mtime'] > 0 ) {
			@touch( $tmp, (int) $record['original_mtime'] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_touch -- Best effort.
		}
		if ( ! @rename( $tmp, $path ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.rename_rename -- Atomic move into place.
			wp_delete_file( $tmp );
			return new \WP_Error( 'nsolsm_write_failed', __( 'The restored file could not be moved into place.', 'nsol-security-monitor' ) );
		}
		clearstatcache( true, $path );
		return true;
	}

	/**
	 * @param array<string, mixed> $record Record.
	 * @param array<string, mixed> $opts   Options.
	 */
	private function fail_restore( array $record, \WP_Error $error, int $user_id, array $opts ): void {
		$this->repo->log( (int) $record['id'], 'restore', 'failed', (string) $record['original_path'], $error->get_error_message(), array(), $user_id, (string) ( $opts['via'] ?? '' ) );
		$this->logger->log(
			EventTypes::RECOVERY_FAILED,
			array(
				'user_id'     => $user_id,
				'severity'    => EventTypes::SEVERITY_HIGH,
				'result'      => 'failure',
				'object_type' => 'quarantine',
				'object_id'   => (string) $record['id'],
				/* translators: 1: file path, 2: error. */
				'message'     => sprintf( __( 'Restoring %1$s failed: %2$s', 'nsol-security-monitor' ), SafePath::relative_to_abspath( (string) $record['original_path'] ), $error->get_error_message() ),
			)
		);
		$this->logger->flush();
	}

	// ----- Delete, verify, compare, download -----

	/**
	 * Permanently delete the vault copy (the record and history are kept).
	 *
	 * @return array{record: array<string, mixed>}|\WP_Error
	 */
	public function delete( int $id, int $user_id = 0 ): array|\WP_Error {
		$user_id = $user_id ? $user_id : get_current_user_id();
		$record  = $this->repo->get( $id );
		if ( ! $record ) {
			return new \WP_Error( 'nsolsm_not_found', __( 'Quarantine record not found.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		if ( ! in_array( $record['status'], array( 'quarantined', 'restored' ), true ) ) {
			return new \WP_Error( 'nsolsm_state', __( 'This quarantined copy cannot be deleted in its current state.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		if ( ! $this->vault()->delete( (string) $record['vault_file'] ) ) {
			$this->repo->log( $id, 'delete', 'failed', (string) $record['original_path'], __( 'The quarantined copy could not be deleted.', 'nsol-security-monitor' ), array(), $user_id );
			return new \WP_Error( 'nsolsm_delete_failed', __( 'The quarantined copy could not be deleted.', 'nsol-security-monitor' ) );
		}
		$this->repo->transition(
			$id,
			(string) $record['status'],
			'deleted',
			array(
				'deleted_by' => $user_id,
				'deleted_at' => time(),
			)
		);
		if ( 'quarantined' === $record['status'] ) {
			$this->findings->set_status_for_path( (string) $record['original_path'], array( 'quarantined' ), 'resolved', $user_id );
		}
		$this->repo->log( $id, 'delete', 'success', (string) $record['original_path'], __( 'The quarantined copy was permanently deleted. The record is kept.', 'nsol-security-monitor' ), array(), $user_id );
		$this->logger->log(
			EventTypes::QUARANTINE_DELETED,
			array(
				'user_id'     => $user_id,
				'severity'    => EventTypes::SEVERITY_WARNING,
				'result'      => 'success',
				'object_type' => 'quarantine',
				'object_id'   => (string) $id,
				/* translators: 1: file path, 2: quarantine code. */
				'message'     => sprintf( __( 'The quarantined copy of %1$s (%2$s) was permanently deleted.', 'nsol-security-monitor' ), SafePath::relative_to_abspath( (string) $record['original_path'] ), self::code( $record ) ),
			)
		);
		$this->logger->flush();
		return array( 'record' => $this->present( $this->repo->get( $id ) ?? $record ) );
	}

	/**
	 * Check a vault copy: present, unchanged, decrypts, matches the original hash.
	 *
	 * @param array<string, mixed> $record Record.
	 * @return true|string True or the problem.
	 */
	public function check_integrity( array $record ): bool|string {
		$file = (string) $record['vault_file'];
		if ( ! $this->vault()->exists( $file ) ) {
			return __( 'The quarantined copy is missing from the quarantine folder.', 'nsol-security-monitor' );
		}
		if ( ! hash_equals( (string) $record['vault_sha256'], $this->vault()->hash( $file ) ) ) {
			return __( 'The quarantined copy was changed after it was stored.', 'nsol-security-monitor' );
		}
		$read = $this->vault()->read( $file );
		if ( is_wp_error( $read ) ) {
			return $read->get_error_message();
		}
		if ( ! hash_equals( (string) $record['original_sha256'], $read['sha256'] ) ) {
			return __( 'The quarantined copy does not match the original hash.', 'nsol-security-monitor' );
		}
		return true;
	}

	/**
	 * @return array{ok: bool, message: string}|\WP_Error
	 */
	public function verify( int $id, int $user_id = 0 ): array|\WP_Error {
		$record = $this->repo->get( $id );
		if ( ! $record ) {
			return new \WP_Error( 'nsolsm_not_found', __( 'Quarantine record not found.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		if ( ! in_array( $record['status'], array( 'quarantined', 'restored' ), true ) ) {
			return new \WP_Error( 'nsolsm_state', __( 'There is no quarantined copy to verify.', 'nsol-security-monitor' ), array( 'status' => 409 ) );
		}
		$res = $this->check_integrity( $record );
		$ok  = true === $res;
		$msg = $ok ? __( 'The quarantined copy is intact and matches the original SHA-256 hash.', 'nsol-security-monitor' ) : (string) $res;
		$this->repo->log( $id, 'verify', $ok ? 'success' : 'failed', (string) $record['original_path'], $msg, array(), $user_id ? $user_id : get_current_user_id() );
		return array(
			'ok'      => $ok,
			'message' => $msg,
		);
	}

	/**
	 * Compare the quarantined copy with the file now at the original location
	 * (or the official copy). Text only, redacted, never rendered as HTML.
	 *
	 * @return array<string, mixed>|\WP_Error Same shape as the integrity comparison.
	 */
	public function compare( int $id, string $against, int $user_id = 0 ): array|\WP_Error {
		$record = $this->repo->get( $id );
		if ( ! $record || ! in_array( $record['status'], array( 'quarantined', 'restored' ), true ) ) {
			return new \WP_Error( 'nsolsm_not_found', __( 'There is no quarantined copy to compare.', 'nsol-security-monitor' ), array( 'status' => 404 ) );
		}
		$path = (string) $record['original_path'];
		$out  = array(
			'left'          => null,
			'right'         => null,
			'diff'          => null,
			'lines'         => null,
			'redacted'      => false,
			'notes'         => array(),
			'too_different' => false,
		);
		$left = $this->vault()->contents( (string) $record['vault_file'], self::COMPARE_BYTES );
		if ( is_wp_error( $left ) ) {
			return $left;
		}
		if ( str_contains( substr( $left, 0, 8192 ), "\0" ) ) {
			$out['notes'][] = __( 'The quarantined file is binary; only text files can be compared.', 'nsol-security-monitor' );
			return $out;
		}
		$red             = SecretRedactor::redact( $left, $path );
		$left            = $red['content'];
		$out['left']     = array(
			'label'  => __( 'Quarantined copy', 'nsol-security-monitor' ),
			'source' => 'copy',
		);
		$out['redacted'] = $red['count'] > 0;

		$right = null;
		if ( 'official' === $against ) {
			$loc  = $this->official()->locate( $path );
			$body = null === $loc ? new \WP_Error( 'nsolsm_no_official', __( 'No official copy is available for this file.', 'nsol-security-monitor' ) ) : $this->official()->fetch( $loc );
			if ( is_wp_error( $body ) ) {
				$out['notes'][] = $body->get_error_message();
				$out['right']   = array(
					'label'  => __( 'No official copy', 'nsol-security-monitor' ),
					'source' => 'none',
				);
			} else {
				$right        = $body;
				$out['right'] = array(
					'label'  => __( 'Official WordPress.org version', 'nsol-security-monitor' ),
					'source' => 'official',
				);
			}
		} elseif ( is_file( $path ) && ! is_link( $path ) ) {
			$size = (int) @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file.
			$raw  = $size <= self::COMPARE_BYTES ? @file_get_contents( $path ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file, read-only.
			if ( ! is_string( $raw ) ) {
				$out['notes'][] = __( 'The current file is larger than 1 MB or cannot be read.', 'nsol-security-monitor' );
			} elseif ( str_contains( substr( $raw, 0, 8192 ), "\0" ) ) {
				$out['notes'][] = __( 'The current file is binary; only text files can be compared.', 'nsol-security-monitor' );
			} else {
				$red2            = SecretRedactor::redact( $raw, $path );
				$right           = $red2['content'];
				$out['right']    = array(
					'label'  => __( 'Current file at the original location', 'nsol-security-monitor' ),
					'source' => 'file',
				);
				$out['redacted'] = $out['redacted'] || $red2['count'] > 0;
			}
		} else {
			$out['notes'][] = __( 'No file exists at the original location. The quarantined copy is shown in full.', 'nsol-security-monitor' );
			$out['right']   = array(
				'label'  => __( 'No file at the original location', 'nsol-security-monitor' ),
				'source' => 'none',
			);
		}

		if ( null !== $right ) {
			$diff                 = LineDiff::compare( $left, $right );
			$out['diff']          = $diff;
			$out['too_different'] = $diff['too_different'];
			if ( $diff['too_different'] ) {
				$out['notes'][] = __( 'The versions differ too much to compare line by line. The quarantined copy is shown in full.', 'nsol-security-monitor' );
				$out['lines']   = LineDiff::as_lines( $left );
			}
		} else {
			$out['lines'] = LineDiff::as_lines( $left );
		}
		$this->repo->log( $id, 'compare', 'success', $path, __( 'The quarantined copy was viewed in the comparison.', 'nsol-security-monitor' ), array( 'against' => $against ), $user_id ? $user_id : get_current_user_id() );
		return $out;
	}

	public function download_url( int $id ): string {
		return add_query_arg(
			array(
				'action'   => self::DOWNLOAD,
				'id'       => $id,
				'_wpnonce' => wp_create_nonce( self::DOWNLOAD . '_' . $id ),
			),
			admin_url( 'admin-post.php' )
		);
	}

	/**
	 * Stream a quarantined file as an attachment (zipped when possible), never rendered.
	 */
	public function handle_download(): void {
		$id = isset( $_GET['id'] ) ? absint( $_GET['id'] ) : 0;
		if ( ! current_user_can( \NsolSecurityMonitor\Core\Capabilities::QUARANTINE ) ) {
			wp_die( esc_html__( 'You are not allowed to download quarantined files.', 'nsol-security-monitor' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( self::DOWNLOAD . '_' . $id );
		$record = $this->repo->get( $id );
		if ( ! $record || ! in_array( $record['status'], array( 'quarantined', 'restored' ), true ) ) {
			wp_die( esc_html__( 'There is no quarantined copy to download.', 'nsol-security-monitor' ), '', array( 'response' => 404 ) );
		}
		$integrity = $this->check_integrity( $record );
		if ( true !== $integrity ) {
			wp_die( esc_html( (string) $integrity ), '', array( 'response' => 409 ) );
		}
		$name  = sanitize_file_name( basename( (string) $record['original_path'] ) );
		$name  = '' !== $name ? $name : 'file';
		$tmp   = wp_tempnam( 'nsolsm-q' );
		$plain = $tmp . '.bin';
		// The decrypted copy must not outlive this request, even if the
		// browser disconnects or PHP stops during the download.
		$cleanup = static function () use ( $tmp, $plain ): void {
			foreach ( array( $tmp, $plain, $tmp . '.zip' ) as $f ) {
				if ( file_exists( $f ) ) {
					wp_delete_file( $f );
				}
			}
		};
		register_shutdown_function( $cleanup );
		ignore_user_abort( true );
		$res = $this->vault()->extract( (string) $record['vault_file'], $plain );
		if ( is_wp_error( $res ) ) {
			$cleanup();
			wp_die( esc_html( $res->get_error_message() ), '', array( 'response' => 500 ) );
		}
		$send     = $plain;
		$filename = $name . '.quarantined';
		if ( class_exists( '\ZipArchive' ) ) {
			$zip_path = $tmp . '.zip';
			$zip      = new \ZipArchive();
			if ( true === $zip->open( $zip_path, \ZipArchive::CREATE | \ZipArchive::OVERWRITE ) && $zip->addFile( $plain, $name ) && $zip->close() ) {
				$send     = $zip_path;
				$filename = $name . '-' . self::code( $record ) . '.zip';
			}
		}
		$this->repo->log( $id, 'download', 'success', (string) $record['original_path'], __( 'The quarantined file was downloaded.', 'nsol-security-monitor' ), array(), get_current_user_id() );
		$this->logger->log(
			EventTypes::QUARANTINE_DOWNLOADED,
			array(
				'severity'    => EventTypes::SEVERITY_WARNING,
				'result'      => 'success',
				'object_type' => 'quarantine',
				'object_id'   => (string) $id,
				/* translators: %s: file path. */
				'message'     => sprintf( __( 'The quarantined copy of %s was downloaded.', 'nsol-security-monitor' ), SafePath::relative_to_abspath( (string) $record['original_path'] ) ),
			)
		);
		$this->logger->flush();

		nocache_headers();
		header( 'Content-Type: application/octet-stream' );
		header( 'Content-Disposition: attachment; filename="' . str_replace( array( '"', "\r", "\n" ), '', $filename ) . '"' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Content-Security-Policy: sandbox' );
		header( 'Content-Length: ' . (string) filesize( $send ) );
		readfile( $send ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile -- Streaming a download.
		$cleanup();
		exit;
	}

	// ----- Maintenance and recovery -----

	/**
	 * Finish or roll back operations interrupted by a timeout or crash.
	 *
	 * @return int Records repaired.
	 */
	public function reconcile( int $older_than = self::STALE_SECONDS ): int {
		$n = 0;
		foreach ( $this->repo->interrupted( time() - $older_than ) as $record ) {
			$id   = (int) $record['id'];
			$path = (string) $record['original_path'];
			clearstatcache( true, $path );
			$current = is_file( $path ) ? (string) @hash_file( 'sha256', $path ) : ''; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable file.
			$same    = '' !== $current && hash_equals( (string) $record['original_sha256'], $current );
			if ( 'pending' === $record['status'] ) {
				if ( $same ) {
					// Never removed: the original is intact, drop the copy.
					$this->repo->transition( $id, 'pending', 'cancelled' );
					$this->vault()->delete( (string) $record['vault_file'] );
					$this->repo->log( $id, 'recover', 'success', $path, __( 'An interrupted quarantine was rolled back: the original file was never removed.', 'nsol-security-monitor' ) );
				} else {
					$this->repo->transition( $id, 'pending', 'quarantined' );
					$this->repo->log( $id, 'recover', 'success', $path, __( 'An interrupted quarantine was completed: the original is gone and the quarantined copy is kept.', 'nsol-security-monitor' ) );
				}
			} elseif ( $same ) {
				$this->repo->transition( $id, 'restoring', 'restored', array( 'restored_at' => time() ) );
				$this->repo->log( $id, 'recover', 'success', $path, __( 'An interrupted restore was completed: the file is in place and matches the original hash.', 'nsol-security-monitor' ) );
			} else {
				$this->repo->transition( $id, 'restoring', 'quarantined' );
				$this->repo->log( $id, 'recover', 'success', $path, __( 'An interrupted restore was rolled back: the file is still in quarantine.', 'nsol-security-monitor' ) );
			}
			$this->clean_temp_files( dirname( $path ) );
			++$n;
		}
		return $n;
	}

	private function clean_temp_files( string $dir ): void {
		foreach ( (array) @glob( $dir . '/.nsolsm-restore-*' ) as $f ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable folder yields nothing.
			if ( is_string( $f ) && is_file( $f ) && (int) @filemtime( $f ) < time() - self::STALE_SECONDS ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Vanished file.
				wp_delete_file( $f );
			}
		}
	}

	public function maintenance(): void {
		$this->reconcile();
		$this->vault()->clean_partials();
		$this->repo->prune_history( time() - self::HISTORY_DAYS * DAY_IN_SECONDS );
	}

	/**
	 * Recreate missing database records from the metadata stored inside vault
	 * files (after a database restore or reinstall).
	 *
	 * @return array{added: int, unreadable: int}
	 */
	public function reindex( int $user_id = 0 ): array {
		$known = $this->repo->known_vault_files();
		$added = 0;
		$bad   = 0;
		foreach ( $this->vault()->list_files() as $file ) {
			if ( isset( $known[ $file ] ) ) {
				continue;
			}
			$read = $this->vault()->read( $file );
			if ( is_wp_error( $read ) || empty( $read['meta']['path'] ) ) {
				++$bad;
				continue;
			}
			$m    = $read['meta'];
			$path = wp_normalize_path( (string) $m['path'] );
			$ev   = is_array( $m['evidence'] ?? null ) ? $m['evidence'] : array();
			$id   = $this->repo->insert(
				array(
					'uuid'            => preg_match( '/^[0-9a-f\-]{36}$/', (string) ( $m['uuid'] ?? '' ) ) ? (string) $m['uuid'] : wp_generate_uuid4(),
					'original_path'   => $path,
					'path_hash'       => sha1( $path ),
					'original_sha256' => $read['sha256'],
					'original_size'   => $read['size'],
					'original_perms'  => (int) ( $m['perms'] ?? 0 ),
					'original_mtime'  => (int) ( $m['mtime'] ?? 0 ),
					'vault_file'      => $file,
					'vault_sha256'    => $this->vault()->hash( $file ),
					'classification'  => (string) ( $ev['classification'] ?? '' ),
					'rule_id'         => mb_substr( (string) ( $ev['rule_id'] ?? '' ), 0, 64 ),
					'severity'        => (int) ( $ev['severity'] ?? 0 ),
					'reason'          => (string) ( $m['reason'] ?? 'manual' ),
					'evidence'        => $ev,
					'note'            => __( 'Re-indexed from the quarantine folder.', 'nsol-security-monitor' ),
					'status'          => 'quarantined',
					'created_at'      => (int) ( $m['quarantined_at'] ?? time() ),
				)
			);
			if ( $id ) {
				$this->repo->log( $id, 'reindex', 'success', $path, __( 'Record recreated from the metadata stored in the quarantine folder.', 'nsol-security-monitor' ), array(), $user_id );
				++$added;
			}
		}
		return array(
			'added'      => $added,
			'unreadable' => $bad,
		);
	}

	/**
	 * Restore files listed in the NSOLSM_RESTORE constant (wp-config.php).
	 *
	 * Access to wp-config.php is the authentication. Each code is processed
	 * once; "last" only covers a file quarantined in the past 24 hours.
	 * Known malware is restored only if NSOLSM_RESTORE_MALWARE is also true.
	 * A file that now conflicts with another file is never overwritten.
	 */
	public function emergency_restore(): void {
		$value = constant( 'NSOLSM_RESTORE' );
		if ( ! is_string( $value ) || '' === trim( $value ) ) {
			return;
		}
		$state = get_site_option( self::EMERGENCY_OPT );
		if ( is_array( $state ) && ( $state['value'] ?? '' ) === $value ) {
			return;
		}
		$results = array();
		foreach ( array_slice( array_filter( array_map( 'trim', explode( ',', $value ) ) ), 0, 20 ) as $code ) {
			$record = null;
			if ( 'last' === strtolower( $code ) ) {
				$latest = $this->repo->query( array( 'status' => 'quarantined' ), 1 )['items'][0] ?? null;
				$record = $latest && (int) $latest['created_at'] >= time() - DAY_IN_SECONDS ? $latest : null;
			} else {
				$record = $this->repo->get_by_code( $code );
			}
			if ( ! $record ) {
				$results[] = array(
					'code'   => $code,
					'result' => 'not_found',
				);
				continue;
			}
			$confirm = array();
			if ( defined( 'NSOLSM_RESTORE_MALWARE' ) && true === constant( 'NSOLSM_RESTORE_MALWARE' ) ) {
				$confirm[] = self::CONFIRM_MALWARE;
			}
			$res   = $this->restore(
				(int) $record['id'],
				array(
					'confirm' => $confirm,
					'user_id' => 0,
					'via'     => 'emergency',
				)
			);
			$error = '';
			if ( is_wp_error( $res ) ) {
				$codes = (array) ( ( (array) $res->get_error_data() )['confirm'] ?? array() );
				$error = $res->get_error_message();
				if ( in_array( self::CONFIRM_REPLACE, $codes, true ) ) {
					$error = __( 'a different file now exists at the original location and was not overwritten; restore it with WP-CLI (--overwrite) or from the Quarantine screen', 'nsol-security-monitor' );
				} elseif ( in_array( self::CONFIRM_MALWARE, $codes, true ) ) {
					$error = __( 'known malware is only restored when NSOLSM_RESTORE_MALWARE is also set to true', 'nsol-security-monitor' );
				}
			}
			$results[] = array(
				'code'   => self::code( $record ),
				'result' => is_wp_error( $res ) ? 'failed' : 'restored',
				'error'  => $error,
			);
		}
		update_site_option(
			self::EMERGENCY_OPT,
			array(
				'value'   => $value,
				'time'    => time(),
				'results' => $results,
			)
		);
	}

	public function emergency_notice(): void {
		if ( ! current_user_can( \NsolSecurityMonitor\Core\Capabilities::QUARANTINE ) ) {
			return;
		}
		$state   = get_site_option( self::EMERGENCY_OPT );
		$results = is_array( $state ) ? (array) ( $state['results'] ?? array() ) : array();
		echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'NSOL Security Monitor emergency restore', 'nsol-security-monitor' ) . '</strong> ';
		foreach ( $results as $r ) {
			$r = (array) $r;
			echo esc_html( (string) ( $r['code'] ?? '' ) ) . ': ' . esc_html( 'restored' === ( $r['result'] ?? '' ) ? __( 'restored', 'nsol-security-monitor' ) : ( 'not_found' === ( $r['result'] ?? '' ) ? __( 'not found or not in quarantine', 'nsol-security-monitor' ) : (string) ( $r['error'] ?? __( 'failed', 'nsol-security-monitor' ) ) ) ) . '. ';
		}
		echo esc_html__( 'Remove the NSOLSM_RESTORE line from wp-config.php now.', 'nsol-security-monitor' ) . '</p></div>';
	}

	// ----- Automatic policy -----

	/**
	 * After a scan: quarantine high-confidence known malware if enabled.
	 */
	public function on_scan_completed( int $scan_id ): void {
		if ( ! $this->settings->get( 'quarantine', 'auto', false ) ) {
			return;
		}
		// The setup wizard's first scan never moves files: findings are reviewed first.
		$scan = \NsolSecurityMonitor\Core\Plugin::container()->get( \NsolSecurityMonitor\Scanner\ScanRepository::class )->get( $scan_id );
		if ( $scan && 'setup' === ( $scan['triggered_by'] ?? '' ) ) {
			return;
		}
		$rows = $this->findings->query(
			array(
				'status'         => 'open',
				'classification' => Classification::KNOWN_MALWARE,
				'scan_id'        => $scan_id,
			),
			100
		)['items'];
		$done = array();
		$skip = array();
		foreach ( $rows as $row ) {
			if ( count( $done ) >= self::AUTO_MAX_FILES ) {
				break;
			}
			$finding = $this->findings->get( (int) $row['id'] );
			if ( ! $finding || (int) $finding['confidence'] < self::AUTO_MIN_CONF ) {
				continue;
			}
			$path  = (string) $finding['path'];
			$check = $this->preflight( $path, $finding );
			$risky = array_filter( $check['warnings'], static fn( array $w ): bool => $w['confirm'] );
			if ( ! $check['allowed'] || $risky ) {
				$skip[] = SafePath::relative_to_abspath( $path );
				continue;
			}
			$res = $this->quarantine(
				$path,
				$finding,
				array(
					'reason'  => 'auto',
					'user_id' => 0,
				)
			);
			if ( is_wp_error( $res ) ) {
				$skip[] = SafePath::relative_to_abspath( $path );
			} else {
				$done[] = $res;
			}
		}
		if ( ( $done || $skip ) && $this->settings->get( 'quarantine', 'notify', true ) ) {
			$this->email_auto_summary( $done, $skip );
		}
	}

	/**
	 * @param list<array<string, mixed>> $done Results.
	 * @param list<string>               $skip Paths not quarantined.
	 */
	private function email_auto_summary( array $done, array $skip ): void {
		$lines  = array();
		$rolled = 0;
		foreach ( $done as $r ) {
			$rec     = (array) $r['record'];
			$rolled += $r['rolled_back'] ? 1 : 0;
			$lines[] = ( $r['rolled_back'] ? __( 'Rolled back (site broke without it):', 'nsol-security-monitor' ) : __( 'Quarantined:', 'nsol-security-monitor' ) ) . ' ' . $rec['path'] . ' (' . $rec['code'] . ', ' . $rec['rule_id'] . ')';
		}
		foreach ( $skip as $p ) {
			$lines[] = __( 'Known malware NOT quarantined automatically (needs your review):', 'nsol-security-monitor' ) . ' ' . $p;
		}
		$body = __( 'NsolSecurityMonitor\'s automatic quarantine policy acted after a scan on your site:', 'nsol-security-monitor' ) . "\n\n" . implode( "\n", $lines ) . "\n\n" . __( 'Quarantined files are encrypted and kept; you can restore them from NSOL Security Monitor > Quarantine.', 'nsol-security-monitor' );
		$fail = $rolled > 0 || array() !== $skip;
		/** This filter is documented in src/Vulnerabilities/VulnerabilityManager.php */
		apply_filters(
			'nsolsm_notify',
			false,
			array(
				'type'     => $fail ? 'quarantine_failed' : 'quarantine',
				'severity' => $fail ? EventTypes::SEVERITY_CRITICAL : EventTypes::SEVERITY_HIGH,
				'title'    => $fail ? __( 'Automatic quarantine needs your review', 'nsol-security-monitor' ) : __( 'Files were quarantined automatically', 'nsol-security-monitor' ),
				'body'     => $body,
				'link'     => \NsolSecurityMonitor\Notifications\NotificationCenter::admin_link( 'quarantine' ),
				'dedupe'   => 'auto-quarantine|' . md5( $body ),
			)
		);
	}

	// ----- Presentation -----

	/**
	 * Short human code for a record (Q- plus the first 8 characters of its UUID).
	 *
	 * @param array<string, mixed> $record Record.
	 */
	public static function code( array $record ): string {
		return 'Q-' . strtoupper( substr( str_replace( '-', '', (string) ( $record['uuid'] ?? '' ) ), 0, 8 ) );
	}

	/**
	 * @param array<string, mixed> $record Record.
	 * @return array<string, mixed>
	 */
	public function present( array $record ): array {
		$by = static function ( int $id ): string {
			if ( 0 === $id ) {
				return '';
			}
			$u = get_userdata( $id );
			return $u ? $u->display_name : '#' . $id;
		};
		return array(
			'id'             => (int) $record['id'],
			'code'           => self::code( $record ),
			'path'           => SafePath::relative_to_abspath( (string) $record['original_path'] ),
			'sha256'         => (string) $record['original_sha256'],
			'size'           => (int) $record['original_size'],
			'perms'          => (int) $record['original_perms'] > 0 ? sprintf( '%04o', (int) $record['original_perms'] ) : '',
			'modified'       => (int) $record['original_mtime'] > 0 ? gmdate( 'c', (int) $record['original_mtime'] ) : null,
			'status'         => 'pending' === $record['status'] || 'restoring' === $record['status'] ? 'quarantined' : (string) $record['status'],
			'raw_status'     => (string) $record['status'],
			'reason'         => (string) $record['reason'],
			'classification' => (string) $record['classification'],
			'rule_id'        => (string) $record['rule_id'],
			'severity'       => Classification::severity_name( (int) $record['severity'] ),
			'finding_id'     => (int) $record['finding_id'],
			'evidence'       => is_array( $record['evidence'] ) ? $record['evidence'] : array(),
			'note'           => (string) $record['note'],
			'created_at'     => gmdate( 'c', (int) $record['created_at'] ),
			'created_by'     => $by( (int) $record['created_by'] ),
			'restored_at'    => (int) $record['restored_at'] > 0 ? gmdate( 'c', (int) $record['restored_at'] ) : null,
			'restored_by'    => $by( (int) $record['restored_by'] ),
			'deleted_at'     => (int) $record['deleted_at'] > 0 ? gmdate( 'c', (int) $record['deleted_at'] ) : null,
			'deleted_by'     => $by( (int) $record['deleted_by'] ),
			'has_copy'       => in_array( $record['status'], array( 'quarantined', 'restored', 'pending', 'restoring' ), true ),
		);
	}

	/**
	 * @param array<string, mixed> $row History row.
	 * @return array<string, mixed>
	 */
	public function present_history( array $row ): array {
		$user = (int) $row['user_id'] > 0 ? get_userdata( (int) $row['user_id'] ) : false;
		return array(
			'id'            => (int) $row['id'],
			'quarantine_id' => (int) $row['quarantine_id'],
			'action'        => (string) $row['action'],
			'result'        => (string) $row['result'],
			'path'          => '' !== (string) $row['path'] ? SafePath::relative_to_abspath( (string) $row['path'] ) : '',
			'message'       => (string) $row['message'],
			'details'       => $row['details'],
			'user'          => $user ? $user->display_name : '',
			'via'           => (string) $row['via'],
			'created_at'    => gmdate( 'c', (int) $row['created_at'] ),
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function overview(): array {
		$counts = $this->repo->counts();
		$info   = $this->vault()->info();
		$test   = get_site_option( 'nsolsm_vault_test' );
		return array(
			'counts'    => $counts,
			'vault'     => $info,
			'self_test' => is_array( $test ) ? $test : null,
			'auto'      => (bool) $this->settings->get( 'quarantine', 'auto', false ),
			'available' => function_exists( 'sodium_crypto_secretstream_xchacha20poly1305_init_push' ),
			'emergency' => defined( 'NSOLSM_RESTORE' ),
		);
	}

	/**
	 * Run and store the vault exposure self-test.
	 *
	 * @return array{result: string, status: int, time: int}
	 */
	public function self_test(): array {
		if ( null === $this->vault()->dir() ) {
			$this->vault()->ensure();
		}
		$res         = $this->vault()->self_test();
		$res['time'] = time();
		update_site_option( 'nsolsm_vault_test', $res );
		return $res;
	}

	/**
	 * @param array<string, mixed> $finding Finding row.
	 */
	private static function evidence_excerpt( array $finding ): string {
		$ev = is_array( $finding['evidence'] ?? null ) ? $finding['evidence'] : array();
		$ex = (string) ( $ev['excerpt'] ?? $ev[0]['excerpt'] ?? '' );
		return mb_substr( $ex, 0, 200 );
	}

	/**
	 * @param array<string, mixed> $check Preflight.
	 */
	private function refuse( string $abs, string $message, string $result, int $user_id, array $check ): \WP_Error {
		$this->repo->log( 0, 'quarantine', $result, $abs, $message, array( 'blockers' => wp_list_pluck( $check['blockers'], 'code' ) ), $user_id );
		return new \WP_Error(
			'nsolsm_quarantine_blocked',
			'' !== $message ? $message : __( 'This file cannot be quarantined.', 'nsol-security-monitor' ),
			array(
				'status'    => 409,
				'preflight' => $check,
			)
		);
	}

	private function notify_failure( string $abs, \WP_Error $error, int $user_id, string $reason ): void {
		$this->repo->log( 0, 'quarantine', 'failed', $abs, $error->get_error_message(), array( 'reason' => $reason ), $user_id );
		$this->logger->log(
			EventTypes::QUARANTINE_FAILED,
			array(
				'user_id'     => $user_id,
				'severity'    => EventTypes::SEVERITY_HIGH,
				'result'      => 'failure',
				'object_type' => 'file',
				'object_id'   => SafePath::relative_to_abspath( $abs ),
				/* translators: 1: file path, 2: error. */
				'message'     => sprintf( __( 'Quarantining %1$s failed: %2$s', 'nsol-security-monitor' ), SafePath::relative_to_abspath( $abs ), $error->get_error_message() ),
				'meta'        => array( 'reason' => $reason ),
			)
		);
		$this->logger->flush();
	}
	/**
	 * Built on first use, so ordinary page loads do not load its code.
	 */
	private function vault(): Vault {
		return $this->vault_instance ??= ( $this->vault_factory )();
	}

	/**
	 * Built on first use, so ordinary page loads do not load its code.
	 */
	private function official(): OfficialSource {
		return $this->official_instance ??= ( $this->official_factory )();
	}

	/**
	 * Built on first use, so ordinary page loads do not load its code.
	 */
	private function health(): HealthCheck {
		return $this->health_instance ??= ( $this->health_factory )();
	}
}
