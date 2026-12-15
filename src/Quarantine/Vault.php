<?php
/**
 * Encrypted quarantine storage.
 *
 * Location: {uploads folder}/nsol-security-monitor/quarantine-{random}/,
 * protected by .htaccess / web.config deny rules and an index.php. Site
 * owners can choose another folder (for example one outside the web root)
 * with the NSOLSM_VAULT_DIR constant in wp-config.php.
 *
 * Every quarantined file is encrypted (libsodium secretstream,
 * XChaCha20-Poly1305, 64 KB chunks) and stored without an extension under a
 * random name. Encryption here is not about keeping secrets from someone
 * with file access - the key is stored in the vault - but it guarantees that
 * a quarantined script can never be executed or served, even on servers that
 * ignore .htaccess (nginx), and that other scanners do not flag or delete
 * the copy. Authenticated encryption also detects any change to a vault file.
 *
 * Each vault file starts with an encrypted metadata record (original path,
 * hash, size, permissions, time, detection), so the vault can be re-indexed
 * even if the database rows are lost.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Quarantine;

use NsolSecurityMonitor\Core\Paths;

defined( 'ABSPATH' ) || exit;

final class Vault {

	public const OPTION = 'nsolsm_vault';

	private const MAGIC      = "WDLQ\x01\x00\x00\x00";
	private const CHUNK      = 65536;
	private const MAX_RECORD = 65536 + 17;
	private const KEY_FILE   = 'key.php';
	private const KEY_PREFIX = "<?php exit; ?>\n";

	private ?string $key = null;

	/**
	 * Configured vault folder, or null when none was created yet.
	 */
	public function dir(): ?string {
		$opt = get_site_option( self::OPTION );
		$dir = is_array( $opt ) ? (string) ( $opt['dir'] ?? '' ) : '';
		if ( defined( 'NSOLSM_VAULT_DIR' ) && is_string( constant( 'NSOLSM_VAULT_DIR' ) ) && '' !== constant( 'NSOLSM_VAULT_DIR' ) ) {
			$dir = rtrim( (string) constant( 'NSOLSM_VAULT_DIR' ), '/\\' );
		}
		return '' !== $dir && is_dir( $dir ) ? $dir : null;
	}

	/**
	 * Create the vault folder if needed and make sure its protections and key exist.
	 */
	public function ensure(): string|\WP_Error {
		$dir = $this->dir();
		if ( null === $dir ) {
			$dir = $this->create();
			if ( is_wp_error( $dir ) ) {
				return $dir;
			}
		}
		$this->protect( $dir );
		$key = $this->load_key( $dir, true );
		if ( is_wp_error( $key ) ) {
			return $key;
		}
		if ( ! wp_is_writable( $dir ) ) {
			return new \WP_Error( 'nsolsm_vault_readonly', __( 'The quarantine folder is not writable.', 'nsol-security-monitor' ) );
		}
		return $dir;
	}

	/**
	 * Where the vault is and how it is protected.
	 *
	 * @return array{exists: bool, location: string, outside_webroot: bool, writable: bool, key_ok: bool, files: int, bytes: int, constant: bool}
	 */
	public function info(): array {
		$dir   = $this->dir();
		$files = 0;
		$bytes = 0;
		if ( null !== $dir ) {
			foreach ( $this->list_files() as $f ) {
				++$files;
				$bytes += (int) @filesize( $dir . '/' . $f ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Size of a vault file.
			}
		}
		return array(
			'exists'          => null !== $dir,
			'location'        => null === $dir ? '' : $this->display( $dir ),
			'outside_webroot' => null !== $dir && ! $this->inside_webroot( $dir ),
			'writable'        => null !== $dir && wp_is_writable( $dir ),
			'key_ok'          => null !== $dir && ! is_wp_error( $this->load_key( $dir, false ) ),
			'files'           => $files,
			'bytes'           => $bytes,
			'constant'        => defined( 'NSOLSM_VAULT_DIR' ),
		);
	}

	/**
	 * Encrypt a file into the vault.
	 *
	 * @param string               $source Absolute path of the file to copy.
	 * @param array<string, mixed> $meta   Metadata stored inside the vault file.
	 * @return array{file: string, vault_sha256: string, sha256: string, size: int}|\WP_Error
	 */
	public function store( string $source, array $meta ): array|\WP_Error {
		$dir = $this->ensure();
		if ( is_wp_error( $dir ) ) {
			return $dir;
		}
		$key  = (string) $this->key;
		$name = str_replace( '-', '', wp_generate_uuid4() );
		$part = $dir . '/' . $name . '.part';
		$in   = @fopen( $source, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Streaming read of a local file.
		if ( false === $in ) {
			return new \WP_Error( 'nsolsm_unreadable', __( 'The file could not be read.', 'nsol-security-monitor' ) );
		}
		$out = @fopen( $part, 'xb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Streaming write into the vault.
		if ( false === $out ) {
			fclose( $in ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
			return new \WP_Error( 'nsolsm_vault_write', __( 'The file could not be written to the quarantine folder.', 'nsol-security-monitor' ) );
		}
		$ok   = true;
		$hash = hash_init( 'sha256' );
		$size = 0;
		try {
			[ $state, $header ] = sodium_crypto_secretstream_xchacha20poly1305_init_push( $key );
			$ok                 = $this->write_all( $out, self::MAGIC . $header );
			$json               = (string) wp_json_encode( $meta );
			$ok                 = $ok && strlen( $json ) <= self::CHUNK && $this->write_record( $out, sodium_crypto_secretstream_xchacha20poly1305_push( $state, $json, self::MAGIC ) );
			while ( $ok ) {
				$chunk = fread( $in, self::CHUNK ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
				if ( false === $chunk ) {
					$ok = false;
					break;
				}
				$last = feof( $in );
				hash_update( $hash, $chunk );
				$size += strlen( $chunk );
				$tag   = $last ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL : SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE;
				$ok    = $this->write_record( $out, sodium_crypto_secretstream_xchacha20poly1305_push( $state, $chunk, self::MAGIC, $tag ) );
				if ( $last ) {
					break;
				}
			}
		} catch ( \Throwable $e ) {
			$ok = false;
		}
		fclose( $in ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		$ok = fclose( $out ) && $ok; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		if ( ! $ok || ! @rename( $part, $dir . '/' . $name ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.rename_rename -- Atomic move inside the vault.
			wp_delete_file( $part );
			return new \WP_Error( 'nsolsm_vault_write', __( 'The file could not be written to the quarantine folder.', 'nsol-security-monitor' ) );
		}
		@chmod( $dir . '/' . $name, 0600 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Best effort on hosts that disallow chmod.
		return array(
			'file'         => $name,
			'vault_sha256' => (string) hash_file( 'sha256', $dir . '/' . $name ),
			'sha256'       => hash_final( $hash ),
			'size'         => $size,
		);
	}

	/**
	 * Decrypt a vault file, passing each plaintext chunk to $sink.
	 *
	 * @param callable(string): bool $sink Returns false to abort.
	 * @return array{sha256: string, size: int, meta: array<string, mixed>}|\WP_Error
	 * @throws \RuntimeException Internally only; always caught and turned into a WP_Error.
	 */
	public function read( string $file, ?callable $sink = null ): array|\WP_Error {
		$path = $this->path( $file );
		if ( null === $path ) {
			return new \WP_Error( 'nsolsm_vault_missing', __( 'The quarantined copy is missing from the quarantine folder.', 'nsol-security-monitor' ) );
		}
		$key = $this->load_key( (string) $this->dir(), false );
		if ( is_wp_error( $key ) ) {
			return $key;
		}
		$fail = new \WP_Error( 'nsolsm_vault_corrupt', __( 'The quarantined copy failed its integrity check: it was changed or damaged.', 'nsol-security-monitor' ) );
		$in   = @fopen( $path, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Streaming read of a vault file.
		if ( false === $in ) {
			return $fail;
		}
		$hash = hash_init( 'sha256' );
		$size = 0;
		$meta = null;
		$done = false;
		try {
			$head = $this->read_exact( $in, strlen( self::MAGIC ) + SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES );
			if ( null === $head || ! str_starts_with( $head, self::MAGIC ) ) {
				throw new \RuntimeException( 'header' );
			}
			$state = sodium_crypto_secretstream_xchacha20poly1305_init_pull( substr( $head, strlen( self::MAGIC ) ), $key );
			while ( ! $done ) {
				$record = $this->read_record( $in );
				if ( null === $record ) {
					throw new \RuntimeException( 'truncated' );
				}
				$res = sodium_crypto_secretstream_xchacha20poly1305_pull( $state, $record, self::MAGIC );
				if ( false === $res ) {
					throw new \RuntimeException( 'auth' );
				}
				[ $plain, $tag ] = $res;
				if ( null === $meta ) {
					$decoded = json_decode( $plain, true );
					if ( ! is_array( $decoded ) ) {
						throw new \RuntimeException( 'meta' );
					}
					$meta = $decoded;
					continue;
				}
				hash_update( $hash, $plain );
				$size += strlen( $plain );
				if ( null !== $sink && '' !== $plain && false === $sink( $plain ) ) {
					throw new \RuntimeException( 'sink' );
				}
				$done = SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL === $tag;
			}
			if ( ! feof( $in ) && '' !== (string) fread( $in, 1 ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
				throw new \RuntimeException( 'trailing' );
			}
		} catch ( \Throwable $e ) {
			fclose( $in ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
			return 'sink' === $e->getMessage() ? new \WP_Error( 'nsolsm_write_failed', __( 'The restored file could not be written.', 'nsol-security-monitor' ) ) : $fail;
		}
		fclose( $in ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		return array(
			'sha256' => hash_final( $hash ),
			'size'   => $size,
			'meta'   => (array) $meta,
		);
	}

	/**
	 * Decrypt a vault file to a new file (must not exist yet).
	 *
	 * @return array{sha256: string, size: int, meta: array<string, mixed>}|\WP_Error
	 */
	public function extract( string $file, string $destination ): array|\WP_Error {
		$out = @fopen( $destination, 'xb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- New temporary file next to the destination.
		if ( false === $out ) {
			return new \WP_Error( 'nsolsm_write_failed', __( 'The restored file could not be written.', 'nsol-security-monitor' ) );
		}
		$result = $this->read(
			$file,
			function ( string $chunk ) use ( $out ): bool {
				return $this->write_all( $out, $chunk );
			}
		);
		$closed = fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		if ( is_wp_error( $result ) || ! $closed ) {
			wp_delete_file( $destination );
			return is_wp_error( $result ) ? $result : new \WP_Error( 'nsolsm_write_failed', __( 'The restored file could not be written.', 'nsol-security-monitor' ) );
		}
		return $result;
	}

	/**
	 * Decrypt a vault file into memory (for comparisons), up to $max bytes.
	 */
	public function contents( string $file, int $max ): string|\WP_Error {
		$buf    = '';
		$result = $this->read(
			$file,
			static function ( string $chunk ) use ( &$buf, $max ): bool {
				$buf .= $chunk;
				return strlen( $buf ) <= $max;
			}
		);
		if ( is_wp_error( $result ) ) {
			return 'nsolsm_write_failed' === $result->get_error_code() ? new \WP_Error( 'nsolsm_too_large', __( 'The file is too large to compare.', 'nsol-security-monitor' ) ) : $result;
		}
		return $buf;
	}

	public function hash( string $file ): string {
		$path = $this->path( $file );
		return null === $path ? '' : (string) hash_file( 'sha256', $path );
	}

	public function exists( string $file ): bool {
		return null !== $this->path( $file );
	}

	public function delete( string $file ): bool {
		$path = $this->path( $file );
		if ( null === $path ) {
			return true;
		}
		wp_delete_file( $path );
		return ! file_exists( $path );
	}

	/**
	 * Vault file names (no protections, keys or partial writes).
	 *
	 * @return list<string>
	 */
	public function list_files(): array {
		$dir = $this->dir();
		if ( null === $dir ) {
			return array();
		}
		$out = array();
		foreach ( (array) @scandir( $dir ) as $entry ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable folder yields nothing.
			if ( is_string( $entry ) && self::valid_name( $entry ) ) {
				$out[] = $entry;
			}
		}
		return $out;
	}

	/**
	 * Remove partial writes older than an hour (left by interrupted requests).
	 */
	public function clean_partials(): int {
		$dir = $this->dir();
		if ( null === $dir ) {
			return 0;
		}
		$n = 0;
		foreach ( (array) @scandir( $dir ) as $entry ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable folder yields nothing.
			if ( is_string( $entry ) && preg_match( '/^[0-9a-f]{32}\.part$/', $entry ) && (int) @filemtime( $dir . '/' . $entry ) < time() - HOUR_IN_SECONDS ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Vanished file.
				wp_delete_file( $dir . '/' . $entry );
				++$n;
			}
		}
		return $n;
	}

	/**
	 * Request a probe file over HTTP to confirm the web server refuses it.
	 *
	 * @return array{result: string, status: int} result: blocked|exposed|outside|unknown
	 */
	public function self_test(): array {
		$dir = $this->dir();
		if ( null === $dir ) {
			return array(
				'result' => 'unknown',
				'status' => 0,
			);
		}
		$url = $this->url_for( $dir );
		if ( '' === $url ) {
			return array(
				'result' => $this->inside_webroot( $dir ) ? 'unknown' : 'outside',
				'status' => 0,
			);
		}
		$token = wp_generate_password( 24, false );
		$probe = $dir . '/probe-' . wp_generate_password( 12, false ) . '.txt';
		if ( false === @file_put_contents( $probe, $token ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Short-lived probe file.
			return array(
				'result' => 'unknown',
				'status' => 0,
			);
		}
		$response = wp_remote_get(
			trailingslashit( $url ) . basename( $probe ),
			array(
				'timeout'     => 8,
				'redirection' => 0,
				/** This filter is documented in wp-includes/class-wp-http-streams.php */
				'sslverify'   => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook used for loopback requests.
			)
		);
		wp_delete_file( $probe );
		if ( is_wp_error( $response ) ) {
			return array(
				'result' => 'unknown',
				'status' => 0,
			);
		}
		$status = (int) wp_remote_retrieve_response_code( $response );
		$body   = (string) wp_remote_retrieve_body( $response );
		return array(
			'result' => str_contains( $body, $token ) ? 'exposed' : 'blocked',
			'status' => $status,
		);
	}

	/**
	 * Path for display: relative to the WordPress folder when inside it,
	 * otherwise only the folder name, so full server paths are not shown.
	 */
	public function display( string $dir ): string {
		$dir = wp_normalize_path( $dir );
		if ( Paths::within( $dir, Paths::core_root() ) ) {
			return Paths::display( $dir );
		}
		return '../' . basename( $dir );
	}

	public static function valid_name( string $name ): bool {
		return 1 === preg_match( '/^[0-9a-f]{32}$/', $name );
	}

	private function path( string $file ): ?string {
		$dir = $this->dir();
		if ( null === $dir || ! self::valid_name( $file ) ) {
			return null;
		}
		$path = $dir . '/' . $file;
		return is_file( $path ) && ! is_link( $path ) ? $path : null;
	}

	private function create(): string|\WP_Error {
		$suffix     = strtolower( wp_generate_password( 12, false ) );
		$candidates = array();
		if ( defined( 'NSOLSM_VAULT_DIR' ) && is_string( constant( 'NSOLSM_VAULT_DIR' ) ) && '' !== constant( 'NSOLSM_VAULT_DIR' ) ) {
			$candidates[] = rtrim( (string) constant( 'NSOLSM_VAULT_DIR' ), '/\\' );
		} else {
			// Plugin data lives in the uploads folder ({uploads}/nsol-security-monitor/).
			$uploads = wp_upload_dir( null, false );
			if ( ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) ) {
				return new \WP_Error( 'nsolsm_vault_unavailable', __( 'The uploads folder is not available, so the quarantine folder cannot be created.', 'nsol-security-monitor' ) );
			}
			$base = untrailingslashit( (string) $uploads['basedir'] ) . '/nsol-security-monitor';
			if ( ! is_dir( $base ) && ! wp_mkdir_p( $base ) ) {
				return new \WP_Error( 'nsolsm_vault_unavailable', __( 'The folder nsol-security-monitor in the uploads folder could not be created.', 'nsol-security-monitor' ) );
			}
			$this->protect( $base );
			$candidates[] = $base . '/quarantine-' . $suffix;
		}
		foreach ( $candidates as $dir ) {
			if ( ! is_dir( $dir ) && ! @mkdir( $dir, 0700, true ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Try the next location.
				continue;
			}
			if ( ! wp_is_writable( $dir ) ) {
				continue;
			}
			$this->protect( $dir );
			if ( is_wp_error( $this->load_key( $dir, true ) ) ) {
				continue;
			}
			update_site_option(
				self::OPTION,
				array(
					'dir'     => $dir,
					'created' => time(),
					'outside' => '' === $this->url_for( $dir ) && ! Paths::within( $dir, Paths::home_root() ) && ! Paths::within( $dir, Paths::core_root() ) && $this->outside_document_root( $dir ),
				)
			);
			return $dir;
		}
		return new \WP_Error( 'nsolsm_vault_unavailable', __( 'No writable location for the quarantine folder was found. Quarantine is unavailable until WordPress can write to the uploads folder (or the folder set in NSOLSM_VAULT_DIR).', 'nsol-security-monitor' ) );
	}

	private function protect( string $dir ): void {
		$files = array(
			'.htaccess'  => "# NSOL Security Monitor quarantine: never serve anything from this folder.\n<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n\tOrder allow,deny\n\tDeny from all\n</IfModule>\n<IfModule mod_php.c>\n\tphp_flag engine off\n</IfModule>\nOptions -Indexes\n",
			'web.config' => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration>\n\t<system.webServer>\n\t\t<security>\n\t\t\t<authorization>\n\t\t\t\t<remove users=\"*\" roles=\"\" verbs=\"\" />\n\t\t\t\t<add accessType=\"Deny\" users=\"*\" />\n\t\t\t</authorization>\n\t\t</security>\n\t</system.webServer>\n</configuration>\n",
			'index.php'  => "<?php\n// Silence is golden.\n",
		);
		foreach ( $files as $name => $content ) {
			if ( ! file_exists( $dir . '/' . $name ) ) {
				@file_put_contents( $dir . '/' . $name, $content ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Protection files in our own folder.
			}
		}
	}

	private function load_key( string $dir, bool $create ): string|\WP_Error {
		if ( null !== $this->key && $dir === $this->dir() ) {
			return $this->key;
		}
		$file = $dir . '/' . self::KEY_FILE;
		$raw  = is_file( $file ) ? (string) @file_get_contents( $file ) : ''; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local key file.
		if ( '' === $raw && $create ) {
			$key = sodium_crypto_secretstream_xchacha20poly1305_keygen();
			$raw = self::KEY_PREFIX . base64_encode( $key ) . "\n"; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Binary key stored as text.
			if ( false === @file_put_contents( $file, $raw, LOCK_EX ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Vault key.
				return new \WP_Error( 'nsolsm_vault_key', __( 'The quarantine key could not be created.', 'nsol-security-monitor' ) );
			}
			@chmod( $file, 0600 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Best effort.
		}
		$encoded = str_starts_with( $raw, self::KEY_PREFIX ) ? trim( substr( $raw, strlen( self::KEY_PREFIX ) ) ) : '';
		$key     = '' !== $encoded ? base64_decode( $encoded, true ) : false; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Binary key stored as text.
		if ( ! is_string( $key ) || SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES !== strlen( $key ) ) {
			return new \WP_Error( 'nsolsm_vault_key', __( 'The quarantine key file (key.php in the quarantine folder) is missing or damaged, so quarantined files cannot be decrypted.', 'nsol-security-monitor' ) );
		}
		$this->key = $key;
		return $key;
	}

	/**
	 * True when $dir is not below the web server's document root. Unknown
	 * document root (WP-CLI, cron) counts as "not proven outside".
	 */
	private function outside_document_root( string $dir ): bool {
		$docroot = isset( $_SERVER['DOCUMENT_ROOT'] ) ? (string) realpath( sanitize_text_field( wp_unslash( $_SERVER['DOCUMENT_ROOT'] ) ) ) : '';
		$real    = (string) realpath( $dir );
		if ( '' === $docroot || '' === $real ) {
			return false;
		}
		$docroot = rtrim( wp_normalize_path( $docroot ), '/' );
		$real    = rtrim( wp_normalize_path( $real ), '/' );
		return ! ( $real === $docroot || str_starts_with( $real . '/', $docroot . '/' ) );
	}

	private function inside_webroot( string $dir ): bool {
		if ( '' !== $this->url_for( $dir ) ) {
			return true;
		}
		$opt = get_site_option( self::OPTION );
		if ( is_array( $opt ) && isset( $opt['outside'] ) && ( $opt['dir'] ?? '' ) === $dir ) {
			return ! $opt['outside'];
		}
		return ! $this->outside_document_root( $dir );
	}

	private function url_for( string $dir ): string {
		$url = Paths::url_for( $dir );
		if ( '' === $url ) {
			$real = realpath( $dir );
			$url  = false !== $real ? Paths::url_for( $real ) : '';
		}
		return $url;
	}

	/**
	 * @param resource $fh Handle.
	 */
	private function write_all( $fh, string $data ): bool {
		$len     = strlen( $data );
		$written = 0;
		while ( $written < $len ) {
			$n = fwrite( $fh, substr( $data, $written ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
			if ( false === $n || 0 === $n ) {
				return false;
			}
			$written += $n;
		}
		return true;
	}

	/**
	 * @param resource $fh Handle.
	 */
	private function write_record( $fh, string $cipher ): bool {
		return $this->write_all( $fh, pack( 'N', strlen( $cipher ) ) . $cipher );
	}

	/**
	 * @param resource $fh Handle.
	 */
	private function read_record( $fh ): ?string {
		$len = $this->read_exact( $fh, 4 );
		if ( null === $len ) {
			return null;
		}
		$n = (int) unpack( 'N', $len )[1];
		if ( $n < SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES || $n > self::MAX_RECORD ) {
			return null;
		}
		return $this->read_exact( $fh, $n );
	}

	/**
	 * @param resource $fh Handle.
	 */
	private function read_exact( $fh, int $n ): ?string {
		$buf  = '';
		$have = 0;
		while ( $have < $n ) {
			$chunk = fread( $fh, $n - $have ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
			if ( false === $chunk || '' === $chunk ) {
				return null;
			}
			$buf  .= $chunk;
			$have += strlen( $chunk );
		}
		return $buf;
	}
}
