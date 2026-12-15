<?php
/**
 * Streams the entries of a large top-level JSON object from a file.
 *
 * Vulnerability feeds are one JSON object with tens of thousands of
 * entries; decoding the whole file at once needs several hundred MB of
 * memory. This reader returns one entry at a time (as raw JSON for
 * json_decode) and can stop and later resume at a byte offset, so the
 * work can be split across short background requests.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Vulnerabilities;

defined( 'ABSPATH' ) || exit;

final class JsonFeedReader {

	private const CHUNK = 1048576;

	/** Largest single entry accepted (protects memory against malformed input). */
	private const MAX_ENTRY = 8388608;

	/** @var resource|null */
	private $fh = null;

	private string $buf = '';

	private int $base = 0;

	private bool $eof = false;

	public function __construct( private string $path ) {}

	/**
	 * Read entries starting at $offset (0 = start of file).
	 *
	 * @param int                            $offset      Byte offset returned by a previous call, or 0.
	 * @param callable(string, string): void $each        Called with each key and its raw JSON value.
	 * @param callable(): bool               $should_stop Checked after every entry.
	 * @return array{offset: int, done: bool, error: string}
	 *
	 * @throws \RuntimeException Internally on malformed input; caught here and returned as `error`.
	 */
	public function read( int $offset, callable $each, callable $should_stop ): array {
		$fh = @fopen( $this->path, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Streaming a large local file; failure is reported.
		if ( false === $fh ) {
			return array(
				'offset' => $offset,
				'done'   => false,
				'error'  => 'The downloaded feed file could not be opened.',
			);
		}
		$this->fh   = $fh;
		$this->buf  = '';
		$this->eof  = false;
		$this->base = $offset;
		fseek( $fh, $offset );
		try {
			$p = 0;
			if ( 0 === $offset ) {
				$p = $this->skip( 0, " \t\r\n" );
				if ( "\xEF" === $this->at( $p ) ) {
					$p += 3;
					$p  = $this->skip( $p, " \t\r\n" );
				}
				if ( '{' !== $this->at( $p ) ) {
					throw new \RuntimeException( 'The feed is not a JSON object.' );
				}
				++$p;
			}
			while ( true ) {
				$p = $this->skip( $p, " \t\r\n," );
				$c = $this->at( $p );
				if ( null === $c ) {
					throw new \RuntimeException( 'The feed ended unexpectedly (incomplete download).' );
				}
				if ( '}' === $c ) {
					return array(
						'offset' => $this->base + $p + 1,
						'done'   => true,
						'error'  => '',
					);
				}
				if ( '"' !== $c ) {
					throw new \RuntimeException( 'Unexpected character in the feed at byte ' . ( $this->base + $p ) . '.' );
				}
				$key_end = $this->string_end( $p );
				$key     = json_decode( substr( $this->buf, $p, $key_end - $p + 1 ) );
				$p       = $this->skip( $key_end + 1, " \t\r\n" );
				if ( ':' !== $this->at( $p ) ) {
					throw new \RuntimeException( 'Missing ":" in the feed at byte ' . ( $this->base + $p ) . '.' );
				}
				$p     = $this->skip( $p + 1, " \t\r\n" );
				$end   = $this->value_end( $p );
				$value = substr( $this->buf, $p, $end - $p + 1 );
				$each( is_string( $key ) ? $key : '', $value );
				$p = $end + 1;
				// Drop what was consumed so the buffer holds at most one entry plus one chunk.
				$this->buf   = (string) substr( $this->buf, $p );
				$this->base += $p;
				$p           = 0;
				if ( $should_stop() ) {
					return array(
						'offset' => $this->base,
						'done'   => false,
						'error'  => '',
					);
				}
			}
		} catch ( \RuntimeException $e ) {
			return array(
				'offset' => $this->base,
				'done'   => false,
				'error'  => $e->getMessage(),
			);
		} finally {
			fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Paired with fopen above.
			$this->fh  = null;
			$this->buf = '';
		}
	}

	private function fill(): bool {
		if ( $this->eof || null === $this->fh ) {
			return false;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Streaming a large local file.
		$chunk = fread( $this->fh, self::CHUNK );
		if ( false === $chunk || '' === $chunk ) {
			$this->eof = true;
			return false;
		}
		$this->buf .= $chunk;
		if ( strlen( $this->buf ) > self::MAX_ENTRY + self::CHUNK ) {
			throw new \RuntimeException( 'A feed entry is too large.' );
		}
		return true;
	}

	/**
	 * Byte at position $p, reading more of the file as needed.
	 *
	 * @throws \RuntimeException When an entry exceeds the size limit.
	 */
	private function at( int $p ): ?string {
		$len = strlen( $this->buf );
		while ( $p >= $len ) {
			if ( ! $this->fill() ) {
				return null;
			}
			$len = strlen( $this->buf );
		}
		return $this->buf[ $p ];
	}

	private function skip( int $p, string $chars ): int {
		while ( true ) {
			if ( $p >= strlen( $this->buf ) && ! $this->fill() ) {
				return $p;
			}
			$p += strspn( $this->buf, $chars, $p );
			if ( $p < strlen( $this->buf ) ) {
				return $p;
			}
		}
	}

	/**
	 * Index of the closing quote of the string that opens at $p.
	 *
	 * @throws \RuntimeException When the file ends inside the string.
	 */
	private function string_end( int $p ): int {
		$i = $p + 1;
		while ( true ) {
			if ( $i >= strlen( $this->buf ) ) {
				if ( ! $this->fill() ) {
					throw new \RuntimeException( 'Unterminated string in the feed.' );
				}
				continue;
			}
			$i += strcspn( $this->buf, '"\\', $i );
			if ( $i >= strlen( $this->buf ) ) {
				continue;
			}
			if ( '\\' === $this->buf[ $i ] ) {
				$i += 2;
				continue;
			}
			return $i;
		}
	}

	/**
	 * Index of the last byte of the JSON value that starts at $p.
	 *
	 * @throws \RuntimeException When the value is malformed or incomplete.
	 */
	private function value_end( int $p ): int {
		$c = $this->at( $p );
		if ( null === $c ) {
			throw new \RuntimeException( 'The feed ended unexpectedly (incomplete download).' );
		}
		if ( '"' === $c ) {
			return $this->string_end( $p );
		}
		if ( '{' === $c || '[' === $c ) {
			$depth = 0;
			$i     = $p;
			while ( true ) {
				if ( $i >= strlen( $this->buf ) ) {
					if ( ! $this->fill() ) {
						throw new \RuntimeException( 'The feed ended unexpectedly (incomplete download).' );
					}
					continue;
				}
				$i += strcspn( $this->buf, '"{}[]', $i );
				if ( $i >= strlen( $this->buf ) ) {
					continue;
				}
				$ch = $this->buf[ $i ];
				if ( '"' === $ch ) {
					$i = $this->string_end( $i ) + 1;
					continue;
				}
				$depth += ( '{' === $ch || '[' === $ch ) ? 1 : -1;
				if ( 0 === $depth ) {
					return $i;
				}
				++$i;
			}
		}
		// Scalar.
		$i = $p;
		while ( true ) {
			if ( $i >= strlen( $this->buf ) && ! $this->fill() ) {
				return $i - 1;
			}
			$i += strcspn( $this->buf, ",}] \t\r\n", $i );
			if ( $i < strlen( $this->buf ) ) {
				return $i - 1;
			}
		}
	}
}
