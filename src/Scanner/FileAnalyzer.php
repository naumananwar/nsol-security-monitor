<?php
/**
 * Runs every applicable check on one file.
 *
 * Pipeline:
 *   1. Core integrity. An exact match with the official release ends the
 *      analysis: the file is the genuine core file.
 *   2. Location rules (PHP in uploads, disguised names, PHP inside images).
 *   3. Signatures, in 1 MB windows with overlap so large files are covered
 *      without loading them into memory at once.
 *   4. Heuristics for PHP files up to 1 MB.
 *
 * Files are only ever read. Nothing here includes, evaluates or modifies the
 * file being analyzed.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Scanner;

use NsolSecurityMonitor\Detection\Heuristics\HeuristicAnalyzer;
use NsolSecurityMonitor\Detection\Signatures\SignatureMatcher;
use NsolSecurityMonitor\Detection\Text;

defined( 'ABSPATH' ) || exit;

final class FileAnalyzer {

	public const WINDOW  = 1048576;
	public const OVERLAP = 4096;

	public const PHP_EXTENSIONS   = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'pht', 'phps', 'inc' );
	public const IMAGE_EXTENSIONS = array( 'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'ico' );

	private const POLYGLOT_BYTES = 8192;

	private string $uploads;

	/**
	 * @param array{max_bytes: int, heuristics: bool} $options Options.
	 */
	public function __construct(
		private SignatureMatcher $matcher,
		private HeuristicAnalyzer $heuristics,
		private ?CoreIntegrity $core,
		private array $options
	) {
		$upload        = \NsolSecurityMonitor\Core\Paths::uploads_basedir();
		$this->uploads = '' !== $upload ? trailingslashit( $upload ) : '';
	}

	/**
	 * @return array{status: int, note: string, findings: list<Finding>}
	 */
	public function analyze( string $path ): array {
		$path = wp_normalize_path( $path );
		if ( ! is_file( $path ) ) {
			return self::result( ScanRepository::ITEM_SKIPPED, 'gone' );
		}
		if ( ! is_readable( $path ) ) {
			return self::result( ScanRepository::ITEM_SKIPPED, 'unreadable' );
		}
		$size = (int) filesize( $path );
		$ext  = self::extension( $path );

		$findings = array();

		// 1. Core integrity.
		if ( null !== $this->core && $this->core->available() ) {
			$check = $this->core->check( $path );
			if ( CoreIntegrity::STATE_MATCH === $check['state'] ) {
				return self::result( ScanRepository::ITEM_DONE, 'core_ok' );
			}
			if ( CoreIntegrity::STATE_MODIFIED === $check['state'] ) {
				$findings[] = $this->core->modified_finding( $path, $check );
			} elseif ( CoreIntegrity::STATE_UNKNOWN === $check['state'] ) {
				$findings[] = $this->core->unknown_finding( $path );
			}
		}

		// 2. Images: only the PHP-in-image check applies.
		if ( in_array( $ext, self::IMAGE_EXTENSIONS, true ) ) {
			$poly = $this->polyglot( $path, $size );
			if ( $poly ) {
				$findings[] = $poly;
			}
			return self::result( ScanRepository::ITEM_DONE, '', $findings );
		}

		$is_php = in_array( $ext, self::PHP_EXTENSIONS, true );
		if ( $is_php ) {
			foreach ( $this->location_rules( $path, $size ) as $f ) {
				$findings[] = $f;
			}
		}

		if ( $size > $this->options['max_bytes'] ) {
			// Integrity/location findings still count; content was not inspected.
			return self::result( ScanRepository::ITEM_SKIPPED, 'too_large', $findings );
		}

		// 3. Signatures (windowed). Each window is held a few times over
		// (raw, lower-cased, comment map), so check there is room first.
		if ( ! self::memory_allows( min( $size, self::WINDOW + self::OVERLAP ) * 6 ) ) {
			return self::result( ScanRepository::ITEM_SKIPPED, 'low_memory', $findings );
		}
		$first_chunk = '';
		$sig         = $this->run_signatures( $path, $ext, $first_chunk );
		if ( null === $sig ) {
			return self::result( ScanRepository::ITEM_ERROR, 'read_failed', $findings );
		}
		foreach ( $sig as $f ) {
			$findings[] = $f;
		}

		// 4. Heuristics. Skipped when a signature already identified the file.
		if ( $is_php && $this->options['heuristics'] && $size <= self::WINDOW && ! $sig && '' !== $first_chunk ) {
			if ( ! self::memory_allows_tokenizing( strlen( $first_chunk ) ) ) {
				// Signatures were checked; the code analysis would exceed PHP's
				// memory limit. Reported as not fully inspected, never as clean.
				return self::result( ScanRepository::ITEM_SKIPPED, 'low_memory', $findings );
			}
			$h = $this->heuristics->analyze( $first_chunk );
			if ( $h ) {
				$findings[] = $h;
			}
		}

		return self::result( ScanRepository::ITEM_DONE, '', $findings );
	}

	/**
	 * Run signatures in overlapping windows.
	 *
	 * @param string $first_chunk Receives the first window (the whole file when small).
	 * @return list<Finding>|null Null when the file could not be read.
	 */
	private function run_signatures( string $path, string $ext, string &$first_chunk ): ?array {
		$fh = @fopen( $path, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Read-only streaming of a local file; failure handled.
		if ( false === $fh ) {
			return null;
		}
		$findings  = array();
		$already   = array();
		$carry     = '';
		$line_base = 0;
		$first     = true;
		try {
			while ( ! feof( $fh ) ) {
				$data = fread( $fh, self::WINDOW ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- See above.
				if ( false === $data ) {
					return $first ? null : $findings;
				}
				if ( '' === $data && '' === $carry ) {
					break;
				}
				$chunk  = $carry . $data;
				$ignore = null;
				$is_php = in_array( $ext, self::PHP_EXTENSIONS, true );
				if ( $first ) {
					$first_chunk = $chunk;
					$first       = false;
					// Whole PHP file in one window: matches inside comments are not executable code.
					if ( feof( $fh ) && $is_php ) {
						$ignore = self::comment_filter( $chunk );
					}
				}
				if ( null === $ignore && $is_php ) {
					// Larger PHP files cannot be tokenized in pieces: skip only obvious comment lines.
					$ignore = static fn( int $offset ): bool => self::in_comment_line( $chunk, $offset );
				}
				foreach ( $this->matcher->match( $chunk, $ext, $line_base, $already, $ignore ) as $f ) {
					$findings[]             = $f;
					$already[ $f->rule_id ] = true;
				}
				if ( feof( $fh ) ) {
					break;
				}
				$carry      = substr( $chunk, -self::OVERLAP );
				$line_base += substr_count( $chunk, "\n" ) - substr_count( $carry, "\n" );
			}
		} finally {
			fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- See above.
		}
		return $findings;
	}

	/**
	 * Rules based on where a PHP file is and what it is called.
	 *
	 * @return list<Finding>
	 */
	private function location_rules( string $path, int $size ): array {
		$out  = array();
		$base = basename( $path );

		if ( '' !== $this->uploads && str_starts_with( $path, $this->uploads ) && ! $this->is_placeholder( $path, $size ) ) {
			$out[] = new Finding(
				'NSM-LOC-UPLOADS-PHP',
				'location',
				Classification::UNKNOWN_FILE,
				Classification::SEVERITY_MEDIUM,
				70,
				__( 'PHP file in the uploads folder', 'nsol-security-monitor' ),
				__( 'The uploads folder is meant for media. A PHP file here can run as a program if the server allows it, and uploaded backdoors are usually placed here. Some plugins do store PHP files in uploads (caches, generated configuration), so this alone does not prove an infection.', 'nsol-security-monitor' ),
				__( 'Check which plugin created this file. If none did, treat it as suspicious: review it and remove it. Blocking PHP execution in uploads at the web server level is good hardening.', 'nsol-security-monitor' ),
				array(
					array(
						'type'   => 'location',
						'detail' => 'uploads',
					),
				)
			);
		}

		if ( preg_match( '/\.(jpe?g|png|gif|webp|ico|bmp|pdf|txt|zip)\.(php\d?|phtml|phar|pht)$/i', $base ) ) {
			$out[] = new Finding(
				'NSM-LOC-DISGUISED-NAME',
				'location',
				Classification::SUSPICIOUS_WEAK,
				Classification::SEVERITY_MEDIUM,
				60,
				__( 'PHP file disguised with a document or image name', 'nsol-security-monitor' ),
				__( 'The file name looks like an image or document but ends in a PHP extension, so the server runs it as code. Attackers use names like this to slip backdoors past a quick glance.', 'nsol-security-monitor' ),
				__( 'Review the file. Legitimate software rarely names PHP files this way.', 'nsol-security-monitor' ),
				array(
					array(
						'type'   => 'location',
						'detail' => $base,
					),
				)
			);
		}

		return $out;
	}

	/**
	 * "Silence is golden" index.php files: only comments and whitespace.
	 */
	private function is_placeholder( string $path, int $size ): bool {
		if ( $size > 2048 ) {
			return false;
		}
		$code = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Small local file.
		foreach ( token_get_all( $code ) as $tok ) {
			if ( ! is_array( $tok ) ) {
				return false;
			}
			if ( T_INLINE_HTML === $tok[0] && '' !== trim( $tok[1] ) ) {
				return false;
			}
			if ( ! in_array( $tok[0], array( T_OPEN_TAG, T_CLOSE_TAG, T_COMMENT, T_DOC_COMMENT, T_WHITESPACE, T_INLINE_HTML ), true ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * PHP code inside an image file (head and tail; whole file for small ones).
	 */
	private function polyglot( string $path, int $size ): ?Finding {
		$fh = @fopen( $path, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Read-only.
		if ( false === $fh ) {
			return null;
		}
		$head = (string) fread( $fh, self::POLYGLOT_BYTES ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Read-only.
		$tail = '';
		if ( $size > self::POLYGLOT_BYTES ) {
			fseek( $fh, -min( self::POLYGLOT_BYTES, $size - self::POLYGLOT_BYTES ), SEEK_END );
			$tail = (string) fread( $fh, self::POLYGLOT_BYTES ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Read-only.
		}
		fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Read-only.

		foreach ( array( $head, $tail ) as $part ) {
			if ( ! preg_match( '/<\?(?:php\s|=\s*\$)/i', $part, $m, PREG_OFFSET_CAPTURE ) ) {
				continue;
			}
			// Require something that looks like code after the tag, not a stray byte run.
			$after = substr( $part, (int) $m[0][1], 300 );
			if ( ! preg_match( '/\$[a-z_]\w*|\b[a-z_]\w*\s*\(/i', substr( $after, 5 ) ) ) {
				continue;
			}
			return new Finding(
				'NSM-LOC-POLYGLOT',
				'location',
				Classification::SUSPICIOUS_STRONG,
				Classification::SEVERITY_HIGH,
				85,
				__( 'PHP code hidden inside an image file', 'nsol-security-monitor' ),
				__( 'This image contains PHP code. Real images never need PHP. This is a known technique: the image is uploaded through a media form and later loaded as code by another backdoor or a vulnerable include.', 'nsol-security-monitor' ),
				__( 'Remove this file and look for the code that loads it (search other findings for include or require of image files). Re-upload the image from a clean original if you need it.', 'nsol-security-monitor' ),
				array(
					array(
						'type'    => 'location',
						'detail'  => 'php_in_image',
						'excerpt' => Text::clean( $after, 160 ),
					),
				)
			);
		}
		return null;
	}

	/**
	 * Lazily tokenizes the code (only when a signature matched) and reports
	 * whether an offset lies inside a comment.
	 *
	 * @return callable(int): bool
	 */
	private static function comment_filter( string $code ): callable {
		$ranges = null;
		return static function ( int $offset ) use ( $code, &$ranges ): bool {
			if ( null === $ranges ) {
				$ranges = array();
				$pos    = 0;
				foreach ( token_get_all( $code ) as $tok ) {
					$text = is_array( $tok ) ? $tok[1] : $tok;
					if ( is_array( $tok ) && ( T_COMMENT === $tok[0] || T_DOC_COMMENT === $tok[0] ) ) {
						$ranges[] = array( $pos, $pos + strlen( $text ) );
					}
					$pos += strlen( $text );
				}
			}
			foreach ( $ranges as [ $start, $end ] ) {
				if ( $start > $offset ) {
					break;
				}
				if ( $offset < $end ) {
					return true;
				}
			}
			return false;
		};
	}

	/**
	 * Conservative comment test for part of a large PHP file: true only when
	 * the match is on a line that starts a line comment before it ("//" or
	 * "#"), or on a "*" line inside an open block comment (a docblock line).
	 */
	public static function in_comment_line( string $chunk, int $offset ): bool {
		$line_start = strrpos( substr( $chunk, 0, $offset ), "\n" );
		$line_start = false === $line_start ? 0 : $line_start + 1;
		$prefix     = ltrim( substr( $chunk, $line_start, $offset - $line_start ) );
		if ( str_starts_with( $prefix, '//' ) || ( str_starts_with( $prefix, '#' ) && ! str_starts_with( $prefix, '#[' ) ) ) {
			return true;
		}
		if ( ! str_starts_with( $prefix, '*' ) || str_contains( $prefix, '*/' ) ) {
			return false;
		}
		$before = substr( $chunk, 0, $line_start );
		$open   = strrpos( $before, '/*' );
		$close  = strrpos( $before, '*/' );
		return false !== $open && ( false === $close || $open > $close );
	}

	public static function extension( string $path ): string {
		return strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) );
	}

	/**
	 * @param list<Finding> $findings Findings.
	 * @return array{status: int, note: string, findings: list<Finding>}
	 */
	private static function result( int $status, string $note, array $findings = array() ): array {
		return array(
			'status'   => $status,
			'note'     => $note,
			'findings' => $findings,
		);
	}

	/**
	 * Whether there is enough free memory to tokenize a PHP file. The
	 * tokenizer needs up to about 50 times the file size, and the analysis
	 * keeps a filtered copy, so 120 times is used as a safe estimate.
	 *
	 * @param int      $bytes File size.
	 * @param int|null $limit memory_limit in bytes (null: read it).
	 * @param int|null $used  Current use in bytes (null: measure it).
	 */
	public static function memory_allows_tokenizing( int $bytes, ?int $limit = null, ?int $used = null ): bool {
		return self::memory_allows( $bytes * 120, $limit, $used );
	}

	/**
	 * Whether $need more bytes fit under 92% of memory_limit. Uses the real
	 * heap size, which is what PHP compares with the limit.
	 *
	 * @param int      $need  Bytes needed.
	 * @param int|null $limit memory_limit in bytes (null: read it).
	 * @param int|null $used  Current use in bytes (null: measure it).
	 */
	public static function memory_allows( int $need, ?int $limit = null, ?int $used = null ): bool {
		$limit ??= (int) wp_convert_hr_to_bytes( (string) ini_get( 'memory_limit' ) );
		if ( $limit <= 0 ) {
			return true;
		}
		$used ??= memory_get_usage( true );
		return $used + $need <= (int) ( $limit * 0.92 );
	}
}
