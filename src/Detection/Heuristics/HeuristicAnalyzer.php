<?php
/**
 * Token-based heuristic analysis of PHP source.
 *
 * The analyzer never executes code. It tokenizes the source with
 * token_get_all(), so calls are distinguished from comments, strings and
 * method names, then combines weighted indicators into a score:
 *
 *   score >= 70 and at least two indicators (or one compound indicator) => suspicious (strong)
 *   score 40-69                                                       => suspicious (weak)
 *   below 40                                                          => not reported
 *
 * Heuristics never produce a "known malware" classification. Individual
 * weak indicators (e.g. a long base64 string, which is common for embedded
 * icons) cannot reach the reporting threshold on their own.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Detection\Heuristics;

use NsolSecurityMonitor\Detection\Text;
use NsolSecurityMonitor\Scanner\Classification;
use NsolSecurityMonitor\Scanner\Finding;

defined( 'ABSPATH' ) || exit;

final class HeuristicAnalyzer {

	public const RULE_ID = 'NSM-HEUR';

	public const STRONG_THRESHOLD = 70;

	public const WEAK_THRESHOLD = 40;

	private const EXEC_SINKS = array( 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec', 'call_user_func', 'call_user_func_array' );

	private const SHELL_FUNCS = array( 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec' );

	private const DECODERS = array( 'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'hex2bin', 'strrev', 'rawurldecode', 'convert_uudecode' );

	private const INPUTS = array( '$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_FILES' );

	private const AUTH_CHECKS = array( 'current_user_can', 'wp_verify_nonce', 'check_admin_referer', 'check_ajax_referer', 'wp_handle_upload', 'is_user_logged_in', 'wp_handle_sideload', 'media_handle_upload' );

	private const REMOTE_FETCH = array( 'file_get_contents', 'curl_exec', 'fopen', 'fsockopen', 'wp_remote_get', 'wp_remote_retrieve_body' );

	/** @var list<array{0: int|string, 1: string, 2: int}> Significant tokens: [type, text, line]. */
	private array $t = array();

	/** @var list<string> */
	private array $lines = array();

	/** @var list<array{id: string, label: string, weight: int, line: int, compound: bool}> */
	private array $indicators = array();

	/**
	 * Analyze PHP source.
	 *
	 * @param string $code Source code.
	 * @return Finding|null A finding when the score reaches the reporting threshold.
	 */
	public function analyze( string $code ): ?Finding {
		$this->indicators = array();
		$this->lines      = explode( "\n", $code );
		$this->t          = self::significant_tokens( $code );
		if ( ! $this->t ) {
			return null;
		}

		$calls    = $this->collect_calls();
		$tainted  = $this->tainted_variables();
		$computed = $this->computed_name_variables();
		$call_set = array();
		foreach ( $calls as $c ) {
			$call_set[ $c['name'] ] = ( $call_set[ $c['name'] ] ?? 0 ) + 1;
		}

		$this->check_sinks( $calls, $tainted );
		$this->check_dynamic_calls( $computed );
		$this->check_strings();
		$this->check_counts( $call_set );
		$this->check_combinations( $call_set );

		return $this->to_finding();
	}

	/**
	 * Indicators from the last analysis (for tests and diagnostics).
	 *
	 * @return list<array{id: string, label: string, weight: int, line: int, compound: bool}>
	 */
	public function indicators(): array {
		return $this->indicators;
	}

	/**
	 * @return list<array{0: int|string, 1: string, 2: int}>
	 */
	private static function significant_tokens( string $code ): array {
		$raw  = @token_get_all( $code ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Malformed files are expected; analysis is best-effort.
		$out  = array();
		$line = 1;
		foreach ( $raw as $tok ) {
			if ( is_array( $tok ) ) {
				$line = $tok[2];
				if ( in_array( $tok[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML, T_OPEN_TAG, T_CLOSE_TAG ), true ) ) {
					continue;
				}
				$out[] = array( $tok[0], $tok[1], $line );
			} else {
				$out[] = array( $tok, $tok, $line );
			}
		}
		return $out;
	}

	/**
	 * Function calls: name, token index of "(", index of matching ")".
	 *
	 * @return list<array{name: string, open: int, close: int, line: int, suppressed: bool}>
	 */
	private function collect_calls(): array {
		$calls = array();
		$n     = count( $this->t );
		for ( $i = 0; $i < $n; $i++ ) {
			[ $type, $text ] = $this->t[ $i ];
			$name            = null;
			if ( T_EVAL === $type ) {
				$name = 'eval';
			} elseif ( in_array( $type, array( T_STRING, T_NAME_FULLY_QUALIFIED ), true ) ) {
				$name = strtolower( ltrim( $text, '\\' ) );
			} elseif ( in_array( $type, array( T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE ), true ) ) {
				$name = 'include';
			}
			if ( null === $name ) {
				continue;
			}
			$prev = $this->t[ $i - 1 ][0] ?? null;
			if ( in_array( $prev, array( T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW, T_CONST ), true ) ) {
				continue;
			}
			if ( 'include' === $name ) {
				// include/require may omit parentheses: analyse up to the ';'.
				$close   = $this->find( ';', $i + 1 );
				$calls[] = array(
					'name'       => $name,
					'open'       => $i,
					'close'      => $close,
					'line'       => $this->t[ $i ][2],
					'suppressed' => false,
				);
				continue;
			}
			if ( '(' !== ( $this->t[ $i + 1 ][0] ?? null ) ) {
				continue;
			}
			$calls[] = array(
				'name'       => $name,
				'open'       => $i + 1,
				'close'      => $this->matching_paren( $i + 1 ),
				'line'       => $this->t[ $i ][2],
				'suppressed' => '@' === $prev,
			);
		}
		return $calls;
	}

	/**
	 * Variables assigned from request input or decoders (one level).
	 *
	 * @return array{input: array<string, true>, decoded: array<string, true>, remote: array<string, true>}
	 */
	private function tainted_variables(): array {
		$input   = array();
		$decoded = array();
		$remote  = array();
		$n       = count( $this->t );
		for ( $i = 0; $i < $n - 2; $i++ ) {
			if ( T_VARIABLE !== $this->t[ $i ][0] || '=' !== $this->t[ $i + 1 ][0] ) {
				continue;
			}
			$var = $this->t[ $i ][1];
			$end = $this->find( ';', $i + 2 );
			for ( $j = $i + 2; $j < $end; $j++ ) {
				[ $type, $text ] = $this->t[ $j ];
				if ( T_VARIABLE === $type && in_array( $text, self::INPUTS, true ) ) {
					$input[ $var ] = true;
				}
				if ( T_STRING === $type && in_array( strtolower( $text ), self::DECODERS, true ) ) {
					$decoded[ $var ] = true;
				}
				if ( T_STRING === $type && 'getallheaders' === strtolower( $text ) ) {
					$input[ $var ] = true;
				}
				if ( T_STRING === $type && in_array( strtolower( $text ), self::REMOTE_FETCH, true ) ) {
					$remote[ $var ] = true;
				}
			}
		}
		return array(
			'input'   => $input,
			'decoded' => $decoded,
			'remote'  => $remote,
		);
	}

	/**
	 * Variables whose value is a function name assembled at runtime: from
	 * decoders, chr(), str_replace() or concatenation of 3+ string pieces.
	 *
	 * @return array<string, int> variable => line
	 */
	private function computed_name_variables(): array {
		$out = array();
		$n   = count( $this->t );
		for ( $i = 0; $i < $n - 2; $i++ ) {
			if ( T_VARIABLE !== $this->t[ $i ][0] || '=' !== $this->t[ $i + 1 ][0] ) {
				continue;
			}
			$end     = $this->find( ';', $i + 2 );
			$strings = 0;
			$concat  = 0;
			$suspect = false;
			for ( $j = $i + 2; $j < $end; $j++ ) {
				[ $type, $text ] = $this->t[ $j ];
				if ( T_CONSTANT_ENCAPSED_STRING === $type ) {
					++$strings;
				} elseif ( '.' === $type ) {
					++$concat;
				} elseif ( T_STRING === $type && in_array( strtolower( $text ), array_merge( self::DECODERS, array( 'chr', 'str_replace', 'implode', 'join' ) ), true ) ) {
					$suspect = true;
				}
			}
			$short = ( $end - $i ) < 200;
			if ( $short && ( $suspect || ( $strings >= 3 && $concat >= 2 ) ) ) {
				$out[ $this->t[ $i ][1] ] = $this->t[ $i ][2];
			}
		}
		return $out;
	}

	/**
	 * @param list<array{name: string, open: int, close: int, line: int, suppressed: bool}>                $calls   Calls.
	 * @param array{input: array<string, true>, decoded: array<string, true>, remote: array<string, true>} $tainted Tainted variables.
	 */
	private function check_sinks( array $calls, array $tainted ): void {
		$has_eval = false;
		foreach ( $calls as $c ) {
			$is_eval = 'eval' === $c['name'];
			$is_sink = $is_eval || in_array( $c['name'], self::EXEC_SINKS, true );
			$is_inc  = 'include' === $c['name'];
			if ( 'preg_replace' === $c['name'] && $this->pattern_has_e_modifier( $c['open'] + 1, $this->first_arg_end( $c['open'], $c['close'] ) ) ) {
				// /e no longer runs on PHP 8, but its presence shows code written to execute replacements.
				$this->add( 'preg_replace_e', 'Uses the code-executing preg_replace /e modifier', 25, $c['line'] );
			}
			if ( ! $is_sink && ! $is_inc ) {
				continue;
			}
			$has_eval = $has_eval || $is_eval;

			$direct_input   = false;
			$indirect_input = false;
			$decoder        = false;
			$fetched        = false;
			// Only the first argument decides what runs (the code, command or callback).
			// Later arguments are data, e.g. call_user_func( $cb, $_POST ) is ordinary.
			$end         = $is_inc ? $c['close'] : $this->first_arg_end( $c['open'], $c['close'] );
			$is_callback = in_array( $c['name'], array( 'call_user_func', 'call_user_func_array' ), true );
			if ( $is_callback ) {
				// array( $obj, 'method' ) / [ Foo::class, ... ] callbacks are confined to one class's methods.
				$first = $this->t[ $c['open'] + 1 ][0] ?? null;
				if ( '[' === $first || T_ARRAY === $first ) {
					continue;
				}
			}
			for ( $j = $c['open'] + 1; $j < $end; $j++ ) {
				[ $type, $text ] = $this->t[ $j ];
				if ( T_VARIABLE === $type ) {
					if ( in_array( $text, self::INPUTS, true ) ) {
						$direct_input = true;
					} elseif ( isset( $tainted['input'][ $text ] ) ) {
						$indirect_input = true;
					} elseif ( isset( $tainted['decoded'][ $text ] ) ) {
						$decoder = true;
					}
					if ( isset( $tainted['remote'][ $text ] ) ) {
						$fetched = true;
					}
				} elseif ( T_STRING === $type ) {
					$fn = strtolower( $text );
					if ( in_array( $fn, self::DECODERS, true ) ) {
						$decoder = true;
					} elseif ( 'getallheaders' === $fn ) {
						$direct_input = true;
					} elseif ( in_array( $fn, self::REMOTE_FETCH, true ) ) {
						$fetched = true;
					}
				}
			}

			$label = $is_inc ? 'include/require' : $c['name'] . '()';
			if ( $direct_input ) {
				$this->add( 'exec_sink_input', sprintf( '%s receives HTTP request data directly', $label ), $is_inc ? 60 : 70, $c['line'], true );
			} elseif ( $indirect_input && ! $is_inc && ! $is_callback ) {
				$this->add( 'exec_sink_tainted', sprintf( '%s receives a variable filled from HTTP request data', $label ), 55, $c['line'], true );
			} elseif ( $decoder && $is_eval ) {
				$this->add( 'exec_sink_decode', sprintf( '%s executes decoded data', $label ), 45, $c['line'], true );
			}
			if ( $fetched && ( $is_eval || $is_inc ) ) {
				$this->add( 'remote_code_execution', sprintf( '%s runs content fetched from another location', $label ), 60, $c['line'], true );
			}
			if ( $c['suppressed'] && $is_sink ) {
				$this->add( 'suppressed_sink', sprintf( 'Errors from %s are deliberately silenced with @', $label ), 10, $c['line'] );
			}
		}
		if ( $has_eval && ! $this->has( 'exec_sink_input' ) && ! $this->has( 'exec_sink_decode' ) && ! $this->has( 'exec_sink_tainted' ) ) {
			$line = 0;
			foreach ( $calls as $c ) {
				if ( 'eval' === $c['name'] ) {
					$line = $c['line'];
					break;
				}
			}
			$this->add( 'eval_present', 'Uses eval()', 10, $line );
		}
	}

	/**
	 * @param array<string, int> $computed Computed-name variables.
	 */
	private function check_dynamic_calls( array $computed ): void {
		if ( ! $computed ) {
			return;
		}
		$n = count( $this->t );
		for ( $i = 0; $i < $n - 1; $i++ ) {
			if ( T_VARIABLE === $this->t[ $i ][0] && '(' === $this->t[ $i + 1 ][0] && isset( $computed[ $this->t[ $i ][1] ] ) ) {
				$prev = $this->t[ $i - 1 ][0] ?? null;
				if ( in_array( $prev, array( T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_NEW ), true ) ) {
					continue;
				}
				$this->add( 'dynamic_call_obfuscated', 'Calls a function whose name is assembled or decoded at runtime', 35, $this->t[ $i ][2] );
				$close = $this->matching_paren( $i + 1 );
				for ( $j = $i + 2; $j < $close; $j++ ) {
					if ( T_VARIABLE === $this->t[ $j ][0] && in_array( $this->t[ $j ][1], self::INPUTS, true ) ) {
						$this->add( 'dynamic_call_input', 'Passes HTTP request data to that hidden function', 40, $this->t[ $i ][2], true );
						break;
					}
				}
				return;
			}
		}
	}

	private function check_strings(): void {
		$hex_escapes = 0;
		$hex_len     = 0;
		$long_line   = 0;
		$long_found  = false;
		foreach ( $this->t as [ $type, $text, $line ] ) {
			if ( T_CONSTANT_ENCAPSED_STRING !== $type && T_ENCAPSED_AND_WHITESPACE !== $type ) {
				continue;
			}
			$len = strlen( $text );
			if ( ! $long_found && $len >= 1000 ) {
				$body = trim( $text, "'\"" );
				if ( preg_match( '/^[A-Za-z0-9+\/=\s]+$/', $body ) && Text::entropy( $body ) > 4.5 ) {
					$long_found = true;
					$long_line  = $line;
				}
			}
			$count = preg_match_all( '/\\\\x[0-9a-fA-F]{2}|\\\\[0-7]{3}/', $text );
			if ( $count ) {
				$hex_escapes += (int) $count;
				$hex_len     += $len;
			}
		}
		if ( $long_found ) {
			$this->add( 'long_encoded_string', 'Contains a long high-entropy encoded string', 20, $long_line );
		}
		if ( $hex_escapes >= 60 && $hex_len > 0 && ( $hex_escapes * 4 ) / $hex_len > 0.3 ) {
			$this->add( 'hex_escape_obfuscation', sprintf( 'Contains %d hex/octal escape sequences in strings', $hex_escapes ), 25, 0 );
		}
	}

	/**
	 * @param array<string, int> $call_set Call name => count.
	 */
	private function check_counts( array $call_set ): void {
		if ( ( $call_set['chr'] ?? 0 ) >= 25 ) {
			$this->add( 'chr_obfuscation', sprintf( 'Builds strings from %d chr() calls', $call_set['chr'] ), 25, 0 );
		}
		$gotos   = 0;
		$globals = 0;
		foreach ( $this->t as [ $type, $text ] ) {
			if ( T_GOTO === $type ) {
				++$gotos;
			} elseif ( T_VARIABLE === $type && '$GLOBALS' === $text ) {
				++$globals;
			}
		}
		if ( $gotos >= 10 ) {
			$this->add( 'goto_obfuscation', sprintf( 'Uses goto %d times (typical of obfuscators)', $gotos ), 25, 0 );
		}
		if ( $globals >= 30 ) {
			$this->add( 'globals_obfuscation', sprintf( 'Accesses $GLOBALS %d times (typical of obfuscators)', $globals ), 20, 0 );
		}
		$shell = 0;
		foreach ( self::SHELL_FUNCS as $fn ) {
			$shell += isset( $call_set[ $fn ] ) ? 1 : 0;
		}
		if ( $shell >= 3 ) {
			$this->add( 'many_shell_functions', sprintf( 'Calls %d different shell-execution functions', $shell ), 20, 0 );
		}
	}

	/**
	 * @param array<string, int> $call_set Call name => count.
	 */
	private function check_combinations( array $call_set ): void {
		$has = static fn( string $name ): bool => isset( $call_set[ $name ] );

		if ( $has( 'move_uploaded_file' ) ) {
			$auth = false;
			foreach ( self::AUTH_CHECKS as $fn ) {
				$auth = $auth || $has( $fn );
			}
			if ( ! $auth ) {
				$this->add( 'upload_without_checks', 'Saves uploaded files with no capability, nonce or WordPress upload checks in this file', 30, 0 );
			}
		}

		$shell_prep = (int) ( $has( 'set_time_limit' ) ) + (int) ( $has( 'ignore_user_abort' ) ) + (int) $this->has_call_with_zero( 'error_reporting' );
		if ( $shell_prep >= 2 && ( $has( 'eval' ) || $has( 'system' ) || $has( 'shell_exec' ) || $has( 'passthru' ) || $has( 'exec' ) ) ) {
			$this->add( 'shell_preamble', 'Disables error reporting / time limits before executing code (common in web shells)', 15, 0 );
		}

		if ( ( $has( 'file_put_contents' ) || $has( 'fwrite' ) || $has( 'fputs' ) ) && $this->has_literal_containing( '<?php' ) ) {
			$this->add( 'writes_php_code', 'Writes PHP code into files', 20, 0 );
		}
	}

	private function to_finding(): ?Finding {
		if ( ! $this->indicators ) {
			return null;
		}
		$score    = 0;
		$compound = false;
		foreach ( $this->indicators as $ind ) {
			$score   += $ind['weight'];
			$compound = $compound || ( $ind['compound'] && $ind['weight'] >= 55 );
		}
		if ( $score < self::WEAK_THRESHOLD ) {
			return null;
		}
		$strong = $score >= self::STRONG_THRESHOLD && ( count( $this->indicators ) >= 2 || $compound );

		$evidence = array();
		foreach ( $this->indicators as $ind ) {
			$evidence[] = array(
				'type'    => 'heuristic',
				'id'      => $ind['id'],
				'label'   => $ind['label'],
				'weight'  => $ind['weight'],
				'line'    => $ind['line'],
				'excerpt' => $ind['line'] > 0 ? Text::clean( $this->lines[ $ind['line'] - 1 ] ?? '', 200 ) : '',
			);
		}
		$evidence[] = array(
			'type'  => 'score',
			'score' => $score,
		);

		if ( $strong ) {
			return new Finding(
				self::RULE_ID,
				'heuristic',
				Classification::SUSPICIOUS_STRONG,
				$score >= 100 ? Classification::SEVERITY_CRITICAL : Classification::SEVERITY_HIGH,
				min( 85, $score ),
				__( 'Suspicious code: strong indicators', 'nsol-security-monitor' ),
				/* translators: %d: heuristic score. */
				sprintf( __( 'Several code patterns typical of malware were found together (heuristic score %d). This is not a confirmed malware signature; review the evidence.', 'nsol-security-monitor' ), $score ),
				__( 'Compare the file with a clean copy from its original source. If you cannot explain the flagged code, treat the site as compromised: replace the file, change passwords and review administrator accounts.', 'nsol-security-monitor' ),
				$evidence
			);
		}
		return new Finding(
			self::RULE_ID,
			'heuristic',
			Classification::SUSPICIOUS_WEAK,
			Classification::SEVERITY_MEDIUM,
			min( 60, $score ),
			__( 'Suspicious code: weak indicators', 'nsol-security-monitor' ),
			/* translators: %d: heuristic score. */
			sprintf( __( 'Some unusual code patterns were found (heuristic score %d). Legitimate code sometimes looks like this.', 'nsol-security-monitor' ), $score ),
			__( 'Review the flagged lines. If the file belongs to a plugin or theme you trust and recognise the code, mark it as a false positive.', 'nsol-security-monitor' ),
			$evidence
		);
	}

	private function add( string $id, string $label, int $weight, int $line, bool $compound = false ): void {
		if ( $this->has( $id ) ) {
			return;
		}
		$this->indicators[] = array(
			'id'       => $id,
			'label'    => $label,
			'weight'   => $weight,
			'line'     => $line,
			'compound' => $compound,
		);
	}

	private function has( string $id ): bool {
		foreach ( $this->indicators as $ind ) {
			if ( $ind['id'] === $id ) {
				return true;
			}
		}
		return false;
	}

	private function has_literal_containing( string $needle ): bool {
		foreach ( $this->t as [ $type, $text ] ) {
			if ( T_CONSTANT_ENCAPSED_STRING === $type && false !== stripos( $text, $needle ) ) {
				return true;
			}
		}
		return false;
	}

	private function has_call_with_zero( string $name ): bool {
		$n = count( $this->t );
		for ( $i = 0; $i < $n - 3; $i++ ) {
			if ( T_STRING === $this->t[ $i ][0] && strtolower( $this->t[ $i ][1] ) === $name && '(' === $this->t[ $i + 1 ][0] && T_LNUMBER === $this->t[ $i + 2 ][0] && '0' === $this->t[ $i + 2 ][1] ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether a single string-literal argument is a regex with the e modifier.
	 */
	private function pattern_has_e_modifier( int $from, int $to ): bool {
		if ( $to - $from !== 1 || T_CONSTANT_ENCAPSED_STRING !== $this->t[ $from ][0] ) {
			return false;
		}
		$re = substr( $this->t[ $from ][1], 1, -1 );
		if ( strlen( $re ) < 3 ) {
			return false;
		}
		$open  = $re[0];
		$pairs = array(
			'(' => ')',
			'{' => '}',
			'[' => ']',
			'<' => '>',
		);
		if ( ctype_alnum( $open ) || '\\' === $open || ctype_space( $open ) ) {
			return false;
		}
		$close = $pairs[ $open ] ?? $open;
		$pos   = strrpos( $re, $close );
		if ( false === $pos || 0 === $pos ) {
			return false;
		}
		$flags = substr( $re, $pos + 1 );
		return '' !== $flags && 1 === preg_match( '/^[a-zA-Z]+$/', $flags ) && str_contains( $flags, 'e' );
	}

	/**
	 * Index of the first top-level comma inside a call, or the closing paren.
	 */
	private function first_arg_end( int $open, int $close ): int {
		$depth = 0;
		for ( $i = $open + 1; $i < $close; $i++ ) {
			$type = $this->t[ $i ][0];
			if ( '(' === $type || '[' === $type || '{' === $type ) {
				++$depth;
			} elseif ( ')' === $type || ']' === $type || '}' === $type ) {
				--$depth;
			} elseif ( ',' === $type && 0 === $depth ) {
				return $i;
			}
		}
		return $close;
	}

	private function matching_paren( int $open ): int {
		$depth = 0;
		$n     = count( $this->t );
		for ( $i = $open; $i < $n; $i++ ) {
			$type = $this->t[ $i ][0];
			if ( '(' === $type ) {
				++$depth;
			} elseif ( ')' === $type ) {
				--$depth;
				if ( 0 === $depth ) {
					return $i;
				}
			}
		}
		return $n;
	}

	private function find( string $char, int $from ): int {
		$n = count( $this->t );
		for ( $i = $from; $i < $n; $i++ ) {
			if ( $char === $this->t[ $i ][0] ) {
				return $i;
			}
		}
		return $n;
	}
}
