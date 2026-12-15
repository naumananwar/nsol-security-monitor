<?php
/**
 * Removes credentials from file contents before they are stored or shown.
 *
 * Applies to every file shown in the comparison view and to every stored
 * copy. It fails closed: once a name that looks like a secret is assigned
 * (DB_PASSWORD, AUTH_KEY, $api_key, 'secret' => ..., $cfg['password'] = ...),
 * every literal in the assigned expression is removed, whatever the
 * expression is (a plain string, a getenv() call with a fallback, a
 * concatenation, a number, a heredoc). PHP is read with PHP's own tokenizer,
 * so nesting and quoting cannot hide a value. In other text files (.env,
 * .ini, JSON, YAML, XML) the rest of any line that assigns such a name is
 * removed. Each removed value is replaced by a short keyed fingerprint, so a
 * comparison still shows that a secret changed without revealing it.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Integrity;

defined( 'ABSPATH' ) || exit;

final class SecretRedactor {

	private const CONSTANT_NAME = '/(PASSWORD|PASSWD|PASS|PWD|SECRET|TOKEN|KEY|SALT|AUTH|CREDENTIAL|PRIVATE|DB_USER|LICEN[CS]E)/i';

	private const VARIABLE_NAME = '/(pass(word|wd)?|pwd|secret|token|api[_\-]?key|private[_\-]?key|access[_\-]?key|salt|credential|auth[_\-]?key|licen[cs]e[_\-]?key|client[_\-]?secret|(?:^|[_.\-])pw(?:$|[_.\-]))/i';

	private const PHP_EXTENSIONS = array( 'php', 'phtml', 'inc', 'php3', 'php4', 'php5', 'php7', 'php8', 'phps' );

	/**
	 * @return array{content: string, count: int}
	 */
	public static function redact( string $content, string $file_name ): array {
		$count = 0;
		$name  = strtolower( basename( $file_name ) );
		$ext   = strtolower( (string) pathinfo( $name, PATHINFO_EXTENSION ) );

		if ( in_array( $ext, self::PHP_EXTENSIONS, true ) || str_contains( $content, '<?php' ) || str_contains( $content, '<?=' ) ) {
			$content = self::redact_php( $content, $count );
		} else {
			$content = self::redact_lines( $content, $count );
		}
		return array(
			'content' => $content,
			'count'   => $count,
		);
	}

	/**
	 * Whether a name (constant, variable, array key or setting) looks like it holds a secret.
	 */
	public static function is_secret_name( string $name ): bool {
		return 1 === preg_match( self::CONSTANT_NAME, $name ) || 1 === preg_match( self::VARIABLE_NAME, $name );
	}

	/**
	 * Other text files: drop everything after the separator on any line
	 * whose key looks like a secret (KEY=value, key: value, "key": "value",
	 * <password>value</password>).
	 */
	private static function redact_lines( string $content, int &$count ): string {
		$content = (string) preg_replace_callback(
			'/^(\s*(?:export\s+)?["\']?([A-Za-z0-9_.\-]+)["\']?\s*[=:]\s*)(\S.*?)\s*$/m',
			static function ( array $m ) use ( &$count ): string {
				if ( ! self::is_secret_name( $m[2] ) ) {
					return $m[0];
				}
				++$count;
				return $m[1] . self::marker( $m[3], $m[2] );
			},
			$content
		);
		return (string) preg_replace_callback(
			'/(<([A-Za-z0-9_.\-]+)[^>]*>)([^<]+)(<\/\2>)/',
			static function ( array $m ) use ( &$count ): string {
				if ( ! self::is_secret_name( $m[2] ) || '' === trim( $m[3] ) ) {
					return $m[0];
				}
				++$count;
				return $m[1] . self::marker( $m[3], $m[2] ) . $m[4];
			},
			$content
		);
	}

	/**
	 * PHP: find assignments to secret-looking names with the tokenizer and
	 * replace every literal in the assigned expression.
	 */
	private static function redact_php( string $content, int &$count ): string {
		$prefix = '';
		if ( ! str_contains( $content, '<?php' ) && ! str_contains( $content, '<?=' ) ) {
			// A fragment (a stored excerpt): read it as code.
			$prefix = "<?php\n";
		}
		$tokens = token_get_all( $prefix . $content );
		$n      = count( $tokens );
		$out    = '';
		$i      = 0;
		while ( $i < $n ) {
			$region = self::secret_region( $tokens, $i );
			if ( null === $region ) {
				$out .= self::text( $tokens[ $i ] );
				++$i;
				continue;
			}
			list( $start, $end, $label ) = $region;
			for ( $k = $i; $k < $start; $k++ ) {
				$out .= self::text( $tokens[ $k ] );
			}
			for ( $k = $start; $k < $end; $k++ ) {
				$out .= self::redact_token( $tokens[ $k ], $label );
			}
			++$count;
			$i = $end;
		}
		return '' !== $prefix ? (string) substr( $out, strlen( $prefix ) ) : $out;
	}

	/**
	 * If the token at $i starts an assignment to a secret-looking name,
	 * returns [first value token, token after the value, name].
	 *
	 * @param array<int, array{0: int, 1: string, 2: int}|string> $tokens Tokens.
	 * @return array{0: int, 1: int, 2: string}|null
	 */
	private static function secret_region( array $tokens, int $i ): ?array {
		$t = $tokens[ $i ];
		if ( ! is_array( $t ) ) {
			return null;
		}
		switch ( $t[0] ) {
			case T_STRING:
				// A define() call with a secret-looking constant name.
				if ( 'define' !== strtolower( $t[1] ) ) {
					return null;
				}
				$open = self::next( $tokens, $i );
				if ( null === $open || '(' !== $tokens[ $open ] ) {
					return null;
				}
				$name_at = self::next( $tokens, $open );
				if ( null === $name_at || ! is_array( $tokens[ $name_at ] ) || T_CONSTANT_ENCAPSED_STRING !== $tokens[ $name_at ][0] ) {
					return null;
				}
				$name = trim( $tokens[ $name_at ][1], '\'"' );
				if ( 1 !== preg_match( self::CONSTANT_NAME, $name ) ) {
					return null;
				}
				$comma = self::next( $tokens, $name_at );
				if ( null === $comma || ',' !== $tokens[ $comma ] ) {
					return null;
				}
				return array( $comma + 1, self::value_end( $tokens, $comma + 1, array( ')' ) ), $name );

			case T_CONST:
				// A const declaration with a secret-looking name.
				$name_at = self::next( $tokens, $i );
				if ( null === $name_at || ! is_array( $tokens[ $name_at ] ) || T_STRING !== $tokens[ $name_at ][0] || 1 !== preg_match( self::CONSTANT_NAME, $tokens[ $name_at ][1] ) ) {
					return null;
				}
				$eq = self::next( $tokens, $name_at );
				if ( null === $eq || '=' !== $tokens[ $eq ] ) {
					return null;
				}
				return array( $eq + 1, self::value_end( $tokens, $eq + 1, array( ';', ',' ) ), $tokens[ $name_at ][1] );

			case T_VARIABLE:
				// Assignment to a secret-looking variable or property.
				$name = ltrim( $t[1], '$' );
				if ( ! self::is_secret_name( $name ) ) {
					return null;
				}
				$eq      = self::next( $tokens, $i );
				$assigns = null !== $eq && ( '=' === $tokens[ $eq ] || ( is_array( $tokens[ $eq ] ) && T_COALESCE_EQUAL === $tokens[ $eq ][0] ) );
				if ( ! $assigns ) {
					return null;
				}
				return array( $eq + 1, self::value_end( $tokens, $eq + 1, array( ';', ',' ) ), $name );

			case T_CONSTANT_ENCAPSED_STRING:
				$name = trim( $t[1], '\'"' );
				// Strings such as the argument of putenv() that hold a secret-looking NAME=value pair.
				if ( preg_match( '/^([A-Za-z0-9_.\-]+)=/', $name, $m ) && self::is_secret_name( $m[1] ) ) {
					return array( $i, $i + 1, $m[1] );
				}
				if ( ! self::is_secret_name( $name ) ) {
					return null;
				}
				$after = self::next( $tokens, $i );
				if ( null === $after ) {
					return null;
				}
				// Array element with a secret-looking key.
				if ( is_array( $tokens[ $after ] ) && T_DOUBLE_ARROW === $tokens[ $after ][0] ) {
					return array( $after + 1, self::value_end( $tokens, $after + 1, array( ',', ')', ']' ) ), $name );
				}
				// Assignment to an array element with a secret-looking key.
				if ( ']' === $tokens[ $after ] ) {
					$eq = self::next( $tokens, $after );
					if ( null !== $eq && '=' === $tokens[ $eq ] ) {
						return array( $eq + 1, self::value_end( $tokens, $eq + 1, array( ';' ) ), $name );
					}
				}
				return null;
		}
		return null;
	}

	/**
	 * Index of the first token at depth 0 that is one of $stops (or the end).
	 *
	 * @param array<int, array{0: int, 1: string, 2: int}|string> $tokens Tokens.
	 * @param list<string>                                        $stops  Terminators.
	 */
	private static function value_end( array $tokens, int $from, array $stops ): int {
		$depth = 0;
		$n     = count( $tokens );
		for ( $k = $from; $k < $n; $k++ ) {
			$t = $tokens[ $k ];
			if ( is_array( $t ) ) {
				if ( in_array( $t[0], array( T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES ), true ) ) {
					++$depth;
				} elseif ( T_CLOSE_TAG === $t[0] && 0 === $depth ) {
					return $k;
				}
				continue;
			}
			if ( 0 === $depth && in_array( $t, $stops, true ) ) {
				return $k;
			}
			if ( in_array( $t, array( '(', '[', '{' ), true ) ) {
				++$depth;
			} elseif ( in_array( $t, array( ')', ']', '}' ), true ) ) {
				--$depth;
				if ( $depth < 0 ) {
					return $k;
				}
			}
		}
		return $n;
	}

	/**
	 * Index of the next token that is not whitespace or a comment.
	 *
	 * @param array<int, array{0: int, 1: string, 2: int}|string> $tokens Tokens.
	 */
	private static function next( array $tokens, int $i ): ?int {
		$n = count( $tokens );
		for ( $k = $i + 1; $k < $n; $k++ ) {
			if ( is_array( $tokens[ $k ] ) && in_array( $tokens[ $k ][0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) {
				continue;
			}
			return $k;
		}
		return null;
	}

	/**
	 * @param array{0: int, 1: string, 2: int}|string $t Token.
	 */
	private static function text( array|string $t ): string {
		return is_array( $t ) ? $t[1] : $t;
	}

	/**
	 * Literals become markers; code (function names, operators) stays, so
	 * the shape of the line is still visible.
	 *
	 * @param array{0: int, 1: string, 2: int}|string $t     Token.
	 * @param string                                  $label Setting name.
	 */
	private static function redact_token( array|string $t, string $label ): string {
		if ( ! is_array( $t ) ) {
			return $t;
		}
		switch ( $t[0] ) {
			case T_CONSTANT_ENCAPSED_STRING:
				$quote = $t[1][0];
				if ( '\'' !== $quote && '"' !== $quote ) {
					$quote = '\'';
				}
				return $quote . self::marker( $t[1], $label ) . $quote;
			case T_ENCAPSED_AND_WHITESPACE:
			case T_LNUMBER:
			case T_DNUMBER:
			case T_INLINE_HTML:
				return self::marker( $t[1], $label );
			case T_START_HEREDOC:
			case T_END_HEREDOC:
			case T_WHITESPACE:
			case T_COMMENT:
			case T_DOC_COMMENT:
				return $t[1];
			default:
				return $t[1];
		}
	}

	/**
	 * Keyed by the setting name too, so equal values under different names
	 * (a password equal to the user name) do not show as equal.
	 */
	private static function marker( string $value, string $name ): string {
		$key = function_exists( 'wp_salt' ) ? wp_salt( 'auth' ) : 'nsolsm';
		return '[redacted:' . substr( hash_hmac( 'sha256', strtolower( $name ) . "\0" . $value, $key ), 0, 8 ) . ']';
	}
}
