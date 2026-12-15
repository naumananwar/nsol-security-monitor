<?php
/**
 * Unit test bootstrap. Unit tests run without WordPress; WP functions are
 * stubbed per test with Brain Monkey.
 */
define( 'ABSPATH', sys_get_temp_dir() . '/nsolsm-abspath/' );
if ( ! is_dir( ABSPATH ) ) {
	mkdir( ABSPATH, 0777, true );
}
foreach ( array( 'WP_CONTENT_DIR' => ABSPATH . 'wp-content', 'HOUR_IN_SECONDS' => 3600, 'DAY_IN_SECONDS' => 86400, 'WEEK_IN_SECONDS' => 604800 ) as $const => $value ) {
	if ( ! defined( $const ) ) {
		define( $const, $value );
	}
}
require dirname( __DIR__ ) . '/vendor/autoload.php';
if ( ! class_exists( 'WP_Error' ) ) {
	// Minimal stand-in so validators can be tested without WordPress.
	class WP_Error {
		public function __construct( public string $code = '', public string $message = '', public mixed $data = null ) {}
		public function get_error_message(): string { return $this->message; }
		public function get_error_code(): string { return $this->code; }
	}
}
