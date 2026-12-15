<?php
declare( strict_types=1 );

namespace NsolSecurityMonitor\Tests\unit;

use PHPUnit\Framework\TestCase;
use NsolSecurityMonitor\Integrity\UpdateEvents;

final class UpdateEventsMatchTest extends TestCase {

	/** @return array<string, mixed> */
	private static function event( string $action, array $paths, int $started = 1000, int $finished = 1060 ): array {
		return array(
			'id'       => $action . $started,
			'kind'     => 'plugin',
			'action'   => $action,
			'started'  => $started,
			'finished' => $finished,
			'items'    => array( array( 'slug' => 'x', 'paths' => $paths ) ),
		);
	}

	public function test_path_in_scope_forms(): void {
		$this->assertTrue( UpdateEvents::path_in( '/p/x/a/b.php', '/p/x/' ) );
		$this->assertFalse( UpdateEvents::path_in( '/p/xy/b.php', '/p/x/' ) );
		$this->assertTrue( UpdateEvents::path_in( '/p/a.php', '/p/*' ) );
		$this->assertFalse( UpdateEvents::path_in( '/p/sub/a.php', '/p/*' ) );
		$this->assertTrue( UpdateEvents::path_in( '/p/hello.php', '/p/hello.php' ) );
		$this->assertFalse( UpdateEvents::path_in( '/p/hello.php.bak', '/p/hello.php' ) );
	}

	public function test_change_inside_window_and_scope_matches(): void {
		$events = array( self::event( 'update', array( '/p/x/' ) ) );
		$this->assertNotNull( UpdateEvents::match( $events, '/p/x/x.php', 'modified', 1030 ) );
		$this->assertNotNull( UpdateEvents::match( $events, '/p/x/x.php', 'added', 1000 - UpdateEvents::SLACK ) );
		$this->assertNotNull( UpdateEvents::match( $events, '/p/x/x.php', 'added', 1060 + UpdateEvents::SLACK ) );
	}

	public function test_change_outside_window_or_scope_does_not_match(): void {
		$events = array( self::event( 'update', array( '/p/x/' ) ) );
		$this->assertNull( UpdateEvents::match( $events, '/p/x/x.php', 'modified', 1060 + UpdateEvents::SLACK + 1 ) );
		$this->assertNull( UpdateEvents::match( $events, '/p/x/x.php', 'modified', 1000 - UpdateEvents::SLACK - 1 ) );
		$this->assertNull( UpdateEvents::match( $events, '/p/other/x.php', 'modified', 1030 ) );
	}

	public function test_delete_events_explain_only_deletions(): void {
		$events = array( self::event( 'delete', array( '/p/x/' ) ) );
		$this->assertNull( UpdateEvents::match( $events, '/p/x/x.php', 'added', 1030 ) );
		$this->assertNotNull( UpdateEvents::match( $events, '/p/x/x.php', 'deleted', 0 ) );
	}

	public function test_activation_does_not_explain_deletions(): void {
		$events = array( self::event( 'activate', array( '/p/x/' ) ) );
		$this->assertNull( UpdateEvents::match( $events, '/p/x/x.php', 'deleted', 0 ) );
	}
}
