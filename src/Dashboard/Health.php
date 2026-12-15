<?php
/**
 * Security health indicator built from transparent, documented rules.
 *
 * There is no numeric score. Each rule is a yes/no question about real data
 * collected by the modules ("Is known malware open?"), with a fixed weight
 * (critical, high, medium, low). The overall level is derived mechanically:
 *
 * - critical:   at least one critical rule fails;
 * - attention:  a high or medium rule fails;
 * - incomplete: nothing fails, but some rules could not be evaluated yet
 *               (for example no scan has run);
 * - good:       every critical, high and medium rule passes.
 *
 * Low rules are recommendations and never change the level. "Good" means
 * only that these checks found nothing; it never means the site is secure.
 * The rules are listed in docs/health-rules.md and shown on the dashboard.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Dashboard;

use NsolSecurityMonitor\Core\Container;
use NsolSecurityMonitor\Hardening\HardeningManager;
use NsolSecurityMonitor\Integrity\ChangeRepository;
use NsolSecurityMonitor\Integrity\IntegrityRunner;
use NsolSecurityMonitor\Login\LoginManager;
use NsolSecurityMonitor\Login\SafeMode;
use NsolSecurityMonitor\Scanner\Classification;
use NsolSecurityMonitor\Scanner\FindingRepository;
use NsolSecurityMonitor\Scanner\ScanRepository;
use NsolSecurityMonitor\Vulnerabilities\VulnerabilityManager;

defined( 'ABSPATH' ) || exit;

final class Health {

	public const PASS    = 'pass';
	public const FAIL    = 'fail';
	public const UNKNOWN = 'unknown';

	public const CRITICAL = 'critical';
	public const HIGH     = 'high';
	public const MEDIUM   = 'medium';
	public const LOW      = 'low';

	public const SCAN_MAX_AGE      = 8 * DAY_IN_SECONDS;
	public const INTEGRITY_MAX_AGE = 3 * DAY_IN_SECONDS;

	private const RANK = array(
		self::CRITICAL => 4,
		self::HIGH     => 3,
		self::MEDIUM   => 2,
		self::LOW      => 1,
	);

	/**
	 * Collects the facts the rules need from the modules.
	 *
	 * @return array<string, int|bool>
	 */
	public static function facts( Container $c ): array {
		$findings = $c->get( FindingRepository::class )->open_summary();
		$scans    = $c->get( ScanRepository::class );
		$last     = null;
		foreach ( array( 'quick', 'full' ) as $type ) {
			$row = $scans->last_completed( $type );
			if ( $row && ( ! $last || (int) $row['id'] > (int) $last['id'] ) ) {
				$last = $row;
			}
		}
		$vuln     = $c->get( VulnerabilityManager::class )->overview();
		$baseline = IntegrityRunner::baseline_info();
		$int_last = $scans->last_completed( IntegrityRunner::TYPE );
		$changes  = $c->get( ChangeRepository::class )->unresolved_summary();
		$login    = $c->get( LoginManager::class )->overview();
		$hard     = $c->get( HardeningManager::class )->latest();
		$counts   = HardeningManager::counts( $hard['results'] );
		return array(
			'now'               => time(),
			'scanned_at'        => $last ? (int) strtotime( $last['finished_at'] . ' UTC' ) : 0,
			'known_malware'     => (int) ( $findings['by_classification'][ Classification::KNOWN_MALWARE ] ?? 0 ),
			'suspicious_strong' => (int) ( $findings['by_classification'][ Classification::SUSPICIOUS_STRONG ] ?? 0 ),
			'core_modified'     => (int) ( $findings['by_classification'][ Classification::INTEGRITY_MISMATCH ] ?? 0 ),
			'vuln_checked'      => ! $vuln['freshness']['never'],
			'vuln_stale'        => (bool) $vuln['freshness']['stale'],
			'vuln_enabled'      => (bool) $vuln['enabled'],
			'vuln_database'     => (bool) $vuln['plugin_database'],
			'vuln_critical'     => (int) $vuln['counts']['by_severity']['critical'],
			'vuln_high'         => (int) $vuln['counts']['by_severity']['high'],
			'updates'           => (int) $vuln['health']['updates'],
			'closed'            => count( $vuln['health']['closed'] ),
			'baseline_ready'    => 'ready' === $baseline['status'],
			'integrity_at'      => $int_last ? (int) strtotime( $int_last['finished_at'] . ' UTC' ) : 0,
			'changes_high'      => (int) ( $changes['by_risk']['high'] ?? 0 ) + (int) ( $changes['by_risk']['critical'] ?? 0 ),
			'login_limits'      => (bool) $login['policy']['enabled'] && ! SafeMode::active(),
			'admins_total'      => (int) $login['admins']['total'],
			'admins_no_2fa'     => (int) $login['admins']['no_2fa'],
			'hardening_at'      => (int) $hard['checked_at'],
			'hardening_fail'    => (int) $counts['fail'],
			'hardening_warning' => (int) $counts['warning'],
		);
	}

	/**
	 * Evaluates the rules. Pure: depends only on $f, so it is unit-tested.
	 *
	 * @param array<string, int|bool> $f Facts from facts().
	 * @return array{level: string, passed: int, evaluated: int, rules: list<array{id: string, label: string, severity: string, status: string, detail: string, action: array{label: string, route: string, hash: string}|null}>, actions: list<array<string, mixed>>}
	 */
	public static function evaluate( array $f ): array {
		$now     = (int) $f['now'];
		$scanned = (int) $f['scanned_at'] > 0;
		$rules   = array();

		$rules[] = self::rule(
			'known_malware',
			__( 'Known malware', 'nsol-security-monitor' ),
			self::CRITICAL,
			$scanned ? ( $f['known_malware'] > 0 ? self::FAIL : self::PASS ) : self::UNKNOWN,
			$scanned
				/* translators: %d: number of files. */
				? ( $f['known_malware'] > 0 ? sprintf( _n( '%d file matches a known malware signature.', '%d files match a known malware signature.', (int) $f['known_malware'], 'nsol-security-monitor' ), (int) $f['known_malware'] ) : __( 'No open findings match a known malware signature.', 'nsol-security-monitor' ) )
				: __( 'No quick or full scan has completed yet.', 'nsol-security-monitor' ),
			$f['known_malware'] > 0 ? self::action( __( 'Review findings', 'nsol-security-monitor' ), 'findings' ) : ( $scanned ? null : self::action( __( 'Run a scan', 'nsol-security-monitor' ), 'scans' ) )
		);
		$rules[] = self::rule(
			'critical_vulnerabilities',
			__( 'Critical vulnerabilities', 'nsol-security-monitor' ),
			self::CRITICAL,
			$f['vuln_checked'] ? ( $f['vuln_critical'] > 0 ? self::FAIL : self::PASS ) : self::UNKNOWN,
			$f['vuln_checked']
				/* translators: %d: number of vulnerabilities. */
				? ( $f['vuln_critical'] > 0 ? sprintf( _n( '%d critical vulnerability is open.', '%d critical vulnerabilities are open.', (int) $f['vuln_critical'], 'nsol-security-monitor' ), (int) $f['vuln_critical'] ) : __( 'No critical vulnerabilities are known for the installed versions checked.', 'nsol-security-monitor' ) )
				: __( 'No vulnerability check has completed yet.', 'nsol-security-monitor' ),
			$f['vuln_critical'] > 0 || ! $f['vuln_checked'] ? self::action( __( 'Open vulnerabilities', 'nsol-security-monitor' ), 'vulnerabilities' ) : null
		);
		$rules[] = self::rule(
			'core_files',
			__( 'WordPress core files', 'nsol-security-monitor' ),
			self::HIGH,
			$scanned ? ( $f['core_modified'] > 0 ? self::FAIL : self::PASS ) : self::UNKNOWN,
			$scanned
				/* translators: %d: number of files. */
				? ( $f['core_modified'] > 0 ? sprintf( _n( '%d core file differs from WordPress.org.', '%d core files differ from WordPress.org.', (int) $f['core_modified'], 'nsol-security-monitor' ), (int) $f['core_modified'] ) : __( 'No open core file mismatches.', 'nsol-security-monitor' ) )
				: __( 'No scan has verified core files yet.', 'nsol-security-monitor' ),
			$f['core_modified'] > 0 ? self::action( __( 'Review findings', 'nsol-security-monitor' ), 'findings' ) : null
		);
		$rules[] = self::rule(
			'suspicious_code',
			__( 'Strongly suspicious code', 'nsol-security-monitor' ),
			self::HIGH,
			$scanned ? ( $f['suspicious_strong'] > 0 ? self::FAIL : self::PASS ) : self::UNKNOWN,
			$scanned
				/* translators: %d: number of findings. */
				? ( $f['suspicious_strong'] > 0 ? sprintf( _n( '%d strongly suspicious finding needs review.', '%d strongly suspicious findings need review.', (int) $f['suspicious_strong'], 'nsol-security-monitor' ), (int) $f['suspicious_strong'] ) : __( 'No strongly suspicious findings are open.', 'nsol-security-monitor' ) )
				: __( 'No quick or full scan has completed yet.', 'nsol-security-monitor' ),
			$f['suspicious_strong'] > 0 ? self::action( __( 'Review findings', 'nsol-security-monitor' ), 'findings' ) : null
		);
		$rules[] = self::rule(
			'high_vulnerabilities',
			__( 'High-severity vulnerabilities', 'nsol-security-monitor' ),
			self::HIGH,
			$f['vuln_checked'] ? ( $f['vuln_high'] > 0 ? self::FAIL : self::PASS ) : self::UNKNOWN,
			/* translators: %d: number of vulnerabilities. */
			$f['vuln_high'] > 0 ? sprintf( _n( '%d high-severity vulnerability is open.', '%d high-severity vulnerabilities are open.', (int) $f['vuln_high'], 'nsol-security-monitor' ), (int) $f['vuln_high'] ) : ( $f['vuln_checked'] ? __( 'None open.', 'nsol-security-monitor' ) : __( 'No vulnerability check has completed yet.', 'nsol-security-monitor' ) ),
			$f['vuln_high'] > 0 ? self::action( __( 'Open vulnerabilities', 'nsol-security-monitor' ), 'vulnerabilities' ) : null
		);
		$rules[] = self::rule(
			'risky_file_changes',
			__( 'High-risk file changes', 'nsol-security-monitor' ),
			self::HIGH,
			$f['baseline_ready'] ? ( $f['changes_high'] > 0 ? self::FAIL : self::PASS ) : self::UNKNOWN,
			$f['baseline_ready']
				/* translators: %d: number of changes. */
				? ( $f['changes_high'] > 0 ? sprintf( _n( '%d high or critical risk change is unreviewed.', '%d high or critical risk changes are unreviewed.', (int) $f['changes_high'], 'nsol-security-monitor' ), (int) $f['changes_high'] ) : __( 'No unreviewed high-risk changes.', 'nsol-security-monitor' ) )
				: __( 'No file baseline has been recorded.', 'nsol-security-monitor' ),
			$f['changes_high'] > 0 ? self::action( __( 'Review changes', 'nsol-security-monitor' ), 'integrity' ) : null
		);
		$rules[] = self::rule(
			'admin_two_factor',
			__( 'Two-factor authentication for administrators', 'nsol-security-monitor' ),
			self::HIGH,
			$f['admins_no_2fa'] > 0 ? self::FAIL : self::PASS,
			/* translators: 1: administrators without two-factor, 2: all administrators. */
			sprintf( __( '%1$d of %2$d administrators have not turned on two-factor authentication.', 'nsol-security-monitor' ), (int) $f['admins_no_2fa'], (int) $f['admins_total'] ),
			$f['admins_no_2fa'] > 0 ? self::action( __( 'Open login security', 'nsol-security-monitor' ), 'login' ) : null
		);
		$rules[] = self::rule(
			'login_limits',
			__( 'Failed login limits', 'nsol-security-monitor' ),
			self::HIGH,
			$f['login_limits'] ? self::PASS : self::FAIL,
			$f['login_limits'] ? __( 'Password guessing is limited.', 'nsol-security-monitor' ) : __( 'Failed login limits are off or safe mode is active.', 'nsol-security-monitor' ),
			$f['login_limits'] ? null : self::action( __( 'Login settings', 'nsol-security-monitor' ), 'settings', 'nsolsm-section-login' )
		);
		$age     = $scanned ? $now - (int) $f['scanned_at'] : 0;
		$rules[] = self::rule(
			'recent_scan',
			__( 'Recent malware scan (8 days)', 'nsol-security-monitor' ),
			self::MEDIUM,
			$scanned && $age <= self::SCAN_MAX_AGE ? self::PASS : self::FAIL,
			/* translators: %s: time since the scan, e.g. "3 days". */
			$scanned ? sprintf( __( 'Last quick or full scan %s ago.', 'nsol-security-monitor' ), human_time_diff( (int) $f['scanned_at'], $now ) ) : __( 'No quick or full scan has completed yet.', 'nsol-security-monitor' ),
			$scanned && $age <= self::SCAN_MAX_AGE ? null : self::action( __( 'Run a scan', 'nsol-security-monitor' ), 'scans' )
		);
		$int_ok  = $f['baseline_ready'] && (int) $f['integrity_at'] > 0 && $now - (int) $f['integrity_at'] <= self::INTEGRITY_MAX_AGE;
		$rules[] = self::rule(
			'integrity_monitoring',
			__( 'Recent file integrity check (3 days)', 'nsol-security-monitor' ),
			self::MEDIUM,
			$int_ok ? self::PASS : self::FAIL,
			! $f['baseline_ready'] ? __( 'No file baseline has been recorded.', 'nsol-security-monitor' ) : ( (int) $f['integrity_at'] > 0
				/* translators: %s: time since the check. */
				? sprintf( __( 'Last check %s ago.', 'nsol-security-monitor' ), human_time_diff( (int) $f['integrity_at'], $now ) )
				: __( 'Baseline recorded; no check since.', 'nsol-security-monitor' ) ),
			$int_ok ? null : self::action( $f['baseline_ready'] ? __( 'Check files', 'nsol-security-monitor' ) : __( 'Record baseline', 'nsol-security-monitor' ), 'integrity' )
		);
		$vuln_ok = $f['vuln_checked'] && ! $f['vuln_stale'] && $f['vuln_enabled'];
		$rules[] = self::rule(
			'vulnerability_data',
			__( 'Vulnerability data up to date (3 days)', 'nsol-security-monitor' ),
			self::MEDIUM,
			$vuln_ok ? self::PASS : self::FAIL,
			! $f['vuln_enabled'] ? __( 'Daily vulnerability checks are off.', 'nsol-security-monitor' ) : ( ! $f['vuln_checked'] ? __( 'No check has completed yet.', 'nsol-security-monitor' ) : ( $f['vuln_stale'] ? __( 'The data is more than 3 days old.', 'nsol-security-monitor' ) : __( 'Checked within the last 3 days.', 'nsol-security-monitor' ) ) ),
			$vuln_ok ? null : self::action( __( 'Open vulnerabilities', 'nsol-security-monitor' ), 'vulnerabilities' )
		);
		$rules[] = self::rule(
			'updates',
			__( 'Available updates', 'nsol-security-monitor' ),
			self::MEDIUM,
			$f['updates'] > 0 ? self::FAIL : self::PASS,
			/* translators: %d: number of updates. */
			$f['updates'] > 0 ? sprintf( _n( '%d update is available.', '%d updates are available.', (int) $f['updates'], 'nsol-security-monitor' ), (int) $f['updates'] ) : __( 'No updates are waiting.', 'nsol-security-monitor' ),
			$f['updates'] > 0 ? self::action( __( 'Open vulnerabilities', 'nsol-security-monitor' ), 'vulnerabilities' ) : null
		);
		$rules[] = self::rule(
			'closed_plugins',
			__( 'Plugins closed on WordPress.org', 'nsol-security-monitor' ),
			self::MEDIUM,
			$f['closed'] > 0 ? self::FAIL : self::PASS,
			/* translators: %d: number of plugins. */
			$f['closed'] > 0 ? sprintf( _n( '%d installed plugin was closed and gets no updates there.', '%d installed plugins were closed and get no updates there.', (int) $f['closed'], 'nsol-security-monitor' ), (int) $f['closed'] ) : __( 'None.', 'nsol-security-monitor' ),
			$f['closed'] > 0 ? self::action( __( 'Open vulnerabilities', 'nsol-security-monitor' ), 'vulnerabilities' ) : null
		);
		$hard_ok = (int) $f['hardening_at'] > 0;
		$rules[] = self::rule(
			'hardening',
			__( 'Hardening checklist', 'nsol-security-monitor' ),
			self::MEDIUM,
			$hard_ok ? ( $f['hardening_fail'] > 0 ? self::FAIL : self::PASS ) : self::UNKNOWN,
			/* translators: %d: number of checks. */
			$hard_ok ? ( $f['hardening_fail'] > 0 ? sprintf( _n( '%d check needs attention.', '%d checks need attention.', (int) $f['hardening_fail'], 'nsol-security-monitor' ), (int) $f['hardening_fail'] ) : __( 'No check needs attention.', 'nsol-security-monitor' ) ) : __( 'The hardening checklist has not run yet.', 'nsol-security-monitor' ),
			$hard_ok && 0 === (int) $f['hardening_fail'] ? null : self::action( __( 'Open hardening', 'nsol-security-monitor' ), 'hardening' )
		);
		$rules[] = self::rule(
			'plugin_vulnerability_data',
			__( 'Plugin and theme vulnerability data', 'nsol-security-monitor' ),
			self::LOW,
			$f['vuln_database'] ? self::PASS : self::FAIL,
			$f['vuln_database'] ? __( 'A vulnerability database delivers plugin and theme data.', 'nsol-security-monitor' ) : __( 'Only WordPress core is matched against vulnerability data. Add a free Wordfence Intelligence key to check plugins and themes.', 'nsol-security-monitor' ),
			$f['vuln_database'] ? null : self::action( __( 'Add a data source', 'nsol-security-monitor' ), 'vulnerabilities' )
		);
		$rules[] = self::rule(
			'hardening_recommendations',
			__( 'Hardening recommendations', 'nsol-security-monitor' ),
			self::LOW,
			$hard_ok ? ( $f['hardening_warning'] > 0 ? self::FAIL : self::PASS ) : self::UNKNOWN,
			/* translators: %d: number of recommendations. */
			$hard_ok ? sprintf( _n( '%d optional recommendation.', '%d optional recommendations.', (int) $f['hardening_warning'], 'nsol-security-monitor' ), (int) $f['hardening_warning'] ) : __( 'The hardening checklist has not run yet.', 'nsol-security-monitor' ),
			$hard_ok && 0 === (int) $f['hardening_warning'] ? null : self::action( __( 'Open hardening', 'nsol-security-monitor' ), 'hardening' )
		);

		$level     = 'good';
		$unknown   = false;
		$passed    = 0;
		$evaluated = 0;
		foreach ( $rules as $r ) {
			if ( self::UNKNOWN === $r['status'] ) {
				$unknown = $unknown || self::LOW !== $r['severity'];
				continue;
			}
			++$evaluated;
			if ( self::PASS === $r['status'] ) {
				++$passed;
				continue;
			}
			if ( self::CRITICAL === $r['severity'] ) {
				$level = 'critical';
			} elseif ( self::LOW !== $r['severity'] && 'critical' !== $level ) {
				$level = 'attention';
			}
		}
		if ( 'good' === $level && $unknown ) {
			$level = 'incomplete';
		}

		$actions = array_values(
			array_filter(
				$rules,
				static fn( array $r ) => self::PASS !== $r['status'] && null !== $r['action']
			)
		);
		usort( $actions, static fn( array $a, array $b ) => self::RANK[ $b['severity'] ] <=> self::RANK[ $a['severity'] ] );

		return array(
			'level'     => $level,
			'passed'    => $passed,
			'evaluated' => $evaluated,
			'rules'     => $rules,
			'actions'   => array_slice( $actions, 0, 6 ),
		);
	}

	/**
	 * @param array{label: string, route: string, hash: string}|null $action Suggested action.
	 * @return array{id: string, label: string, severity: string, status: string, detail: string, action: array{label: string, route: string, hash: string}|null}
	 */
	private static function rule( string $id, string $label, string $severity, string $status, string $detail, ?array $action ): array {
		return array(
			'id'       => $id,
			'label'    => $label,
			'severity' => $severity,
			'status'   => $status,
			'detail'   => $detail,
			'action'   => $action,
		);
	}

	/**
	 * @return array{label: string, route: string, hash: string}
	 */
	private static function action( string $label, string $route, string $hash = '' ): array {
		return array(
			'label' => $label,
			'route' => $route,
			'hash'  => $hash,
		);
	}
}
