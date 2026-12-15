<?php
/**
 * Renders report data as a self-contained, print-ready HTML document.
 *
 * No scripts, no external requests except an optional HTTPS logo set by a
 * white-label add-on. Everything is escaped. Browsers save it as PDF with
 * File > Print.
 *
 * @package NsolSecurityMonitor
 */

declare( strict_types=1 );

namespace NsolSecurityMonitor\Reports;

defined( 'ABSPATH' ) || exit;

final class ReportRenderer {

	/**
	 * @param array<string, mixed> $d Report data from ReportBuilder::build().
	 */
	public function render( array $d ): string {
		$m     = $d['meta'];
		$b     = $d['branding'];
		$title = sprintf(
			/* translators: %s: site name. */
			__( 'Security report: %s', 'nsol-security-monitor' ),
			$m['site_name'] ?: $m['site_url']
		);
		$period = sprintf(
			/* translators: 1: start date, 2: end date. */
			__( '%1$s to %2$s', 'nsol-security-monitor' ),
			self::date( (int) $m['from'] ),
			self::date( (int) $m['to'] )
		);

		$html  = '<!doctype html><html lang="' . esc_attr( get_bloginfo( 'language' ) ) . '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">';
		$html .= '<meta name="robots" content="noindex, nofollow"><title>' . esc_html( $title ) . '</title>';
		$html .= '<style>' . self::css( (string) $b['accent'] ) . '</style></head><body><main class="r">';

		$html .= '<header class="r-head"><div>';
		if ( '' !== $b['logo_url'] ) {
			$html .= '<img class="r-logo" src="' . esc_url( (string) $b['logo_url'], array( 'https', 'data' ) ) . '" alt="' . esc_attr( (string) $b['name'] ) . '">';
		} else {
			$html .= '<div class="r-brand">' . esc_html( (string) $b['name'] ) . '</div>';
		}
		$html .= '<h1>' . esc_html( $title ) . '</h1>';
		$html .= '<p class="r-sub">' . esc_html( (string) $m['site_url'] ) . ' · ' . esc_html( $period ) . '</p></div>';
		$html .= '<dl class="r-meta">';
		if ( '' !== $m['prepared_for'] ) {
			$html .= self::dl( __( 'Prepared for', 'nsol-security-monitor' ), (string) $m['prepared_for'] );
		}
		if ( '' !== $m['prepared_by'] ) {
			$html .= self::dl( __( 'Prepared by', 'nsol-security-monitor' ), (string) $m['prepared_by'] );
		}
		$html .= self::dl( __( 'Created', 'nsol-security-monitor' ), self::datetime( (int) $m['generated_at'] ) );
		$html .= self::dl( __( 'WordPress', 'nsol-security-monitor' ), (string) $m['wordpress'] );
		$html .= '</dl></header>';

		if ( '' !== $m['notes'] ) {
			$html .= '<section class="r-notes"><h2>' . esc_html__( 'Notes', 'nsol-security-monitor' ) . '</h2>' . wpautop( esc_html( (string) $m['notes'] ) ) . '</section>';
		}

		$html .= isset( $d['health'] ) ? $this->health( $d['health'] ) : '';
		$html .= isset( $d['malware'] ) ? $this->malware( $d['malware'] ) : '';
		$html .= isset( $d['vulnerabilities'] ) ? $this->vulnerabilities( $d['vulnerabilities'] ) : '';
		$html .= isset( $d['integrity'] ) ? $this->integrity( $d['integrity'] ) : '';
		$html .= isset( $d['logins'] ) ? $this->logins( $d['logins'] ) : '';
		$html .= isset( $d['quarantine'] ) ? $this->quarantine( $d['quarantine'] ) : '';
		$html .= isset( $d['hardening'] ) ? $this->hardening( $d['hardening'] ) : '';
		$html .= isset( $d['events'] ) ? $this->events( $d['events'] ) : '';

		/**
		 * Filters extra HTML sections appended by add-ons. The HTML must be escaped by the add-on.
		 *
		 * @param string               $html Extra sections (empty by default).
		 * @param array<string, mixed> $data Report data.
		 */
		$extra = apply_filters( 'nsolsm_report_sections_html', '', $d );
		$html .= is_string( $extra ) ? wp_kses_post( $extra ) : '';

		$oldest = '' !== (string) $m['oldest_event'] ? self::date( (int) strtotime( $m['oldest_event'] . ' UTC' ) ) : '';
		$html  .= '<section class="r-limits"><h2>' . esc_html__( 'About this report', 'nsol-security-monitor' ) . '</h2><ul>';
		$html  .= '<li>' . esc_html__( 'This report summarizes what the security monitoring on this site recorded. It is not a penetration test or a guarantee that the site is secure: no tool detects every threat.', 'nsol-security-monitor' ) . '</li>';
		$html  .= '<li>' . esc_html__( 'Counts for the period come from the activity log. Events older than the log retention period are no longer stored and are not counted.', 'nsol-security-monitor' ) . ( $oldest ? ' ' . esc_html( sprintf( /* translators: %s: date. */ __( 'Oldest stored event: %s.', 'nsol-security-monitor' ), $oldest ) ) : '' ) . '</li>';
		$html  .= '<li>' . esc_html__( 'Open findings, vulnerabilities and hardening results show the state when the report was created.', 'nsol-security-monitor' ) . '</li>';
		$html  .= '</ul></section>';

		$html .= '<footer class="r-foot">' . esc_html( (string) $b['footer'] ) . '</footer></main></body></html>';
		return $html;
	}

	/**
	 * @param array<string, mixed> $h Health evaluation.
	 */
	private function health( array $h ): string {
		$labels = array(
			'critical'   => __( 'Action required', 'nsol-security-monitor' ),
			'attention'  => __( 'Needs attention', 'nsol-security-monitor' ),
			'incomplete' => __( 'Not fully checked yet', 'nsol-security-monitor' ),
			'good'       => __( 'No problems found by these checks', 'nsol-security-monitor' ),
		);
		$out    = '<section><h2>' . esc_html__( 'Security health', 'nsol-security-monitor' ) . '</h2>';
		$out   .= '<div class="r-status r-status--' . esc_attr( (string) $h['level'] ) . '"><strong>' . esc_html( $labels[ $h['level'] ] ?? '' ) . '</strong> · ';
		/* translators: 1: passed checks, 2: evaluated checks. */
		$out   .= esc_html( sprintf( __( '%1$d of %2$d evaluated checks passed', 'nsol-security-monitor' ), (int) $h['passed'], (int) $h['evaluated'] ) ) . '</div>';
		$out   .= '<table><thead><tr><th>' . esc_html__( 'Check', 'nsol-security-monitor' ) . '</th><th>' . esc_html__( 'Weight', 'nsol-security-monitor' ) . '</th><th>' . esc_html__( 'Result', 'nsol-security-monitor' ) . '</th><th>' . esc_html__( 'Details', 'nsol-security-monitor' ) . '</th></tr></thead><tbody>';
		$status = array(
			'pass'    => __( 'Pass', 'nsol-security-monitor' ),
			'fail'    => __( 'Fail', 'nsol-security-monitor' ),
			'unknown' => __( 'Not evaluated', 'nsol-security-monitor' ),
		);
		$weight = array(
			'critical' => __( 'Critical', 'nsol-security-monitor' ),
			'high'     => __( 'High', 'nsol-security-monitor' ),
			'medium'   => __( 'Medium', 'nsol-security-monitor' ),
			'low'      => __( 'Recommendation', 'nsol-security-monitor' ),
		);
		foreach ( $h['rules'] as $r ) {
			$out .= '<tr><td>' . esc_html( $r['label'] ) . '</td><td>' . esc_html( $weight[ $r['severity'] ] ?? '' ) . '</td><td><span class="r-pill r-pill--' . esc_attr( $r['status'] ) . '">' . esc_html( $status[ $r['status'] ] ?? '' ) . '</span></td><td>' . esc_html( $r['detail'] ) . '</td></tr>';
		}
		$out .= '</tbody></table>';
		$out .= '<p class="r-small">' . esc_html__( 'There is no score. A failed critical check means "Action required"; a failed high or medium check means "Needs attention". Recommendations do not change the result.', 'nsol-security-monitor' ) . '</p></section>';
		return $out;
	}

	/**
	 * @param array<string, mixed> $d Malware data.
	 */
	private function malware( array $d ): string {
		$cls  = $d['open']['by_classification'];
		$out  = '<section><h2>' . esc_html__( 'Malware scanning', 'nsol-security-monitor' ) . '</h2><div class="r-kpis">';
		$out .= self::kpi( __( 'Scans in period', 'nsol-security-monitor' ), count( $d['scans'] ) );
		$out .= self::kpi( __( 'Known malware (open)', 'nsol-security-monitor' ), (int) ( $cls['known_malware'] ?? 0 ), (int) ( $cls['known_malware'] ?? 0 ) > 0 ? 'bad' : '' );
		$out .= self::kpi( __( 'Suspicious code (open)', 'nsol-security-monitor' ), (int) ( $cls['suspicious_strong'] ?? 0 ) + (int) ( $cls['suspicious_weak'] ?? 0 ) );
		$out .= self::kpi( __( 'Modified core files (open)', 'nsol-security-monitor' ), (int) ( $cls['integrity_mismatch'] ?? 0 ) );
		$out .= '</div>';
		if ( $d['scans'] ) {
			$out .= '<table><thead><tr><th>' . esc_html__( 'Scan', 'nsol-security-monitor' ) . '</th><th>' . esc_html__( 'Finished', 'nsol-security-monitor' ) . '</th><th>' . esc_html__( 'Status', 'nsol-security-monitor' ) . '</th><th class="n">' . esc_html__( 'Files', 'nsol-security-monitor' ) . '</th><th class="n">' . esc_html__( 'Findings', 'nsol-security-monitor' ) . '</th></tr></thead><tbody>';
			foreach ( array_slice( $d['scans'], 0, 20 ) as $s ) {
				$out .= '<tr><td>' . esc_html( $s['type'] ) . '</td><td>' . esc_html( self::datetime( (int) $s['finished'] ) ) . '</td><td>' . esc_html( self::scan_status( (string) $s['status'] ) ) . '</td><td class="n">' . esc_html( number_format_i18n( (int) $s['files'] ) ) . '</td><td class="n">' . esc_html( number_format_i18n( (int) $s['findings'] ) ) . '</td></tr>';
			}
			$out .= '</tbody></table>';
		} else {
			$out .= '<p class="r-empty">' . esc_html__( 'No malware scan finished in this period.', 'nsol-security-monitor' ) . '</p>';
		}
		if ( '' !== $d['signatures'] ) {
			/* translators: %s: signature version. */
			$out .= '<p class="r-small">' . esc_html( sprintf( __( 'Signature database version %s (signed). Suspicious code is reported for review and is not confirmed malware.', 'nsol-security-monitor' ), $d['signatures'] ) ) . '</p>';
		}
		return $out . '</section>';
	}

	/**
	 * @param array<string, mixed> $d Vulnerability data.
	 */
	private function vulnerabilities( array $d ): string {
		$c    = $d['counts']['by_severity'];
		$out  = '<section><h2>' . esc_html__( 'Vulnerabilities and updates', 'nsol-security-monitor' ) . '</h2><div class="r-kpis">';
		$out .= self::kpi( __( 'Critical or high (open)', 'nsol-security-monitor' ), (int) $c['critical'] + (int) $c['high'], (int) $c['critical'] + (int) $c['high'] > 0 ? 'bad' : '' );
		$out .= self::kpi( __( 'All open', 'nsol-security-monitor' ), (int) $d['counts']['open'] );
		$out .= self::kpi( __( 'Resolved in period', 'nsol-security-monitor' ), (int) $d['resolved'], '', 'good' );
		$out .= self::kpi( __( 'Updates available', 'nsol-security-monitor' ), (int) $d['updates'] );
		$out .= '</div>';
		if ( $d['open'] ) {
			$out .= '<table><thead><tr><th>' . esc_html__( 'Software', 'nsol-security-monitor' ) . '</th><th>' . esc_html__( 'Vulnerability', 'nsol-security-monitor' ) . '</th><th>' . esc_html__( 'Severity', 'nsol-security-monitor' ) . '</th><th>' . esc_html__( 'Fixed in', 'nsol-security-monitor' ) . '</th></tr></thead><tbody>';
			foreach ( $d['open'] as $v ) {
				$out .= '<tr><td>' . esc_html( $v['software'] . ' ' . $v['version'] ) . '</td><td>' . esc_html( $v['title'] ) . ( '' !== $v['cve'] ? ' <span class="r-small">(' . esc_html( $v['cve'] ) . ')</span>' : '' ) . '</td><td>' . esc_html( ucfirst( $v['severity'] ) ) . '</td><td>' . esc_html( '' !== $v['fixed'] ? $v['fixed'] : __( 'No fix yet', 'nsol-security-monitor' ) ) . '</td></tr>';
			}
			$out .= '</tbody></table>';
		} else {
			$out .= '<p class="r-empty">' . esc_html__( 'No open vulnerabilities are known for the installed versions checked.', 'nsol-security-monitor' ) . '</p>';
		}
		$notes = array();
		if ( ! $d['plugin_database'] ) {
			$notes[] = __( 'Plugin and theme vulnerabilities were not checked: no vulnerability database is configured. WordPress core, available updates and WordPress.org status were checked.', 'nsol-security-monitor' );
		}
		if ( $d['closed'] > 0 ) {
			/* translators: %d: number of plugins. */
			$notes[] = sprintf( _n( '%d installed plugin was closed on WordPress.org.', '%d installed plugins were closed on WordPress.org.', (int) $d['closed'], 'nsol-security-monitor' ), (int) $d['closed'] );
		}
		if ( $d['abandoned'] > 0 ) {
			/* translators: %d: number of plugins or themes. */
			$notes[] = sprintf( _n( '%d installed plugin or theme has not been updated by its author for a long time.', '%d installed plugins or themes have not been updated by their authors for a long time.', (int) $d['abandoned'], 'nsol-security-monitor' ), (int) $d['abandoned'] );
		}
		if ( $d['updated'] > 0 ) {
			/* translators: %s: date. */
			$notes[] = sprintf( __( 'Vulnerability data last updated %s.', 'nsol-security-monitor' ), self::datetime( (int) $d['updated'] ) );
		}
		foreach ( $notes as $n ) {
			$out .= '<p class="r-small">' . esc_html( $n ) . '</p>';
		}
		return $out . '</section>';
	}

	/**
	 * @param array<string, mixed> $d Integrity data.
	 */
	private function integrity( array $d ): string {
		$u   = $d['unresolved'];
		$out = '<section><h2>' . esc_html__( 'File integrity', 'nsol-security-monitor' ) . '</h2>';
		if ( 'ready' !== $d['baseline']['status'] ) {
			return $out . '<p class="r-empty">' . esc_html__( 'File integrity monitoring has no baseline yet, so file changes were not tracked.', 'nsol-security-monitor' ) . '</p></section>';
		}
		$out .= '<div class="r-kpis">';
		$out .= self::kpi( __( 'Checks in period', 'nsol-security-monitor' ), (int) $d['checks'] );
		$out .= self::kpi( __( 'Checks that found changes', 'nsol-security-monitor' ), (int) $d['detections'] );
		$out .= self::kpi( __( 'Changes awaiting review', 'nsol-security-monitor' ), (int) $u['total'] );
		$out .= self::kpi( __( 'High or critical risk', 'nsol-security-monitor' ), (int) ( $u['by_risk']['high'] ?? 0 ) + (int) ( $u['by_risk']['critical'] ?? 0 ), (int) ( $u['by_risk']['high'] ?? 0 ) + (int) ( $u['by_risk']['critical'] ?? 0 ) > 0 ? 'bad' : '' );
		/* translators: %s: date. */
		$out .= '</div><p class="r-small">' . esc_html( sprintf( __( 'Baseline recorded %s. Changes made by WordPress updates are recognized automatically.', 'nsol-security-monitor' ), self::date( (int) $d['baseline']['built_at'] ) ) ) . '</p>';
		return $out . '</section>';
	}

	/**
	 * @param array<string, mixed> $d Login data.
	 */
	private function logins( array $d ): string {
		$out  = '<section><h2>' . esc_html__( 'Logins and accounts', 'nsol-security-monitor' ) . '</h2><div class="r-kpis">';
		$out .= self::kpi( __( 'Successful logins', 'nsol-security-monitor' ), (int) $d['success'] );
		$out .= self::kpi( __( 'Failed logins', 'nsol-security-monitor' ), (int) $d['failed'] );
		$out .= self::kpi( __( 'Addresses locked out', 'nsol-security-monitor' ), (int) $d['lockouts'] );
		$out .= self::kpi( __( 'Logins from new devices', 'nsol-security-monitor' ), (int) $d['new_devices'] );
		$out .= '</div><p class="r-small">';
		$out .= esc_html(
			sprintf(
				/* translators: 1: administrators with two-factor, 2: all administrators. */
				__( 'Administrators with two-factor authentication: %1$d of %2$d.', 'nsol-security-monitor' ),
				(int) $d['admins_2fa'],
				(int) $d['admins']
			)
		) . ' ' . esc_html( $d['limits'] ? __( 'Failed login limits are on.', 'nsol-security-monitor' ) : __( 'Failed login limits are off.', 'nsol-security-monitor' ) );
		return $out . '</p></section>';
	}

	/**
	 * @param array<string, mixed> $d Quarantine data.
	 */
	private function quarantine( array $d ): string {
		$out  = '<section><h2>' . esc_html__( 'Quarantine and recovery', 'nsol-security-monitor' ) . '</h2><div class="r-kpis">';
		$out .= self::kpi( __( 'Files quarantined', 'nsol-security-monitor' ), (int) $d['quarantined'] );
		$out .= self::kpi( __( 'Files restored', 'nsol-security-monitor' ), (int) $d['restored'] );
		$out .= self::kpi( __( 'Currently in quarantine', 'nsol-security-monitor' ), (int) $d['current'] );
		$out .= '</div>';
		if ( $d['failed'] > 0 ) {
			/* translators: %d: number of attempts. */
			$out .= '<p class="r-small">' . esc_html( sprintf( _n( '%d quarantine attempt failed and was rolled back.', '%d quarantine attempts failed and were rolled back.', (int) $d['failed'], 'nsol-security-monitor' ), (int) $d['failed'] ) ) . '</p>';
		}
		return $out . '</section>';
	}

	/**
	 * @param array<string, mixed> $d Hardening data.
	 */
	private function hardening( array $d ): string {
		$out = '<section><h2>' . esc_html__( 'Hardening checklist', 'nsol-security-monitor' ) . '</h2>';
		if ( 0 === (int) $d['checked_at'] ) {
			return $out . '<p class="r-empty">' . esc_html__( 'The hardening checklist has not run yet.', 'nsol-security-monitor' ) . '</p></section>';
		}
		$c    = $d['counts'];
		$out .= '<div class="r-kpis">';
		$out .= self::kpi( __( 'Need attention', 'nsol-security-monitor' ), (int) $c['fail'], (int) $c['fail'] > 0 ? 'bad' : '' );
		$out .= self::kpi( __( 'Recommended', 'nsol-security-monitor' ), (int) $c['warning'] );
		$out .= self::kpi( __( 'OK', 'nsol-security-monitor' ), (int) $c['pass'], '', 'good' );
		$out .= '</div>';
		if ( $d['items'] ) {
			$out .= '<ul class="r-list">';
			foreach ( $d['items'] as $i ) {
				$out .= '<li><span class="r-pill r-pill--' . ( 'fail' === $i['status'] ? 'fail' : 'warn' ) . '">' . esc_html( 'fail' === $i['status'] ? __( 'Needs attention', 'nsol-security-monitor' ) : __( 'Recommended', 'nsol-security-monitor' ) ) . '</span> <strong>' . esc_html( $i['title'] ) . '</strong> ' . esc_html( $i['summary'] ) . '</li>';
			}
			$out .= '</ul>';
		}
		/* translators: %s: date. */
		return $out . '<p class="r-small">' . esc_html( sprintf( __( 'Checked %s.', 'nsol-security-monitor' ), self::datetime( (int) $d['checked_at'] ) ) ) . '</p></section>';
	}

	/**
	 * @param array<string, mixed> $d Events data.
	 */
	private function events( array $d ): string {
		$s    = $d['by_severity'];
		$out  = '<section><h2>' . esc_html__( 'Security activity', 'nsol-security-monitor' ) . '</h2><div class="r-kpis">';
		$out .= self::kpi( __( 'Events recorded', 'nsol-security-monitor' ), (int) $d['total'] );
		$out .= self::kpi( __( 'Critical', 'nsol-security-monitor' ), (int) ( $s['critical'] ?? 0 ), (int) ( $s['critical'] ?? 0 ) > 0 ? 'bad' : '' );
		$out .= self::kpi( __( 'High', 'nsol-security-monitor' ), (int) ( $s['high'] ?? 0 ) );
		$out .= self::kpi( __( 'Warnings', 'nsol-security-monitor' ), (int) ( $s['warning'] ?? 0 ) );
		$out .= '</div>';
		if ( $d['notable'] ) {
			$out .= '<h3>' . esc_html__( 'High and critical events', 'nsol-security-monitor' ) . '</h3><table><thead><tr><th>' . esc_html__( 'When', 'nsol-security-monitor' ) . '</th><th>' . esc_html__( 'Event', 'nsol-security-monitor' ) . '</th><th>' . esc_html__( 'Details', 'nsol-security-monitor' ) . '</th></tr></thead><tbody>';
			foreach ( $d['notable'] as $e ) {
				$out .= '<tr><td class="r-nowrap">' . esc_html( self::datetime( (int) $e['time'] ) ) . '</td><td>' . esc_html( $e['label'] ) . ' <span class="r-small">(' . esc_html( $e['severity'] ) . ')</span></td><td>' . esc_html( $e['message'] ) . '</td></tr>';
			}
			$out .= '</tbody></table>';
		} else {
			$out .= '<p class="r-empty">' . esc_html__( 'No high or critical events were recorded in this period.', 'nsol-security-monitor' ) . '</p>';
		}
		return $out . '</section>';
	}

	private static function scan_status( string $status ): string {
		return array(
			'completed' => __( 'Completed', 'nsol-security-monitor' ),
			'cancelled' => __( 'Cancelled', 'nsol-security-monitor' ),
			'failed'    => __( 'Failed', 'nsol-security-monitor' ),
		)[ $status ] ?? $status;
	}

	private static function kpi( string $label, int $value, string $tone = '', string $good = '' ): string {
		$class = 'r-kpi' . ( 'bad' === $tone ? ' r-kpi--bad' : '' ) . ( 'good' === $good && $value > 0 ? ' r-kpi--good' : '' );
		return '<div class="' . esc_attr( $class ) . '"><div class="r-kpi__v">' . esc_html( number_format_i18n( $value ) ) . '</div><div class="r-kpi__l">' . esc_html( $label ) . '</div></div>';
	}

	private static function dl( string $label, string $value ): string {
		return '<div><dt>' . esc_html( $label ) . '</dt><dd>' . esc_html( $value ) . '</dd></div>';
	}

	private static function date( int $ts ): string {
		return $ts > 0 ? wp_date( (string) get_option( 'date_format' ), $ts ) : '';
	}

	private static function datetime( int $ts ): string {
		return $ts > 0 ? wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $ts ) : '';
	}

	private static function css( string $accent ): string {
		return ':root{--a:' . $accent . '}*{box-sizing:border-box}body{margin:0;background:#f1f5f9;color:#0f172a;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,Arial,sans-serif}'
			. '.r{max-width:960px;margin:24px auto;background:#fff;padding:40px 48px;border:1px solid #e2e8f0;border-radius:12px}'
			. '.r-head{display:flex;justify-content:space-between;gap:24px;border-bottom:3px solid var(--a);padding-bottom:20px;margin-bottom:8px}'
			. '.r-brand{font-weight:700;color:var(--a);letter-spacing:.02em}.r-logo{max-height:48px;max-width:220px}'
			. 'h1{margin:8px 0 4px;font-size:24px;letter-spacing:-.01em}.r-sub{margin:0;color:#475569}'
			. '.r-meta{margin:0;font-size:13px;min-width:200px}.r-meta div{display:flex;justify-content:space-between;gap:12px}.r-meta dt{color:#64748b}.r-meta dd{margin:0;font-weight:600;text-align:right}'
			. 'section{padding:20px 0;border-bottom:1px solid #e2e8f0;break-inside:avoid-page}h2{font-size:17px;margin:0 0 12px}h3{font-size:14px;margin:16px 0 8px}'
			. '.r-kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:12px}.r-kpi{border:1px solid #e2e8f0;border-radius:8px;padding:10px 12px}'
			. '.r-kpi__v{font-size:22px;font-weight:700}.r-kpi__l{font-size:12px;color:#64748b}.r-kpi--bad{border-color:#fecaca;background:#fef2f2}.r-kpi--bad .r-kpi__v{color:#dc2626}.r-kpi--good .r-kpi__v{color:#059669}'
			. 'table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #e2e8f0;vertical-align:top}th{font-size:12px;color:#64748b;font-weight:600;background:#f8fafc}.n{text-align:right}.r-nowrap{white-space:nowrap}'
			. '.r-status{padding:12px 14px;border-radius:8px;margin-bottom:12px;border-left:4px solid}.r-status--critical{background:#fef2f2;border-color:#dc2626}.r-status--attention{background:#fffbeb;border-color:#b45309}.r-status--incomplete{background:#eff6ff;border-color:#2563eb}.r-status--good{background:#ecfdf5;border-color:#059669}'
			. '.r-pill{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11.5px;font-weight:600;white-space:nowrap}.r-pill--pass{background:#ecfdf5;color:#047857}.r-pill--fail{background:#fef2f2;color:#b91c1c}.r-pill--unknown{background:#f1f5f9;color:#475569}.r-pill--warn{background:#fffbeb;color:#92400e}'
			. '.r-small{font-size:12.5px;color:#475569}.r-empty{color:#475569;font-style:italic}.r-list{padding-left:0;list-style:none}.r-list li{padding:5px 0;border-bottom:1px solid #f1f5f9}'
			. '.r-notes p{margin:0 0 8px}.r-limits ul{margin:0;padding-left:18px;color:#475569;font-size:12.5px}.r-foot{padding-top:16px;color:#94a3b8;font-size:12px;text-align:center}'
			. '@media (max-width:700px){.r{padding:20px}.r-head{flex-direction:column}.r-kpis{grid-template-columns:repeat(2,1fr)}}'
			. '@media print{body{background:#fff}.r{margin:0;border:0;padding:0;max-width:none}section{break-inside:avoid}}';
	}
}
