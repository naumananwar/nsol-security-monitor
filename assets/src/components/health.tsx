import { Fragment, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import type { DashboardSummary, HealthLevel, HealthRule, RuleSeverity } from '../lib/api';
import { api, errorMessage } from '../lib/api';
import { getConfig } from '../lib/config';
import { formatDateTime, formatNumber, formatRelative } from '../lib/format';
import { AlertIcon, Badge, Button, Card, ShieldIcon, Toast } from './ui';

export function routeUrl( route: string, hash = '' ): string {
	const r = getConfig().routes[ route ];
	if ( ! r ) {
		return '';
	}
	return hash ? `${ r.url }#${ hash }` : r.url;
}

const LEVEL: Record< HealthLevel, { title: string; text: string; tone: 'danger' | 'warning' | 'info' | 'good' } > = {
	critical: {
		title: __( 'Action required', 'nsol-security-monitor' ),
		text: __( 'A critical check failed. Deal with the actions below first.', 'nsol-security-monitor' ),
		tone: 'danger',
	},
	attention: {
		title: __( 'Needs attention', 'nsol-security-monitor' ),
		text: __( 'No critical problem was found, but some important checks failed.', 'nsol-security-monitor' ),
		tone: 'warning',
	},
	incomplete: {
		title: __( 'Not fully checked yet', 'nsol-security-monitor' ),
		text: __( 'Nothing failed, but some checks cannot be evaluated until a scan, baseline or checklist has run.', 'nsol-security-monitor' ),
		tone: 'info',
	},
	good: {
		title: __( 'No problems found by these checks', 'nsol-security-monitor' ),
		text: __( 'Every critical, high and medium check passed. This is not a guarantee that the site is secure.', 'nsol-security-monitor' ),
		tone: 'good',
	},
};

function severityName( s: RuleSeverity ): string {
	return { critical: __( 'Critical', 'nsol-security-monitor' ), high: __( 'High', 'nsol-security-monitor' ), medium: __( 'Medium', 'nsol-security-monitor' ), low: __( 'Recommendation', 'nsol-security-monitor' ) }[ s ];
}

function RuleStatus( props: { rule: HealthRule } ) {
	const s = props.rule.status;
	if ( s === 'pass' ) {
		return <Badge tone="good" dot>{ __( 'Pass', 'nsol-security-monitor' ) }</Badge>;
	}
	if ( s === 'unknown' ) {
		return <Badge tone="neutral" dot>{ __( 'Not evaluated', 'nsol-security-monitor' ) }</Badge>;
	}
	return (
		<Badge tone={ props.rule.severity === 'critical' ? 'danger' : props.rule.severity === 'low' ? 'info' : 'warning' } dot>
			{ __( 'Fail', 'nsol-security-monitor' ) }
		</Badge>
	);
}

function ActionButton( props: { rule: HealthRule; primary?: boolean } ) {
	const a = props.rule.action;
	const href = a ? routeUrl( a.route, a.hash ) : '';
	if ( ! a || ! href ) {
		return null;
	}
	return (
		<Button size="sm" variant={ props.primary ? 'primary' : 'secondary' } href={ href }>
			{ a.label }
		</Button>
	);
}

export function HealthPanel( props: { data: DashboardSummary } ) {
	const { health, intelligence: intel } = props.data;
	const [ open, setOpen ] = useState( false );
	const lvl = LEVEL[ health.level ];
	const groups: RuleSeverity[] = [ 'critical', 'high', 'medium', 'low' ];
	const lastScan = props.data.scanner.last_scan;
	return (
		<section className={ `nsolsm-health nsolsm-health--${ health.level }` } aria-labelledby="nsolsm-health-title">
			<div className="nsolsm-health__main">
				<div className="nsolsm-health__status">
					<span className={ `nsolsm-health__icon nsolsm-tone--${ lvl.tone }` } aria-hidden="true">
						{ health.level === 'good' ? <ShieldIcon /> : <AlertIcon /> }
					</span>
					<div>
						<div className="nsolsm-health__eyebrow">{ __( 'Security health', 'nsol-security-monitor' ) }</div>
						<h2 id="nsolsm-health-title" className="nsolsm-health__title">
							{ lvl.title }
						</h2>
						<p className="nsolsm-health__text">
							{ lvl.text }{ ' ' }
							{ sprintf(
								/* translators: 1: passed checks, 2: evaluated checks. */
								__( '%1$d of %2$d evaluated checks passed.', 'nsol-security-monitor' ),
								health.passed,
								health.evaluated
							) }
						</p>
					</div>
				</div>
				{ health.actions.length > 0 && (
					<div className="nsolsm-health__actions">
						<h3 className="nsolsm-health__subtitle">{ __( 'Recommended next steps', 'nsol-security-monitor' ) }</h3>
						<ol className="nsolsm-steps">
							{ health.actions.map( ( r, i ) => (
								<li key={ r.id } className={ `nsolsm-steps__item nsolsm-steps__item--${ r.severity }` }>
									<div className="nsolsm-steps__text">
										<strong>{ r.label }</strong>
										<span className="nsolsm-muted"> · { severityName( r.severity ) }</span>
										<div className="nsolsm-steps__detail">{ r.detail }</div>
									</div>
									<ActionButton rule={ r } primary={ i === 0 } />
								</li>
							) ) }
						</ol>
					</div>
				) }
				<button type="button" className="nsolsm-linkbtn" aria-expanded={ open } onClick={ () => setOpen( ! open ) }>
					{ open ? __( 'Hide how this is determined', 'nsol-security-monitor' ) : __( 'How this is determined', 'nsol-security-monitor' ) }
				</button>
				{ open && (
					<div className="nsolsm-health__rules">
						<p className="nsolsm-muted">
							{ __( 'There is no score. Each check is a yes/no question about data the modules collected. Any failed critical check means "Action required"; a failed high or medium check means "Needs attention"; checks that cannot run yet make the result "Not fully checked yet". Recommendations never change the result.', 'nsol-security-monitor' ) }
						</p>
						{ groups.map( ( g ) => {
							const rules = health.rules.filter( ( r ) => r.severity === g );
							return rules.length === 0 ? null : (
								<Fragment key={ g }>
									<h4 className="nsolsm-health__group">{ severityName( g ) }</h4>
									<ul className="nsolsm-rules">
										{ rules.map( ( r ) => (
											<li key={ r.id } className="nsolsm-rules__item">
												<RuleStatus rule={ r } />
												<div>
													<div className="nsolsm-rules__label">{ r.label }</div>
													<div className="nsolsm-muted">{ r.detail }</div>
												</div>
											</li>
										) ) }
									</ul>
								</Fragment>
							);
						} ) }
					</div>
				) }
			</div>
			<aside className="nsolsm-health__side" aria-label={ __( 'Detection data', 'nsol-security-monitor' ) }>
				<dl className="nsolsm-facts">
					<div>
						<dt>{ __( 'Last malware scan', 'nsol-security-monitor' ) }</dt>
						<dd>
							{ lastScan ? (
								<span title={ formatDateTime( lastScan.finished_at ) }>
									{ formatRelative( lastScan.finished_at ) }
									<span className="nsolsm-muted"> · { sprintf( /* translators: %s: number of files */ __( '%s files', 'nsol-security-monitor' ), formatNumber( lastScan.files ) ) }</span>
								</span>
							) : (
								__( 'Never', 'nsol-security-monitor' )
							) }
						</dd>
					</div>
					<div>
						<dt>{ __( 'Malware signatures', 'nsol-security-monitor' ) }</dt>
						<dd>
							{ intel.signatures.valid
								? sprintf(
										/* translators: 1: version, 2: number of signatures */
										__( 'Version %1$s · %2$s rules', 'nsol-security-monitor' ),
										intel.signatures.version,
										formatNumber( intel.signatures.count )
								  )
								: __( 'Not verified: scans are blocked', 'nsol-security-monitor' ) }
							{ intel.signatures.created_at && <div className="nsolsm-muted">{ sprintf( /* translators: %s: date */ __( 'Released %s, updated with the plugin', 'nsol-security-monitor' ), formatDateTime( intel.signatures.created_at ) ) }</div> }
						</dd>
					</div>
					<div>
						<dt>{ __( 'Vulnerability data', 'nsol-security-monitor' ) }</dt>
						<dd>
							{ intel.vulnerabilities.never ? __( 'Not downloaded yet', 'nsol-security-monitor' ) : formatRelative( intel.vulnerabilities.updated ) }
							{ intel.vulnerabilities.stale && <div className="nsolsm-text-warning">{ __( 'More than 3 days old', 'nsol-security-monitor' ) }</div> }
						</dd>
					</div>
					<div>
						<dt>{ __( 'Files under integrity monitoring', 'nsol-security-monitor' ) }</dt>
						<dd>{ props.data.monitored_files > 0 ? formatNumber( props.data.monitored_files ) : __( 'No baseline', 'nsol-security-monitor' ) }</dd>
					</div>
				</dl>
			</aside>
		</section>
	);
}

export function QuickActions( props: { scanRunning: boolean } ) {
	const config = getConfig();
	const [ busy, setBusy ] = useState( '' );
	const [ toast, setToast ] = useState< string | null >( null );
	const scan = async ( type: 'full' | 'quick' ) => {
		setBusy( type );
		try {
			await api.startScan( type );
			window.location.href = routeUrl( 'scans' );
		} catch ( e ) {
			setToast( errorMessage( e ) );
			setBusy( '' );
		}
	};
	const vulns = async () => {
		setBusy( 'vuln' );
		try {
			await api.vulnCheck( false );
			window.location.href = routeUrl( 'vulnerabilities' );
		} catch ( e ) {
			setToast( errorMessage( e ) );
			setBusy( '' );
		}
	};
	const links: [ string, string, string ][] = [
		[ 'activity', __( 'View security logs', 'nsol-security-monitor' ), '' ],
		[ 'quarantine', __( 'Review quarantine', 'nsol-security-monitor' ), '' ],
		[ 'login', __( 'Configure login protection', 'nsol-security-monitor' ), '' ],
		[ 'reports', __( 'Create a report', 'nsol-security-monitor' ), '' ],
	];
	return (
		<Card title={ __( 'Quick actions', 'nsol-security-monitor' ) } className="nsolsm-quick">
			<div className="nsolsm-quick__row">
				{ config.caps.manage && config.routes.scans && (
					<>
						<Button variant="primary" onClick={ () => scan( 'full' ) } busy={ busy === 'full' } disabled={ !! busy || props.scanRunning }>
							{ __( 'Run full scan', 'nsol-security-monitor' ) }
						</Button>
						<Button onClick={ () => scan( 'quick' ) } busy={ busy === 'quick' } disabled={ !! busy || props.scanRunning }>
							{ __( 'Run quick scan', 'nsol-security-monitor' ) }
						</Button>
					</>
				) }
				{ config.caps.manage && config.routes.vulnerabilities && (
					<Button onClick={ vulns } busy={ busy === 'vuln' } disabled={ !! busy }>
						{ __( 'Check vulnerabilities', 'nsol-security-monitor' ) }
					</Button>
				) }
				{ links.map( ( [ route, label ] ) =>
					config.routes[ route ] ? (
						<Button key={ route } variant="ghost" href={ routeUrl( route ) }>
							{ label }
						</Button>
					) : null
				) }
				{ config.caps.manage && routeUrl( 'dashboard' ) && (
					<Button variant="ghost" href={ `${ routeUrl( 'dashboard' ) }${ routeUrl( 'dashboard' ).includes( '?' ) ? '&' : '?' }wdl_view=setup` }>
						{ __( 'Setup wizard', 'nsol-security-monitor' ) }
					</Button>
				) }
			</div>
			{ props.scanRunning && <p className="nsolsm-muted">{ __( 'A scan is running. New scans can start when it finishes.', 'nsol-security-monitor' ) }</p> }
			{ toast && <Toast message={ toast } tone="danger" onDone={ () => setToast( null ) } /> }
		</Card>
	);
}
