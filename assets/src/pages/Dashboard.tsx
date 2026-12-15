import { __, sprintf } from '@wordpress/i18n';
import { api } from '../lib/api';
import { getConfig } from '../lib/config';
import { formatNumber, formatRelative } from '../lib/format';
import { scheduleLabel } from '../lib/integrity';
import { useApi } from '../lib/useApi';
import { HealthPanel, QuickActions } from '../components/health';
import { Setup, SetupBanner, isSetupView } from './Setup';
import {
	ActivityIcon,
	AlertIcon,
	Badge,
	Button,
	Card,
	DailyBars,
	EmptyState,
	ErrorState,
	Grid,
	KpiCard,
	LoadingState,
	LockIcon,
	Notice,
	PageHeader,
	SeverityBadge,
	ShieldIcon,
	UserIcon,
} from '../components/ui';

export function Dashboard() {
	return isSetupView() ? <Setup /> : <Overview />;
}

function Overview() {
	const { data, error, loading, reload } = useApi( api.dashboard );
	const config = getConfig();

	if ( loading && ! data ) {
		return <LoadingState label={ __( 'Loading security overview…', 'nsol-security-monitor' ) } />;
	}
	if ( error || ! data ) {
		return <ErrorState message={ error ?? '' } onRetry={ reload } />;
	}

	const elevated = data.events_24h.warning + data.events_24h.high + data.events_24h.critical;
	const serious = data.events_24h.high + data.events_24h.critical;
	const total = Object.values( data.events_24h ).reduce( ( a, b ) => a + b, 0 );
	const sc = data.scanner;
	const ig = data.integrity;
	const vu = data.vulnerabilities;

	return (
		<>
			<PageHeader
				title={ __( 'Security overview', 'nsol-security-monitor' ) }
				description={ sprintf(
					/* translators: %s: relative time */
					__( 'Live data from this site. Updated %s.', 'nsol-security-monitor' ),
					formatRelative( data.generated_at )
				) }
				actions={
					<>
						<Button variant="ghost" onClick={ reload } busy={ loading }>
							{ __( 'Refresh', 'nsol-security-monitor' ) }
						</Button>
						{ config.routes.activity && (
							<Button variant="primary" href={ config.routes.activity.url }>
								{ __( 'View activity log', 'nsol-security-monitor' ) }
							</Button>
						) }
					</>
				}
			/>

			{ config.caps.manage && ! data.setup.completed_at && ! data.setup.dismissed && <SetupBanner onDismiss={ reload } /> }
			{ config.caps.manage && ! data.setup.completed_at && data.setup.dismissed && false === data.setup.automatic && (
				<Notice tone="info" title={ __( 'Scheduled checks are not running yet', 'nsol-security-monitor' ) }>
					{ __( 'Nothing runs in the background until you finish the setup wizard or save the settings. Scans and checks you start yourself work as usual.', 'nsol-security-monitor' ) }
				</Notice>
			) }

			<HealthPanel data={ data } />

			<QuickActions scanRunning={ !! sc.active } />

			<Card
				title={ __( 'Malware scanner', 'nsol-security-monitor' ) }
				subtitle={
					sc.last_scan
						? sprintf(
								/* translators: 1: scan type, 2: relative time, 3: number of files */
								__( 'Last completed: %1$s, %2$s (%3$s files inspected)', 'nsol-security-monitor' ),
								sc.last_scan.type_label,
								formatRelative( sc.last_scan.finished_at ),
								formatNumber( sc.last_scan.files )
						  )
						: __( 'No scan has completed yet.', 'nsol-security-monitor' )
				}
				actions={
					config.routes.scans && (
						<Button variant={ sc.last_scan ? 'secondary' : 'primary' } href={ config.routes.scans.url }>
							{ sc.active && sc.active.type !== 'integrity' ? __( 'View running scan', 'nsol-security-monitor' ) : __( 'Scan now', 'nsol-security-monitor' ) }
						</Button>
					)
				}
			>
				<Grid cols={ 4 }>
					<KpiCard
						label={ __( 'Open findings', 'nsol-security-monitor' ) }
						value={ formatNumber( sc.findings.total ) }
						tone={ sc.findings.total > 0 ? 'warning' : sc.last_scan ? 'good' : 'neutral' }
						icon={ <ShieldIcon /> }
					/>
					<KpiCard
						label={ __( 'Known malware', 'nsol-security-monitor' ) }
						value={ formatNumber( sc.findings.by_classification.known_malware ?? 0 ) }
						tone={ ( sc.findings.by_classification.known_malware ?? 0 ) > 0 ? 'danger' : 'neutral' }
						icon={ <AlertIcon /> }
					/>
					<KpiCard
						label={ __( 'Suspicious code', 'nsol-security-monitor' ) }
						value={ formatNumber( ( sc.findings.by_classification.suspicious_strong ?? 0 ) + ( sc.findings.by_classification.suspicious_weak ?? 0 ) ) }
						tone={ ( sc.findings.by_classification.suspicious_strong ?? 0 ) > 0 ? 'danger' : 'neutral' }
						icon={ <AlertIcon /> }
					/>
					<KpiCard
						label={ __( 'WordPress core', 'nsol-security-monitor' ) }
						value={
							( sc.findings.by_classification.integrity_mismatch ?? 0 ) > 0
								? __( 'Modified', 'nsol-security-monitor' )
								: sc.core?.status === 'verified'
								? __( 'Verified', 'nsol-security-monitor' )
								: __( 'Not verified', 'nsol-security-monitor' )
						}
						tone={ ( sc.findings.by_classification.integrity_mismatch ?? 0 ) > 0 ? 'warning' : sc.core?.status === 'verified' ? 'good' : 'neutral' }
						icon={ <LockIcon /> }
						hint={
							sc.core?.status === 'verified'
								? /* translators: 1: WordPress version, 2: relative time */ sprintf( __( 'WordPress %1$s, checked %2$s', 'nsol-security-monitor' ), sc.core.version, formatRelative( sc.core.finished_at ) )
								: sc.core?.status === 'unavailable'
								? __( 'Official checksums could not be downloaded', 'nsol-security-monitor' )
								: __( 'Run a quick, full or core scan', 'nsol-security-monitor' )
						}
					/>
				</Grid>
			</Card>

			<Card
				title={ __( 'File integrity', 'nsol-security-monitor' ) }
				subtitle={
					ig.baseline !== 'ready'
						? __( 'No baseline recorded yet.', 'nsol-security-monitor' )
						: ig.last_check
						? /* translators: %s: relative time */ sprintf( __( 'Last check %s', 'nsol-security-monitor' ), formatRelative( ig.last_check ) )
						: __( 'Baseline recorded; no check since.', 'nsol-security-monitor' )
				}
				actions={
					config.routes.integrity && (
						<Button variant={ ig.baseline === 'ready' && ig.unresolved.total === 0 ? 'secondary' : 'primary' } href={ config.routes.integrity.url }>
							{ ig.baseline !== 'ready'
								? __( 'Record baseline', 'nsol-security-monitor' )
								: ig.unresolved.total > 0
								? __( 'Review changes', 'nsol-security-monitor' )
								: __( 'Open file integrity', 'nsol-security-monitor' ) }
						</Button>
					)
				}
			>
				<Grid cols={ 3 }>
					<KpiCard
						label={ __( 'File changes to review', 'nsol-security-monitor' ) }
						value={ ig.baseline === 'ready' ? formatNumber( ig.unresolved.total ) : '-' }
						tone={ ig.unresolved.total > 0 ? 'warning' : ig.baseline === 'ready' ? 'good' : 'neutral' }
						icon={ <ShieldIcon /> }
					/>
					<KpiCard
						label={ __( 'High or critical', 'nsol-security-monitor' ) }
						value={ formatNumber( ( ig.unresolved.by_risk.high ?? 0 ) + ( ig.unresolved.by_risk.critical ?? 0 ) ) }
						tone={ ( ig.unresolved.by_risk.high ?? 0 ) + ( ig.unresolved.by_risk.critical ?? 0 ) > 0 ? 'danger' : 'neutral' }
						icon={ <AlertIcon /> }
					/>
					<KpiCard
						label={ __( 'Scheduled checks', 'nsol-security-monitor' ) }
						value={ scheduleLabel( ig.schedule ) }
						tone={ ig.schedule === 'off' ? 'warning' : 'neutral' }
						icon={ <LockIcon /> }
					/>
				</Grid>
			</Card>

			<Card
				title={ __( 'Vulnerabilities', 'nsol-security-monitor' ) }
				subtitle={
					vu.freshness.never
						? __( 'Vulnerability data has not been downloaded yet.', 'nsol-security-monitor' )
						: /* translators: %s: relative time */ sprintf( __( 'Data updated %s', 'nsol-security-monitor' ), formatRelative( vu.freshness.updated ) )
				}
				actions={
					config.routes.vulnerabilities && (
						<Button variant={ vu.counts.open > 0 ? 'primary' : 'secondary' } href={ config.routes.vulnerabilities.url }>
							{ vu.counts.open > 0 ? __( 'Review vulnerabilities', 'nsol-security-monitor' ) : __( 'Open vulnerabilities', 'nsol-security-monitor' ) }
						</Button>
					)
				}
			>
				{ ! vu.plugin_database && (
					<Notice tone="warning">
						{ __( 'Plugin and theme vulnerabilities are not checked yet: no vulnerability database has delivered data. WordPress core, updates and WordPress.org status are checked.', 'nsol-security-monitor' ) }
					</Notice>
				) }
				{ vu.freshness.stale && <Notice tone="warning">{ __( 'Vulnerability data is more than 3 days old.', 'nsol-security-monitor' ) }</Notice> }
				<Grid cols={ 3 }>
					<KpiCard
						label={ __( 'Critical or high', 'nsol-security-monitor' ) }
						value={ formatNumber( vu.counts.by_severity.critical + vu.counts.by_severity.high ) }
						tone={ vu.counts.by_severity.critical + vu.counts.by_severity.high > 0 ? 'danger' : 'neutral' }
						icon={ <AlertIcon /> }
					/>
					<KpiCard
						label={ __( 'All open vulnerabilities', 'nsol-security-monitor' ) }
						value={ formatNumber( vu.counts.open ) }
						tone={ vu.counts.open > 0 ? 'warning' : 'neutral' }
						icon={ <ShieldIcon /> }
					/>
					<KpiCard
						label={ __( 'Updates available', 'nsol-security-monitor' ) }
						value={ formatNumber( vu.updates ) }
						tone={ vu.updates > 0 ? 'warning' : 'good' }
						hint={ sprintf( /* translators: 1: closed count, 2: not maintained count */ __( '%1$d closed on WordPress.org, %2$d not maintained', 'nsol-security-monitor' ), vu.closed, vu.abandoned ) }
						icon={ <LockIcon /> }
					/>
				</Grid>
			</Card>

			<Card
				title={ __( 'Quarantine', 'nsol-security-monitor' ) }
				subtitle={
					data.quarantine.auto
						? __( 'Known malware is quarantined automatically after scans.', 'nsol-security-monitor' )
						: __( 'Files are quarantined only when you decide.', 'nsol-security-monitor' )
				}
				actions={
					config.routes.quarantine && (
						<Button href={ config.routes.quarantine.url }>{ __( 'Open quarantine', 'nsol-security-monitor' ) }</Button>
					)
				}
			>
				{ ! data.quarantine.available && <Notice tone="danger">{ __( 'Quarantine is unavailable: the libsodium encryption functions are missing on this server.', 'nsol-security-monitor' ) }</Notice> }
				<Grid cols={ 3 }>
					<KpiCard
						label={ __( 'In quarantine', 'nsol-security-monitor' ) }
						value={ formatNumber( data.quarantine.counts.quarantined ) }
						tone={ data.quarantine.counts.quarantined > 0 ? 'warning' : 'neutral' }
						hint={ data.quarantine.counts.last ? sprintf( /* translators: %s: relative time */ __( 'Last: %s', 'nsol-security-monitor' ), formatRelative( data.quarantine.counts.last ) ) : undefined }
						icon={ <ShieldIcon /> }
					/>
					<KpiCard label={ __( 'Restored', 'nsol-security-monitor' ) } value={ formatNumber( data.quarantine.counts.restored ) } icon={ <ActivityIcon /> } />
					<KpiCard label={ __( 'Copies deleted', 'nsol-security-monitor' ) } value={ formatNumber( data.quarantine.counts.deleted ) } icon={ <LockIcon /> } />
				</Grid>
			</Card>

			<Grid cols={ 2 }>
				<Card
					title={ __( 'Alerts', 'nsol-security-monitor' ) }
					actions={ config.routes.notifications && <Button href={ config.routes.notifications.url }>{ __( 'Open notifications', 'nsol-security-monitor' ) }</Button> }
				>
					<Grid cols={ 2 }>
						<KpiCard
							label={ __( 'Unread high or critical', 'nsol-security-monitor' ) }
							value={ formatNumber( data.notifications.critical + data.notifications.high ) }
							tone={ data.notifications.critical + data.notifications.high > 0 ? 'danger' : 'good' }
							icon={ <AlertIcon /> }
						/>
						<KpiCard label={ __( 'Unread warnings', 'nsol-security-monitor' ) } value={ formatNumber( data.notifications.warning ) } tone={ data.notifications.warning > 0 ? 'warning' : 'neutral' } />
					</Grid>
				</Card>
				<Card
					title={ __( 'Hardening', 'nsol-security-monitor' ) }
					subtitle={ data.hardening.checked_at ? sprintf( /* translators: %s: relative time */ __( 'Checked %s', 'nsol-security-monitor' ), formatRelative( data.hardening.checked_at ) ) : __( 'Not checked yet', 'nsol-security-monitor' ) }
					actions={ config.routes.hardening && <Button href={ config.routes.hardening.url }>{ __( 'Open checklist', 'nsol-security-monitor' ) }</Button> }
				>
					<Grid cols={ 2 }>
						<KpiCard label={ __( 'Need attention', 'nsol-security-monitor' ) } value={ formatNumber( data.hardening.counts.fail ) } tone={ data.hardening.counts.fail > 0 ? 'danger' : 'good' } icon={ <ShieldIcon /> } />
						<KpiCard label={ __( 'Recommended', 'nsol-security-monitor' ) } value={ formatNumber( data.hardening.counts.warning ) } tone={ data.hardening.counts.warning > 0 ? 'warning' : 'neutral' } />
					</Grid>
				</Card>
			</Grid>

			<Grid cols={ 4 }>
				<KpiCard label={ __( 'Security events (24h)', 'nsol-security-monitor' ) } value={ formatNumber( total ) } icon={ <ActivityIcon /> } hint={ __( 'All recorded events', 'nsol-security-monitor' ) } />
				<KpiCard
					label={ __( 'Warnings or higher (24h)', 'nsol-security-monitor' ) }
					value={ formatNumber( elevated ) }
					tone={ serious > 0 ? 'danger' : elevated > 0 ? 'warning' : 'good' }
					icon={ <AlertIcon /> }
					hint={
						serious > 0
							? /* translators: %d: count */ sprintf( __( '%d high or critical', 'nsol-security-monitor' ), serious )
							: __( 'No high or critical events', 'nsol-security-monitor' )
					}
				/>
				<KpiCard label={ __( 'Successful logins (24h)', 'nsol-security-monitor' ) } value={ formatNumber( data.logins_24h.success ) } icon={ <UserIcon /> } />
				<KpiCard
					label={ __( 'Failed logins (24h)', 'nsol-security-monitor' ) }
					value={ formatNumber( data.logins_24h.failed ) }
					tone={ data.logins_24h.failed >= 20 ? 'warning' : 'neutral' }
					icon={ <LockIcon /> }
					hint={ config.routes.login ? <a href={ config.routes.login.url }>{ __( 'Login security', 'nsol-security-monitor' ) }</a> : undefined }
				/>
			</Grid>

			<div className="nsolsm-split">
				<Card title={ __( 'Activity, last 14 days', 'nsol-security-monitor' ) } subtitle={ __( 'Daily security events (UTC days)', 'nsol-security-monitor' ) }>
					<DailyBars data={ data.daily } />
				</Card>

				<Card title={ __( 'Protection coverage', 'nsol-security-monitor' ) } subtitle={ __( 'Modules installed and running', 'nsol-security-monitor' ) }>
					<ul className="nsolsm-list">
						{ data.modules.map( ( m ) => (
							<li key={ m.id } className="nsolsm-list__item">
								<div>
									<div className="nsolsm-list__title">{ m.label }</div>
									<div className="nsolsm-list__meta">{ m.detail }</div>
								</div>
								<Badge tone={ m.status === 'active' ? 'good' : 'warning' } dot>
									{ m.status === 'active' ? __( 'Active', 'nsol-security-monitor' ) : m.status === 'attention' ? __( 'Needs attention', 'nsol-security-monitor' ) : m.status }
								</Badge>
							</li>
						) ) }
						<li className="nsolsm-list__item">
							<div>
								<div className="nsolsm-list__title">{ __( 'Log maintenance', 'nsol-security-monitor' ) }</div>
								<div className="nsolsm-list__meta">
									{ sprintf(
										/* translators: %s: relative time */
										__( 'Last run: %s', 'nsol-security-monitor' ),
										formatRelative( data.maintenance.last_run )
									) }
								</div>
							</div>
							<Badge tone={ data.maintenance.scheduled ? 'good' : 'danger' } dot>
								{ data.maintenance.scheduled ? __( 'Scheduled', 'nsol-security-monitor' ) : __( 'Not scheduled', 'nsol-security-monitor' ) }
							</Badge>
						</li>
					</ul>
				</Card>
			</div>

			<Card
				title={ __( 'Recent events needing attention', 'nsol-security-monitor' ) }
				subtitle={ __( 'Warning severity or higher', 'nsol-security-monitor' ) }
				flush
			>
				{ data.recent.length === 0 ? (
					<EmptyState
						title={ __( 'No elevated events recorded', 'nsol-security-monitor' ) }
						description={ __( 'Privilege changes, new administrators, plugin installs and other notable changes will appear here.', 'nsol-security-monitor' ) }
					/>
				) : (
					<table className="nsolsm-table">
						<thead>
							<tr>
								<th>{ __( 'Severity', 'nsol-security-monitor' ) }</th>
								<th>{ __( 'Event', 'nsol-security-monitor' ) }</th>
								<th>{ __( 'When', 'nsol-security-monitor' ) }</th>
							</tr>
						</thead>
						<tbody>
							{ data.recent.map( ( e ) => (
								<tr key={ e.id }>
									<td>
										<SeverityBadge severity={ e.severity } />
									</td>
									<td>
										<div className="nsolsm-table__primary">{ e.label }</div>
										<div className="nsolsm-table__secondary">{ e.message }</div>
									</td>
									<td className="nsolsm-nowrap">{ formatRelative( e.created_at ) }</td>
								</tr>
							) ) }
						</tbody>
					</table>
				) }
			</Card>
		</>
	);
}
