import { Fragment, useCallback, useEffect, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { api, errorMessage, type VulnFinding, type VulnInventoryItem, type VulnJob, type VulnOverview, type VulnProvider, type VulnSeverity } from '../lib/api';
import { getConfig } from '../lib/config';
import { formatDateTime, formatNumber, formatRelative } from '../lib/format';
import { useApi } from '../lib/useApi';
import {
	AlertIcon,
	Badge,
	Button,
	Card,
	ConfirmDialog,
	EmptyState,
	ErrorState,
	Grid,
	KpiCard,
	LoadingState,
	Notice,
	PageHeader,
	ShieldIcon,
	Spinner,
	Toast,
} from '../components/ui';

type Tone = 'neutral' | 'good' | 'warning' | 'danger' | 'info' | 'accent';

const SEV_TONE: Record< VulnSeverity, Tone > = { critical: 'danger', high: 'danger', medium: 'warning', low: 'info', unrated: 'neutral' };

function sevLabel( s: VulnSeverity ): string {
	return {
		critical: __( 'Critical', 'nsol-security-monitor' ),
		high: __( 'High', 'nsol-security-monitor' ),
		medium: __( 'Medium', 'nsol-security-monitor' ),
		low: __( 'Low', 'nsol-security-monitor' ),
		unrated: __( 'Not rated', 'nsol-security-monitor' ),
	}[ s ];
}

function VulnSeverityBadge( props: { severity: VulnSeverity; score: number | null } ) {
	return (
		<span className={ `nsolsm-badge nsolsm-badge--${ SEV_TONE[ props.severity ] }${ props.severity === 'critical' ? ' nsolsm-badge--solid' : '' }` }>
			<span className="nsolsm-badge__dot" aria-hidden="true" />
			{ sevLabel( props.severity ) }
			{ props.score !== null && ` ${ props.score.toFixed( 1 ) }` }
		</span>
	);
}

function typeLabel( t: string ): string {
	return { core: __( 'WordPress', 'nsol-security-monitor' ), plugin: __( 'Plugin', 'nsol-security-monitor' ), theme: __( 'Theme', 'nsol-security-monitor' ) }[ t ] ?? t;
}

function dateOf( ts: number ): string {
	return ts > 0 ? formatDateTime( new Date( ts * 1000 ).toISOString() ) : '-';
}

function sourceLabel( id: string, providers: VulnProvider[] ): string {
	return providers.find( ( p ) => p.id === id )?.label ?? id;
}

function jobText( job: VulnJob ): string {
	switch ( job.step ) {
		case 'downloading':
			/* translators: %s: data source name */
			return sprintf( __( 'Downloading vulnerability data from %s…', 'nsol-security-monitor' ), job.provider );
		case 'reading':
			/* translators: %s: data source name */
			return sprintf( __( 'Reading vulnerability data from %s…', 'nsol-security-monitor' ), job.provider );
		case 'directory':
			return __( 'Checking plugins and themes in the WordPress.org directory…', 'nsol-security-monitor' );
		case 'providers':
			return __( 'Updating vulnerability data…', 'nsol-security-monitor' );
		default:
			return __( 'Matching installed software against known vulnerabilities…', 'nsol-security-monitor' );
	}
}

function updateLink( type: string, links: VulnOverview[ 'links' ] ): string {
	if ( type === 'core' ) {
		return links.core;
	}
	return type === 'theme' ? links.themes : links.plugins;
}

/* ---------- Finding detail ---------- */

function FindingDetail( props: { f: VulnFinding; overview: VulnOverview; canManage: boolean; onChanged: ( msg: string ) => void } ) {
	const { f, overview } = props;
	const [ confirm, setConfirm ] = useState( false );
	const [ note, setNote ] = useState( '' );
	const [ busy, setBusy ] = useState( false );
	const [ err, setErr ] = useState< string | null >( null );

	const change = ( status: 'open' | 'ignored' ) => {
		setBusy( true );
		setErr( null );
		api.vulnSetStatus( f.id, status, note )
			.then( () => {
				setConfirm( false );
				props.onChanged( status === 'ignored' ? __( 'Finding ignored.', 'nsol-security-monitor' ) : __( 'Finding reopened.', 'nsol-security-monitor' ) );
			} )
			.catch( ( e: unknown ) => setErr( errorMessage( e ) ) )
			.finally( () => setBusy( false ) );
	};

	const provider = overview.providers.find( ( p ) => p.id === f.source );
	return (
		<div className="nsolsm-finding">
			<div className="nsolsm-finding__main">
				{ err && <Notice tone="danger">{ err }</Notice> }
				{ f.match_type === 'unknown' && (
					<Notice tone="warning" title={ __( 'Version could not be compared', 'nsol-security-monitor' ) }>
						{ __( 'The installed version or the affected version range has a format that cannot be compared reliably, so this product is listed as possibly affected. Check the record at the source to confirm.', 'nsol-security-monitor' ) }
					</Notice>
				) }
				{ f.withdrawn && <Notice tone="info">{ __( 'The source no longer lists this record.', 'nsol-security-monitor' ) }</Notice> }
				{ f.description && <p className="nsolsm-finding__desc nsolsm-prewrap">{ f.description }</p> }
				<h4 className="nsolsm-finding__h">{ __( 'Recommended action', 'nsol-security-monitor' ) }</h4>
				<p>
					{ f.status === 'resolved'
						? __( 'Nothing to do: this vulnerability no longer applies to the installed software.', 'nsol-security-monitor' )
						: f.fixed_in
							? sprintf( /* translators: 1: product name, 2: version */ __( 'Update %1$s to version %2$s or newer.', 'nsol-security-monitor' ), f.software_name, f.fixed_in )
							: __( 'No fixed version is listed. Consider deactivating and removing this software until the developer publishes a fix, or replacing it.', 'nsol-security-monitor' ) }
				</p>
				{ f.remediation && f.status !== 'resolved' && <p className="nsolsm-muted nsolsm-prewrap">{ f.remediation }</p> }
				{ f.status !== 'resolved' && f.fixed_in && overview.links.can_update && (
					<p>
						<Button size="sm" href={ updateLink( f.software_type, overview.links ) }>
							{ f.software_type === 'core' ? __( 'Go to WordPress updates', 'nsol-security-monitor' ) : f.software_type === 'theme' ? __( 'Go to themes', 'nsol-security-monitor' ) : __( 'Go to plugins', 'nsol-security-monitor' ) }
						</Button>
					</p>
				) }
				{ f.refs.length > 0 && (
					<>
						<h4 className="nsolsm-finding__h">{ __( 'References', 'nsol-security-monitor' ) }</h4>
						<ul className="nsolsm-bullets">
							{ f.refs.map( ( r ) => (
								<li key={ r }>
									<a href={ r } target="_blank" rel="noopener noreferrer" className="nsolsm-break">
										{ r }
									</a>
								</li>
							) ) }
						</ul>
					</>
				) }
				{ ( f.copyrights.length > 0 || provider ) && (
					<div className="nsolsm-attribution">
						{ provider && (
							<p>
								{ provider.attribution.text }{ ' ' }
								<a href={ provider.attribution.url } target="_blank" rel="noopener noreferrer">
									{ __( 'Terms', 'nsol-security-monitor' ) }
								</a>
							</p>
						) }
						{ f.copyrights.map( ( c ) => (
							<p key={ c.holder + c.notice }>
								{ c.notice }
								{ c.license && <> { c.license }</> }
								{ c.license_url && (
									<>
										{ ' ' }
										<a href={ c.license_url } target="_blank" rel="noopener noreferrer">
											{ __( 'License', 'nsol-security-monitor' ) }
										</a>
									</>
								) }
							</p>
						) ) }
					</div>
				) }
			</div>
			<aside className="nsolsm-finding__side">
				<dl className="nsolsm-finding__facts">
					<dt>{ __( 'Product', 'nsol-security-monitor' ) }</dt>
					<dd>
						{ f.software_name } <span className="nsolsm-muted">({ typeLabel( f.software_type ) })</span>
					</dd>
					<dt>{ __( 'Installed', 'nsol-security-monitor' ) }</dt>
					<dd className="nsolsm-mono">{ f.installed_version || '-' }</dd>
					<dt>{ __( 'Affected', 'nsol-security-monitor' ) }</dt>
					<dd className="nsolsm-mono">{ f.affected.join( '; ' ) || '-' }</dd>
					<dt>{ __( 'Fixed in', 'nsol-security-monitor' ) }</dt>
					<dd className="nsolsm-mono">{ f.fixed_in || __( 'No fix listed', 'nsol-security-monitor' ) }</dd>
					<dt>{ __( 'Severity', 'nsol-security-monitor' ) }</dt>
					<dd>
						<VulnSeverityBadge severity={ f.severity } score={ f.cvss_score } />
						{ f.cvss_vector && <div className="nsolsm-mono nsolsm-break nsolsm-table__secondary">{ f.cvss_vector }</div> }
					</dd>
					{ f.cve && (
						<>
							<dt>CVE</dt>
							<dd>
								<a href={ f.cve_url } target="_blank" rel="noopener noreferrer">
									{ f.cve }
								</a>
							</dd>
						</>
					) }
					{ f.cwe && (
						<>
							<dt>{ __( 'Weakness', 'nsol-security-monitor' ) }</dt>
							<dd>{ f.cwe }</dd>
						</>
					) }
					<dt>{ __( 'Published', 'nsol-security-monitor' ) }</dt>
					<dd>{ dateOf( f.published ) }</dd>
					<dt>{ __( 'Source', 'nsol-security-monitor' ) }</dt>
					<dd>
						{ sourceLabel( f.source, overview.providers ) }
						{ f.reference_url && (
							<div>
								<a href={ f.reference_url } target="_blank" rel="noopener noreferrer">
									{ __( 'View record', 'nsol-security-monitor' ) }
								</a>
							</div>
						) }
					</dd>
					<dt>{ __( 'First found', 'nsol-security-monitor' ) }</dt>
					<dd>{ dateOf( f.first_seen ) }</dd>
					{ f.status === 'resolved' && (
						<>
							<dt>{ __( 'Resolved', 'nsol-security-monitor' ) }</dt>
							<dd>
								{ dateOf( f.resolved_at ) }
								<div className="nsolsm-table__secondary">{ f.resolved_label }</div>
							</dd>
						</>
					) }
					{ f.status === 'ignored' && (
						<>
							<dt>{ __( 'Ignored', 'nsol-security-monitor' ) }</dt>
							<dd>
								{ dateOf( f.ignored_at ) }
								{ f.ignore_note && <div className="nsolsm-table__secondary">{ f.ignore_note }</div> }
							</dd>
						</>
					) }
				</dl>
				{ props.canManage && f.status !== 'resolved' && (
					<div className="nsolsm-finding__actions">
						{ f.status === 'open' ? (
							<Button size="sm" variant="ghost" onClick={ () => setConfirm( true ) }>
								{ __( 'Ignore', 'nsol-security-monitor' ) }
							</Button>
						) : (
							<Button size="sm" onClick={ () => change( 'open' ) } busy={ busy }>
								{ __( 'Reopen', 'nsol-security-monitor' ) }
							</Button>
						) }
					</div>
				) }
			</aside>
			{ confirm && (
				<ConfirmDialog
					title={ __( 'Ignore this vulnerability?', 'nsol-security-monitor' ) }
					confirmLabel={ __( 'Ignore', 'nsol-security-monitor' ) }
					busy={ busy }
					onConfirm={ () => change( 'ignored' ) }
					onCancel={ () => setConfirm( false ) }
				>
					<p>{ __( 'It stays listed under "Ignored" and is left out of alerts and counts. It is resolved automatically once the software is updated or removed.', 'nsol-security-monitor' ) }</p>
					<label className="nsolsm-control">
						<span className="nsolsm-control__label">{ __( 'Reason (optional)', 'nsol-security-monitor' ) }</span>
						<input className="nsolsm-input" value={ note } maxLength={ 190 } onChange={ ( e ) => setNote( e.target.value ) } placeholder={ __( 'For example: the affected feature is turned off', 'nsol-security-monitor' ) } />
					</label>
				</ConfirmDialog>
			) }
		</div>
	);
}

/* ---------- Findings ---------- */

function FindingsCard( props: { overview: VulnOverview; canManage: boolean; refreshKey: number; onChanged: ( msg: string ) => void } ) {
	const [ status, setStatus ] = useState< 'open' | 'ignored' | 'resolved' >( 'open' );
	const [ severity, setSeverity ] = useState( '' );
	const [ expanded, setExpanded ] = useState< number | null >( null );
	const { data, error, loading, reload } = useApi( () => api.vulnFindings( status, severity ), [ status, severity, props.refreshKey ] );
	const c = props.overview.counts;

	const tabs: { id: 'open' | 'ignored' | 'resolved'; label: string }[] = [
		{ id: 'open', label: sprintf( /* translators: %d: count */ __( 'Open (%d)', 'nsol-security-monitor' ), c.open ) },
		{ id: 'ignored', label: sprintf( /* translators: %d: count */ __( 'Ignored (%d)', 'nsol-security-monitor' ), c.ignored ) },
		{ id: 'resolved', label: __( 'History', 'nsol-security-monitor' ) },
	];

	const usedSources = Array.from( new Set( ( data?.items ?? [] ).map( ( f ) => f.source ) ) );

	return (
		<Card
			title={ __( 'Known vulnerabilities', 'nsol-security-monitor' ) }
			subtitle={ __( 'Vulnerabilities published for the versions installed on this site. Click a row for details.', 'nsol-security-monitor' ) }
			actions={
				<div className="nsolsm-row">
					<div className="nsolsm-segmented" role="tablist" aria-label={ __( 'Finding status', 'nsol-security-monitor' ) }>
						{ tabs.map( ( t ) => (
							<button
								key={ t.id }
								type="button"
								role="tab"
								aria-selected={ status === t.id }
								className={ `nsolsm-segmented__btn${ status === t.id ? ' is-active' : '' }` }
								onClick={ () => {
									setStatus( t.id );
									setExpanded( null );
								} }
							>
								{ t.label }
							</button>
						) ) }
					</div>
					<select className="nsolsm-select" value={ severity } onChange={ ( e ) => setSeverity( e.target.value ) } aria-label={ __( 'Minimum severity', 'nsol-security-monitor' ) }>
						<option value="">{ __( 'All severities', 'nsol-security-monitor' ) }</option>
						<option value="critical">{ __( 'Critical', 'nsol-security-monitor' ) }</option>
						<option value="high">{ __( 'High and above', 'nsol-security-monitor' ) }</option>
						<option value="medium">{ __( 'Medium and above', 'nsol-security-monitor' ) }</option>
						<option value="low">{ __( 'Low and above (rated only)', 'nsol-security-monitor' ) }</option>
					</select>
				</div>
			}
			flush
		>
			{ loading && ! data && <LoadingState /> }
			{ error && <ErrorState message={ error } onRetry={ reload } /> }
			{ data && data.items.length === 0 && (
				<EmptyState
					icon={ <ShieldIcon /> }
					title={
						status === 'open'
							? __( 'No known vulnerabilities in installed software', 'nsol-security-monitor' )
							: status === 'ignored'
								? __( 'No ignored findings', 'nsol-security-monitor' )
								: __( 'No resolved findings yet', 'nsol-security-monitor' )
					}
					description={
						status === 'open'
							? props.overview.plugin_database
								? __( 'Based on the data sources below and their last update. New vulnerabilities are published every day; keep checks enabled.', 'nsol-security-monitor' )
								: __( 'Only WordPress core releases are checked: no plugin and theme vulnerability database is configured (see Data sources below). This does not mean your plugins and themes have no known vulnerabilities.', 'nsol-security-monitor' )
							: undefined
					}
				/>
			) }
			{ data && data.items.length > 0 && (
				<table className="nsolsm-table nsolsm-table--interactive">
					<thead>
						<tr>
							<th>{ __( 'Product', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Vulnerability', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Severity', 'nsol-security-monitor' ) }</th>
							<th>{ status === 'resolved' ? __( 'Resolved', 'nsol-security-monitor' ) : __( 'Fixed in', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Published', 'nsol-security-monitor' ) }</th>
						</tr>
					</thead>
					<tbody>
						{ data.items.map( ( f ) => (
							<Fragment key={ f.id }>
								<tr
									className={ expanded === f.id ? 'is-expanded' : '' }
									tabIndex={ 0 }
									aria-expanded={ expanded === f.id }
									onClick={ () => setExpanded( expanded === f.id ? null : f.id ) }
									onKeyDown={ ( e ) => {
										if ( e.key === 'Enter' || e.key === ' ' ) {
											e.preventDefault();
											setExpanded( expanded === f.id ? null : f.id );
										}
									} }
								>
									<td>
										<div className="nsolsm-table__primary">{ f.software_name }</div>
										<div className="nsolsm-table__secondary">
											{ typeLabel( f.software_type ) } <span className="nsolsm-mono">{ f.installed_version }</span>
										</div>
									</td>
									<td>
										<div className="nsolsm-table__primary">{ f.title }</div>
										<div className="nsolsm-table__secondary">
											{ f.cve && <span className="nsolsm-mono">{ f.cve } · </span> }
											{ sourceLabel( f.source, props.overview.providers ) }
											{ f.match_type === 'unknown' && (
												<>
													{ ' ' }
													<Badge tone="warning">{ __( 'Version not comparable', 'nsol-security-monitor' ) }</Badge>
												</>
											) }
										</div>
									</td>
									<td className="nsolsm-nowrap">
										<VulnSeverityBadge severity={ f.severity } score={ f.cvss_score } />
									</td>
									<td className="nsolsm-nowrap">
										{ status === 'resolved' ? (
											<>
												<div>{ formatRelative( f.resolved_at ) }</div>
												<div className="nsolsm-table__secondary">{ f.resolved_label }</div>
											</>
										) : f.fixed_in ? (
											<span className="nsolsm-mono">{ f.fixed_in }</span>
										) : (
											<Badge tone="danger">{ __( 'No fix yet', 'nsol-security-monitor' ) }</Badge>
										) }
									</td>
									<td className="nsolsm-nowrap">{ f.published > 0 ? formatRelative( f.published ) : '-' }</td>
								</tr>
								{ expanded === f.id && (
									<tr className="nsolsm-table__detail">
										<td colSpan={ 5 }>
											<FindingDetail
												f={ f }
												overview={ props.overview }
												canManage={ props.canManage }
												onChanged={ ( msg ) => {
													setExpanded( null );
													props.onChanged( msg );
												} }
											/>
										</td>
									</tr>
								) }
							</Fragment>
						) ) }
					</tbody>
				</table>
			) }
			{ usedSources.length > 0 && (
				<p className="nsolsm-card-footnote">
					{ usedSources.map( ( id ) => {
						const p = props.overview.providers.find( ( x ) => x.id === id );
						return p ? (
							<span key={ id }>
								{ p.attribution.text }{ ' ' }
								<a href={ p.attribution.url } target="_blank" rel="noopener noreferrer">
									{ __( 'Terms', 'nsol-security-monitor' ) }
								</a>{ ' ' }
							</span>
						) : null;
					} ) }
				</p>
			) }
		</Card>
	);
}

/* ---------- Inventory ---------- */

function healthCell( i: VulnInventoryItem, years: number ) {
	const h = i.health;
	if ( i.type === 'core' ) {
		return <span className="nsolsm-muted">-</span>;
	}
	if ( h.closed ) {
		return (
			<>
				<Badge tone={ h.security_closure ? 'danger' : 'warning' }>{ __( 'Closed on WordPress.org', 'nsol-security-monitor' ) }</Badge>
				<div className="nsolsm-table__secondary">
					{ h.closed_reason ? sprintf( /* translators: %s: reason */ __( 'Reason: %s', 'nsol-security-monitor' ), h.closed_reason ) : __( 'No reason given', 'nsol-security-monitor' ) }
					{ h.closed_date && ` · ${ h.closed_date }` }
				</div>
			</>
		);
	}
	if ( h.abandoned ) {
		return (
			<>
				<Badge tone="warning">{ sprintf( /* translators: %d: years */ _n( 'Not updated for over %d year', 'Not updated for over %d years', years, 'nsol-security-monitor' ), years ) }</Badge>
				<div className="nsolsm-table__secondary">{ sprintf( /* translators: %s: date */ __( 'Last update: %s', 'nsol-security-monitor' ), dateOf( h.last_updated ) ) }</div>
			</>
		);
	}
	if ( h.in_directory ) {
		return (
			<span className="nsolsm-table__secondary">
				{ h.last_updated > 0 ? sprintf( /* translators: %s: relative time */ __( 'Updated %s', 'nsol-security-monitor' ), formatRelative( h.last_updated ) ) : __( 'In the WordPress.org directory', 'nsol-security-monitor' ) }
			</span>
		);
	}
	if ( ! i.lookup ) {
		return <span className="nsolsm-table__secondary">{ __( 'Updates from another source; not checked', 'nsol-security-monitor' ) }</span>;
	}
	if ( h.checked > 0 ) {
		return <span className="nsolsm-table__secondary">{ __( 'Not in the WordPress.org directory', 'nsol-security-monitor' ) }</span>;
	}
	return <span className="nsolsm-table__secondary">{ __( 'Not checked yet', 'nsol-security-monitor' ) }</span>;
}

function InventoryCard( props: { overview: VulnOverview } ) {
	const [ filter, setFilter ] = useState< 'all' | 'attention' >( 'all' );
	const items = props.overview.inventory.filter( ( i ) => filter === 'all' || i.open > 0 || i.update !== '' || i.health.closed || i.health.abandoned );
	return (
		<Card
			title={ __( 'Installed software', 'nsol-security-monitor' ) }
			subtitle={ __( 'Versions, available updates and WordPress.org status. Must-use plugins and drop-ins are not checked.', 'nsol-security-monitor' ) }
			actions={
				<select className="nsolsm-select" value={ filter } onChange={ ( e ) => setFilter( e.target.value as 'all' | 'attention' ) } aria-label={ __( 'Show', 'nsol-security-monitor' ) }>
					<option value="all">{ __( 'All software', 'nsol-security-monitor' ) }</option>
					<option value="attention">{ __( 'Needs attention', 'nsol-security-monitor' ) }</option>
				</select>
			}
			flush
		>
			{ items.length === 0 ? (
				<EmptyState title={ __( 'Nothing needs attention', 'nsol-security-monitor' ) } />
			) : (
				<table className="nsolsm-table">
					<thead>
						<tr>
							<th>{ __( 'Name', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Version', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Update', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'WordPress.org', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Vulnerabilities', 'nsol-security-monitor' ) }</th>
						</tr>
					</thead>
					<tbody>
						{ items.map( ( i ) => (
							<tr key={ i.key }>
								<td>
									<div className="nsolsm-table__primary">{ i.name }</div>
									<div className="nsolsm-table__secondary">
										{ typeLabel( i.type ) }
										{ i.type !== 'core' && ( i.active ? ` · ${ __( 'Active', 'nsol-security-monitor' ) }` : ` · ${ __( 'Inactive', 'nsol-security-monitor' ) }` ) }
										{ i.parent && ` · ${ sprintf( /* translators: %s: parent theme */ __( 'child of %s', 'nsol-security-monitor' ), i.parent ) }` }
									</div>
								</td>
								<td className="nsolsm-mono">{ i.version || '-' }</td>
								<td>{ i.update ? <Badge tone="warning">{ sprintf( /* translators: %s: version */ __( '%s available', 'nsol-security-monitor' ), i.update ) }</Badge> : <span className="nsolsm-muted">-</span> }</td>
								<td>{ healthCell( i, props.overview.abandoned_years ) }</td>
								<td>
									{ i.open > 0 ? (
										<Badge tone={ SEV_TONE[ i.max_severity ] }>{ sprintf( /* translators: %d: number */ _n( '%d open', '%d open', i.open, 'nsol-security-monitor' ), i.open ) }</Badge>
									) : (
										<span className="nsolsm-muted">{ props.overview.plugin_database || i.type === 'core' ? __( 'None known', 'nsol-security-monitor' ) : __( 'Not checked', 'nsol-security-monitor' ) }</span>
									) }
								</td>
							</tr>
						) ) }
					</tbody>
				</table>
			) }
		</Card>
	);
}

/* ---------- Data sources ---------- */

function SourcesCard( props: { overview: VulnOverview; canManage: boolean; onChanged: ( msg: string ) => void; busyJob: boolean } ) {
	const [ key, setKey ] = useState( '' );
	const [ busy, setBusy ] = useState( false );
	const [ err, setErr ] = useState< string | null >( null );
	const [ confirmRemove, setConfirmRemove ] = useState( false );

	const save = ( e: { preventDefault: () => void } ) => {
		e.preventDefault();
		setBusy( true );
		setErr( null );
		api.vulnSetWordfenceKey( key.trim() )
			.then( () => {
				setKey( '' );
				props.onChanged( __( 'Key saved. Downloading vulnerability data…', 'nsol-security-monitor' ) );
			} )
			.catch( ( x: unknown ) => setErr( errorMessage( x ) ) )
			.finally( () => setBusy( false ) );
	};
	const remove = () => {
		setBusy( true );
		api.vulnRemoveWordfenceKey()
			.then( () => {
				setConfirmRemove( false );
				props.onChanged( __( 'Key removed.', 'nsol-security-monitor' ) );
			} )
			.catch( ( x: unknown ) => setErr( errorMessage( x ) ) )
			.finally( () => setBusy( false ) );
	};

	return (
		<Card title={ __( 'Data sources', 'nsol-security-monitor' ) } subtitle={ __( 'NSOL Security Monitor does not run its own vulnerability database. It uses these public sources and shows when each was last updated.', 'nsol-security-monitor' ) } flush>
			{ err && <Notice tone="danger">{ err }</Notice> }
			<ul className="nsolsm-list nsolsm-sources">
				{ props.overview.providers.map( ( p ) => (
					<li key={ p.id } className="nsolsm-list__item nsolsm-list__item--stack">
						<div className="nsolsm-list__title">
							{ p.label }{ ' ' }
							{ p.configured ? (
								p.last_error ? <Badge tone="danger">{ __( 'Error', 'nsol-security-monitor' ) }</Badge> : <Badge tone="good">{ __( 'In use', 'nsol-security-monitor' ) }</Badge>
							) : (
								<Badge>{ __( 'Not configured', 'nsol-security-monitor' ) }</Badge>
							) }
						</div>
						<div className="nsolsm-list__meta">
							{ p.covers === 'core'
								? __( 'Which WordPress versions are insecure (no key needed). Covers WordPress core only.', 'nsol-security-monitor' )
								: __( 'Vulnerabilities in WordPress core, plugins and themes, with severity scores and fixed versions.', 'nsol-security-monitor' ) }
						</div>
						{ p.configured && (
							<div className="nsolsm-list__meta">
								{ p.last_success
									? sprintf( /* translators: %s: relative time */ __( 'Last updated %s.', 'nsol-security-monitor' ), formatRelative( p.last_success ) )
									: __( 'Not downloaded yet.', 'nsol-security-monitor' ) }
								{ p.id !== 'wordpress.org' && p.last_success > 0 && ` ${ sprintf( /* translators: %d: number of records */ _n( '%d record applies to installed software.', '%d records apply to installed software.', p.records, 'nsol-security-monitor' ), p.records ) }` }
							</div>
						) }
						{ p.configured && p.last_error && (
							<div className="nsolsm-list__meta nsolsm-text-danger">
								{ p.last_error }
								{ p.error_since > 0 && ` (${ sprintf( /* translators: %s: relative time */ __( 'failing since %s', 'nsol-security-monitor' ), formatRelative( p.error_since ) ) })` }
							</div>
						) }
						{ p.key_unreadable && (
							<div className="nsolsm-list__meta nsolsm-text-danger">
								{ __( 'The stored key can no longer be decrypted (the site security keys in wp-config.php changed). Add the key again.', 'nsol-security-monitor' ) }
							</div>
						) }
						{ p.needs_key && props.canManage && (
							<div className="nsolsm-source-key">
								{ p.configured ? (
									<Button size="sm" variant="ghost" onClick={ () => setConfirmRemove( true ) } disabled={ busy || props.busyJob }>
										{ __( 'Remove key', 'nsol-security-monitor' ) }
									</Button>
								) : (
									<>
										<p className="nsolsm-list__meta">
											{ __( 'Wordfence Intelligence is free for personal and commercial use but requires your own API key: create a free account at wordfence.com, then open Integrations (Wordfence Intelligence API) to create a key. Keys must not be shared, so NSOL Security Monitor cannot include one. The key is stored encrypted and is sent only to wordfence.com.', 'nsol-security-monitor' ) }{ ' ' }
											<a href="https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/" target="_blank" rel="noopener noreferrer">
												{ __( 'How to get a key', 'nsol-security-monitor' ) }
											</a>
										</p>
										<form className="nsolsm-inline-form" onSubmit={ save }>
											<label className="nsolsm-control nsolsm-control--grow">
												<span className="nsolsm-control__label">{ __( 'Wordfence Intelligence API key', 'nsol-security-monitor' ) }</span>
												<input className="nsolsm-input nsolsm-mono" type="password" autoComplete="off" value={ key } onChange={ ( e ) => setKey( e.target.value ) } />
											</label>
											<Button type="submit" variant="primary" busy={ busy } disabled={ key.trim().length < 20 || props.busyJob }>
												{ __( 'Save key', 'nsol-security-monitor' ) }
											</Button>
										</form>
									</>
								) }
							</div>
						) }
						<div className="nsolsm-list__meta">
							<a href={ p.attribution.url } target="_blank" rel="noopener noreferrer">
								{ p.attribution.text }
							</a>
						</div>
					</li>
				) ) }
			</ul>
			{ confirmRemove && (
				<ConfirmDialog
					title={ __( 'Remove the Wordfence Intelligence key?', 'nsol-security-monitor' ) }
					confirmLabel={ __( 'Remove key', 'nsol-security-monitor' ) }
					danger
					busy={ busy }
					onConfirm={ remove }
					onCancel={ () => setConfirmRemove( false ) }
				>
					<p>{ __( 'Plugin and theme vulnerabilities will no longer be checked. Open findings from this source are resolved as withdrawn and kept in the history.', 'nsol-security-monitor' ) }</p>
				</ConfirmDialog>
			) }
		</Card>
	);
}

/* ---------- Page ---------- */

export function Vulnerabilities() {
	const config = getConfig();
	const canManage = config.caps.manage;
	const { data, error, loading, reload } = useApi( api.vulnerabilities );
	const [ job, setJob ] = useState< VulnJob | null >( null );
	const [ refreshKey, setRefreshKey ] = useState( 0 );
	const [ toast, setToast ] = useState< string | null >( null );
	const [ checkErr, setCheckErr ] = useState< string | null >( null );
	const [ starting, setStarting ] = useState( false );
	const timer = useRef< number | null >( null );

	const refresh = useCallback( () => {
		reload();
		setRefreshKey( ( k ) => k + 1 );
	}, [ reload ] );

	useEffect( () => {
		if ( data ) {
			setJob( data.job );
		}
	}, [ data ] );

	// While a check runs, advance it from here (the page also works if this tab closes: cron continues).
	useEffect( () => {
		if ( ! job || ! canManage ) {
			return;
		}
		let cancelled = false;
		const step = () => {
			api.vulnTick()
				.then( ( r ) => {
					if ( cancelled ) {
						return;
					}
					if ( r.job ) {
						setJob( r.job );
						timer.current = window.setTimeout( step, 1500 );
					} else {
						setJob( null );
						refresh();
					}
				} )
				.catch( ( e: unknown ) => {
					if ( ! cancelled ) {
						setCheckErr( errorMessage( e ) );
						timer.current = window.setTimeout( step, 5000 );
					}
				} );
		};
		timer.current = window.setTimeout( step, 800 );
		return () => {
			cancelled = true;
			if ( timer.current ) {
				window.clearTimeout( timer.current );
			}
		};
		// Restart polling only when a job starts or ends, not on every step.
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, [ job === null, canManage ] );

	const check = () => {
		setStarting( true );
		setCheckErr( null );
		api.vulnCheck( true )
			.then( ( r ) => {
				if ( r.job ) {
					setJob( r.job );
				} else {
					setToast( __( 'Check complete.', 'nsol-security-monitor' ) );
					refresh();
				}
			} )
			.catch( ( e: unknown ) => setCheckErr( errorMessage( e ) ) )
			.finally( () => setStarting( false ) );
	};

	const changed = ( msg: string ) => {
		setToast( msg );
		refresh();
	};

	if ( loading && ! data ) {
		return <LoadingState label={ __( 'Loading vulnerability data…', 'nsol-security-monitor' ) } />;
	}
	if ( error || ! data ) {
		return <ErrorState message={ error ?? '' } onRetry={ reload } />;
	}

	const c = data.counts;
	const fr = data.freshness;
	const failing = data.providers.filter( ( p ) => p.configured && p.last_error );
	const closed = data.inventory.filter( ( i ) => i.health.closed );
	const abandoned = data.inventory.filter( ( i ) => i.health.abandoned );

	return (
		<>
			<PageHeader
				title={ __( 'Vulnerabilities', 'nsol-security-monitor' ) }
				description={ __( 'Known vulnerabilities in the installed versions of WordPress, plugins and themes, plus software that is outdated, closed or no longer maintained.', 'nsol-security-monitor' ) }
				actions={
					<>
						<Button variant="ghost" onClick={ refresh } busy={ loading }>
							{ __( 'Refresh', 'nsol-security-monitor' ) }
						</Button>
						{ canManage && (
							<Button variant="primary" onClick={ check } busy={ starting || !! job } disabled={ !! job }>
								{ __( 'Check now', 'nsol-security-monitor' ) }
							</Button>
						) }
					</>
				}
			/>
			{ toast && <Toast message={ toast } onDone={ () => setToast( null ) } /> }
			{ checkErr && <Notice tone="danger" onDismiss={ () => setCheckErr( null ) }>{ checkErr }</Notice> }

			{ job && (
				<Notice tone="info">
					<span className="nsolsm-inline">
						<Spinner size="sm" /> { jobText( job ) }
					</span>
				</Notice>
			) }

			<p className="nsolsm-muted">
				{ fr.never
					? __( 'Vulnerability data has not been downloaded yet.', 'nsol-security-monitor' )
					: sprintf( /* translators: %s: relative time */ __( 'Vulnerability data updated %s', 'nsol-security-monitor' ), formatRelative( fr.updated ) ) }
				{ data.last_check > 0 && ` · ${ sprintf( /* translators: %s: relative time */ __( 'last checked %s', 'nsol-security-monitor' ), formatRelative( data.last_check ) ) }` }
				{ data.enabled && data.next_check > 0 && ` · ${ sprintf( /* translators: %s: date and time */ __( 'next scheduled check %s', 'nsol-security-monitor' ), dateOf( data.next_check ) ) }` }
				{ ! data.enabled && ` · ${ __( 'daily checks are off', 'nsol-security-monitor' ) }` }
				{ data.last_result?.notes.some( ( n ) => n.endsWith( ':recent' ) ) &&
					` · ${ __( 'sources contacted less than an hour earlier were not downloaded again', 'nsol-security-monitor' ) }` }
			</p>

			{ fr.stale && (
				<Notice tone="warning" title={ __( 'Vulnerability data is out of date', 'nsol-security-monitor' ) }>
					{ __( 'The data is more than 3 days old, so recently published vulnerabilities may be missing. Check that WP-Cron runs and that this server can reach the data sources.', 'nsol-security-monitor' ) }
				</Notice>
			) }
			{ failing.map( ( p ) => (
				<Notice key={ p.id } tone="danger" title={ sprintf( /* translators: %s: data source */ __( '%s could not be updated', 'nsol-security-monitor' ), p.label ) }>
					{ p.last_error }{ ' ' }
					{ p.last_success > 0
						? sprintf( /* translators: %s: relative time */ __( 'Results below use data from %s.', 'nsol-security-monitor' ), formatRelative( p.last_success ) )
						: __( 'No data from this source has been downloaded yet.', 'nsol-security-monitor' ) }
				</Notice>
			) ) }
			{ ! data.plugin_database && (
				<Notice tone="warning" title={ __( 'Plugin and theme vulnerabilities are not being checked', 'nsol-security-monitor' ) }>
					{ data.providers.some( ( p ) => p.covers === 'all' && p.configured )
						? __( 'A vulnerability database is configured, but no data has been downloaded from it yet (see Data sources below). Until then, only WordPress core security releases, available updates, and WordPress.org status are checked.', 'nsol-security-monitor' )
						: __( 'No vulnerability database for plugins and themes is configured. NSOL Security Monitor still checks WordPress core security releases, available updates, and plugins closed or not updated on WordPress.org. To check plugins and themes against known vulnerabilities, add your own free Wordfence Intelligence API key under Data sources below.', 'nsol-security-monitor' ) }
				</Notice>
			) }

			<Grid cols={ 4 }>
				<KpiCard label={ __( 'Critical', 'nsol-security-monitor' ) } value={ formatNumber( c.by_severity.critical ) } tone={ c.by_severity.critical > 0 ? 'danger' : 'neutral' } icon={ <AlertIcon /> } hint={ __( 'Open, CVSS 9.0 and above', 'nsol-security-monitor' ) } />
				<KpiCard label={ __( 'High', 'nsol-security-monitor' ) } value={ formatNumber( c.by_severity.high ) } tone={ c.by_severity.high > 0 ? 'danger' : 'neutral' } hint={ __( 'Open, CVSS 7.0 to 8.9', 'nsol-security-monitor' ) } />
				<KpiCard
					label={ __( 'Medium, low and not rated', 'nsol-security-monitor' ) }
					value={ formatNumber( c.by_severity.medium + c.by_severity.low + c.by_severity.unrated ) }
					tone={ c.by_severity.medium + c.by_severity.low + c.by_severity.unrated > 0 ? 'warning' : 'neutral' }
					hint={ c.unknown_version > 0 ? sprintf( /* translators: %d: number */ _n( '%d with a version that could not be compared', '%d with versions that could not be compared', c.unknown_version, 'nsol-security-monitor' ), c.unknown_version ) : __( 'Open', 'nsol-security-monitor' ) }
				/>
				<KpiCard
					label={ __( 'Updates available', 'nsol-security-monitor' ) }
					value={ formatNumber( data.health.updates ) }
					tone={ data.health.updates > 0 ? 'warning' : 'good' }
					hint={ sprintf(
						/* translators: 1: closed count, 2: not maintained count */
						__( '%1$d closed, %2$d not maintained', 'nsol-security-monitor' ),
						closed.length,
						abandoned.length
					) }
				/>
			</Grid>

			{ ( closed.length > 0 || abandoned.length > 0 ) && (
				<Card title={ __( 'Software that needs attention', 'nsol-security-monitor' ) } flush>
					<ul className="nsolsm-checks">
						{ closed.map( ( i ) => (
							<li key={ i.key } className="nsolsm-checks__item">
								<Badge tone={ i.health.security_closure ? 'danger' : 'warning' }>{ i.health.security_closure ? __( 'High', 'nsol-security-monitor' ) : __( 'Medium', 'nsol-security-monitor' ) }</Badge>
								<div>
									<div className="nsolsm-table__primary">{ sprintf( /* translators: %s: plugin name */ __( '%s was closed on WordPress.org', 'nsol-security-monitor' ), i.name ) }</div>
									<div className="nsolsm-table__secondary">
										{ i.health.security_closure
											? __( 'It was closed for a security issue and receives no updates through WordPress.org. Deactivate and replace it unless the developer has confirmed a fix.', 'nsol-security-monitor' )
											: __( 'It no longer receives updates through WordPress.org. Look for a maintained alternative.', 'nsol-security-monitor' ) }
										{ i.health.closed_reason && ` ${ sprintf( /* translators: %s: reason */ __( 'Reason given: %s.', 'nsol-security-monitor' ), i.health.closed_reason ) }` }
									</div>
								</div>
							</li>
						) ) }
						{ abandoned.map( ( i ) => (
							<li key={ i.key } className="nsolsm-checks__item">
								<Badge tone="info">{ __( 'Low', 'nsol-security-monitor' ) }</Badge>
								<div>
									<div className="nsolsm-table__primary">
										{ sprintf( /* translators: 1: name, 2: date */ __( '%1$s has not been updated since %2$s', 'nsol-security-monitor' ), i.name, dateOf( i.health.last_updated ) ) }
									</div>
									<div className="nsolsm-table__secondary">{ __( 'Software that is no longer maintained does not get security fixes. Consider a maintained alternative.', 'nsol-security-monitor' ) }</div>
								</div>
							</li>
						) ) }
					</ul>
				</Card>
			) }

			<FindingsCard overview={ data } canManage={ canManage } refreshKey={ refreshKey } onChanged={ changed } />
			<InventoryCard overview={ data } />
			<SourcesCard
				overview={ data }
				canManage={ canManage }
				busyJob={ !! job }
				onChanged={ ( msg ) => {
					setToast( msg );
					refresh();
				} }
			/>
			<p className="nsolsm-muted">
				{ __( 'Limitations: results are only as complete and current as the data sources and their last update. Software is matched by its folder name and version; plugins from outside WordPress.org can share a folder name with an unrelated plugin. Must-use plugins and drop-ins are not checked. No tool can find vulnerabilities that have not been published yet.', 'nsol-security-monitor' ) }
			</p>
		</>
	);
}
