import { Fragment, useCallback, useEffect, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { api, errorMessage, type Classification, type EvidenceItem, type FindingDetail, type FindingRow, type FindingSummary } from '../lib/api';
import { getConfig } from '../lib/config';
import { QuarantineDialog } from '../components/quarantine';
import { formatDateTime, formatNumber, formatRelative } from '../lib/format';
import {
	classificationHelp,
	classificationLabel,
	classificationTone,
	findingSeverityLabel,
	findingSeverityTone,
	statusLabel,
} from '../lib/scanner';
import {
	Badge,
	Button,
	Card,
	ConfirmDialog,
	EmptyState,
	ErrorState,
	FilterBar,
	Grid,
	KpiCard,
	LoadingState,
	Notice,
	PageHeader,
	Select,
	TextInput,
	Toast,
} from '../components/ui';

interface Filters {
	status: string;
	severity: string;
	classification: string;
	search: string;
}

const DEFAULTS: Filters = { status: 'open', severity: '', classification: '', search: '' };
const CLASSIFICATIONS: Classification[] = [ 'known_malware', 'suspicious_strong', 'suspicious_weak', 'integrity_mismatch', 'unknown_file' ];

function initialFilters(): Filters {
	const params = new URLSearchParams( window.location.search );
	const f = { ...DEFAULTS };
	const cls = params.get( 'classification' );
	if ( cls && ( CLASSIFICATIONS as string[] ).includes( cls ) ) {
		f.classification = cls;
	}
	return f;
}

function Evidence( props: { items: EvidenceItem[] } ) {
	const score = props.items.find( ( e ) => e.type === 'score' );
	const rest = props.items.filter( ( e ) => e.type !== 'score' );
	return (
		<div className="nsolsm-evidence">
			{ score && (
				<p className="nsolsm-muted">
					{ sprintf(
						/* translators: %d: score */
						__( 'Heuristic score: %d (40+ is reported, 70+ with several indicators is "highly suspicious").', 'nsol-security-monitor' ),
						score.score ?? 0
					) }
				</p>
			) }
			{ rest.map( ( e, i ) => (
				<div key={ i } className="nsolsm-evidence__item">
					<div className="nsolsm-evidence__head">
						{ e.type === 'heuristic' && <strong>{ e.label }</strong> }
						{ e.type === 'signature' && <strong>{ __( 'Signature match', 'nsol-security-monitor' ) }</strong> }
						{ e.type === 'checksum' && <strong>{ __( 'Checksum comparison', 'nsol-security-monitor' ) }</strong> }
						{ e.type === 'location' && <strong>{ __( 'File location / name', 'nsol-security-monitor' ) }</strong> }
						{ !! e.line && (
							<span className="nsolsm-muted">
								{ ' · ' }
								{ /* translators: %d: line number */ sprintf( __( 'line %d', 'nsol-security-monitor' ), e.line ) }
							</span>
						) }
						{ e.type === 'heuristic' && !! e.weight && <span className="nsolsm-muted"> · { sprintf( /* translators: %d: weight */ __( 'weight %d', 'nsol-security-monitor' ), e.weight ) }</span> }
					</div>
					{ e.excerpt && <pre className="nsolsm-code">{ e.excerpt }</pre> }
					{ e.type === 'checksum' && e.detail === 'md5' && (
						<div className="nsolsm-mono nsolsm-evidence__hashes">
							<div>
								{ __( 'Expected', 'nsol-security-monitor' ) }: { e.expected }
							</div>
							<div>
								{ __( 'Actual', 'nsol-security-monitor' ) }: { e.actual || __( '(unreadable)', 'nsol-security-monitor' ) }
							</div>
						</div>
					) }
					{ e.type === 'signature' && e.detail && (
						<p className="nsolsm-muted">
							{ __( 'Known false positives:', 'nsol-security-monitor' ) } { e.detail }
						</p>
					) }
				</div>
			) ) }
		</div>
	);
}

function Detail( props: { id: number; canManage: boolean; canQuarantine: boolean; onChanged: ( f: FindingDetail ) => void; onMessage: ( m: string ) => void } ) {
	const [ data, setData ] = useState< FindingDetail | null >( null );
	const [ error, setError ] = useState< string | null >( null );
	const [ busy, setBusy ] = useState< string | null >( null );
	const [ confirm, setConfirm ] = useState< 'ignored' | 'false_positive' | 'exclude' | null >( null );
	const [ quarantining, setQuarantining ] = useState( false );

	const reload = () => {
		api.finding( props.id )
			.then( ( d ) => {
				setData( d );
				props.onChanged( d );
			} )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) );
	};

	const exclude = () => {
		setBusy( 'exclude' );
		api.excludeFinding( props.id )
			.then( ( r ) => {
				reload();
				props.onMessage( r.message );
			} )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => {
				setBusy( null );
				setConfirm( null );
			} );
	};

	useEffect( () => {
		api.finding( props.id ).then( setData ).catch( ( e: unknown ) => setError( errorMessage( e ) ) );
	}, [ props.id ] );

	const change = ( status: 'open' | 'ignored' | 'false_positive' ) => {
		setBusy( status );
		api.setFindingStatus( props.id, status )
			.then( ( d ) => {
				setData( d );
				props.onChanged( d );
			} )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => {
				setBusy( null );
				setConfirm( null );
			} );
	};

	if ( error ) {
		return <Notice tone="danger">{ error }</Notice>;
	}
	if ( ! data ) {
		return <LoadingState />;
	}
	return (
		<div className="nsolsm-finding">
			<div className="nsolsm-finding__main">
				<p className="nsolsm-finding__desc">{ data.description }</p>
				<h4 className="nsolsm-finding__h">{ __( 'Recommended action', 'nsol-security-monitor' ) }</h4>
				<p>{ data.recommendation }</p>
				<h4 className="nsolsm-finding__h">{ __( 'Evidence', 'nsol-security-monitor' ) }</h4>
				<Evidence items={ data.evidence } />
			</div>
			<aside className="nsolsm-finding__side">
				<dl className="nsolsm-finding__facts">
					<dt>{ __( 'File', 'nsol-security-monitor' ) }</dt>
					<dd className="nsolsm-mono">{ data.path }</dd>
					<dt>{ __( 'Rule', 'nsol-security-monitor' ) }</dt>
					<dd className="nsolsm-mono">{ data.rule_id }</dd>
					<dt>{ __( 'Confidence', 'nsol-security-monitor' ) }</dt>
					<dd>{ data.confidence }%</dd>
					<dt>{ __( 'First seen', 'nsol-security-monitor' ) }</dt>
					<dd>{ formatDateTime( data.first_seen ) }</dd>
					<dt>{ __( 'Last seen', 'nsol-security-monitor' ) }</dt>
					<dd>{ formatDateTime( data.last_seen ) }</dd>
					<dt>{ __( 'File now', 'nsol-security-monitor' ) }</dt>
					<dd>
						{ ! data.file.exists && __( 'No longer exists', 'nsol-security-monitor' ) }
						{ data.file.exists && data.file.changed && <Badge tone="warning">{ __( 'Changed since detection', 'nsol-security-monitor' ) }</Badge> }
						{ data.file.exists && ! data.file.changed && __( 'Unchanged since detection', 'nsol-security-monitor' ) }
					</dd>
					{ data.file.sha256 && (
						<>
							<dt>SHA-256</dt>
							<dd className="nsolsm-mono nsolsm-break">{ data.file.sha256 }</dd>
						</>
					) }
					{ data.status !== 'open' && (
						<>
							<dt>{ __( 'Status', 'nsol-security-monitor' ) }</dt>
							<dd>
								{ statusLabel( data.status ) }
								{ data.status_changed_by && ` · ${ data.status_changed_by }` }
								{ data.status_changed_at && ` · ${ formatRelative( data.status_changed_at ) }` }
							</dd>
						</>
					) }
				</dl>
				{ ( props.canManage || props.canQuarantine ) && (
					<div className="nsolsm-finding__actions">
						{ props.canQuarantine && ( data.status === 'open' || data.status === 'ignored' || data.status === 'false_positive' ) && (
							<Button size="sm" variant={ data.classification === 'known_malware' ? 'danger' : 'secondary' } onClick={ () => setQuarantining( true ) }>
								{ data.file.exists ? __( 'Quarantine…', 'nsol-security-monitor' ) : __( 'How to restore…', 'nsol-security-monitor' ) }
							</Button>
						) }
						{ data.status === 'quarantined' && (
							<Button size="sm" href="admin.php?page=nsolsm-quarantine">
								{ __( 'View in quarantine', 'nsol-security-monitor' ) }
							</Button>
						) }
						{ props.canManage && data.status === 'open' && (
							<>
								<Button size="sm" onClick={ () => setConfirm( 'false_positive' ) } busy={ busy === 'false_positive' }>
									{ __( 'Mark as false positive', 'nsol-security-monitor' ) }
								</Button>
								<Button size="sm" variant="ghost" onClick={ () => setConfirm( 'ignored' ) } busy={ busy === 'ignored' }>
									{ __( 'Ignore', 'nsol-security-monitor' ) }
								</Button>
							</>
						) }
						{ props.canManage && ( data.status === 'ignored' || data.status === 'false_positive' ) && (
							<Button size="sm" onClick={ () => change( 'open' ) } busy={ busy === 'open' }>
								{ __( 'Reopen', 'nsol-security-monitor' ) }
							</Button>
						) }
						{ props.canManage && data.file.exists && data.status !== 'quarantined' && data.status !== 'resolved' && (
							<Button size="sm" variant="ghost" onClick={ () => setConfirm( 'exclude' ) } busy={ busy === 'exclude' }>
								{ __( 'Exclude from scans', 'nsol-security-monitor' ) }
							</Button>
						) }
					</div>
				) }
				<p className="nsolsm-muted nsolsm-finding__note">
					{ __( 'Quarantine moves the file into encrypted storage, where it cannot run, and keeps it so it can be restored. Malware often changes several files: scan again afterwards.', 'nsol-security-monitor' ) }
				</p>
			</aside>
			{ quarantining && (
				<QuarantineDialog
					target={ { finding_id: data.id } }
					onCancel={ () => setQuarantining( false ) }
					onDone={ ( r ) => {
						setQuarantining( false );
						reload();
						props.onMessage( r.message );
					} }
				/>
			) }
			{ confirm === 'exclude' && (
				<ConfirmDialog
					title={ __( 'Exclude this file from scans?', 'nsol-security-monitor' ) }
					confirmLabel={ __( 'Exclude from scans', 'nsol-security-monitor' ) }
					busy={ busy === 'exclude' }
					onConfirm={ exclude }
					onCancel={ () => setConfirm( null ) }
				>
					<p>
						{ __( 'The file is added to the scan exclusion list (Settings > Malware scanner) and will not be scanned at all, even if it changes. Prefer "Mark as false positive" unless the file changes constantly. You can remove it from the list at any time.', 'nsol-security-monitor' ) }
					</p>
					<p className="nsolsm-mono nsolsm-break">{ data.path }</p>
				</ConfirmDialog>
			) }
			{ ( confirm === 'ignored' || confirm === 'false_positive' ) && (
				<ConfirmDialog
					title={ confirm === 'false_positive' ? __( 'Mark as false positive?', 'nsol-security-monitor' ) : __( 'Ignore this finding?', 'nsol-security-monitor' ) }
					confirmLabel={ confirm === 'false_positive' ? __( 'Mark as false positive', 'nsol-security-monitor' ) : __( 'Ignore', 'nsol-security-monitor' ) }
					busy={ !! busy }
					onConfirm={ () => change( confirm ) }
					onCancel={ () => setConfirm( null ) }
				>
					<p>
						{ __( 'Future scans will not report this file for this rule while the file stays exactly as it is now. If the file changes in any way, the finding reopens automatically.', 'nsol-security-monitor' ) }
					</p>
					{ ( data.classification === 'known_malware' || data.classification === 'suspicious_strong' ) && (
						<Notice tone="warning">{ __( 'This finding is rated high-risk. Only dismiss it if you know where the file comes from and what it does.', 'nsol-security-monitor' ) }</Notice>
					) }
				</ConfirmDialog>
			) }
		</div>
	);
}

export function Findings() {
	const config = getConfig();
	const [ filters, setFilters ] = useState< Filters >( initialFilters );
	const [ applied, setApplied ] = useState< Filters >( initialFilters );
	const [ items, setItems ] = useState< FindingRow[] >( [] );
	const [ summary, setSummary ] = useState< FindingSummary | null >( null );
	const [ hasMore, setHasMore ] = useState( false );
	const [ loading, setLoading ] = useState( true );
	const [ loadingMore, setLoadingMore ] = useState( false );
	const [ error, setError ] = useState< string | null >( null );
	const [ expanded, setExpanded ] = useState< number | null >( null );
	const [ toast, setToast ] = useState< string | null >( null );

	const load = useCallback( ( f: Filters ) => {
		setLoading( true );
		setError( null );
		api.findings( { ...f, per_page: 50 } )
			.then( ( page ) => {
				setItems( page.items );
				setSummary( page.summary );
				setHasMore( page.has_more );
			} )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => setLoading( false ) );
	}, [] );

	useEffect( () => {
		load( applied );
	}, [ applied, load ] );

	const loadMore = () => {
		const last = items[ items.length - 1 ];
		if ( ! last ) {
			return;
		}
		setLoadingMore( true );
		api.findings( { ...applied, per_page: 50, before_id: last.id } )
			.then( ( page ) => {
				setItems( ( prev ) => [ ...prev, ...page.items ] );
				setHasMore( page.has_more );
			} )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => setLoadingMore( false ) );
	};

	const set = ( key: keyof Filters ) => ( v: string ) => setFilters( ( prev ) => ( { ...prev, [ key ]: v } ) );
	const active = JSON.stringify( applied ) !== JSON.stringify( DEFAULTS );
	const by = summary?.by_classification;

	return (
		<>
			<PageHeader
				title={ __( 'Findings', 'nsol-security-monitor' ) }
				description={ __( 'Problems reported by scans. Each finding shows why the file was flagged and how confident the scanner is. Nothing is labelled malware without a matching signature.', 'nsol-security-monitor' ) }
				actions={
					config.routes.scans && (
						<Button href={ config.routes.scans.url } variant="ghost">
							{ __( 'Go to scans', 'nsol-security-monitor' ) }
						</Button>
					)
				}
			/>

			{ summary && (
				<Grid cols={ 4 }>
					<KpiCard label={ __( 'Open findings', 'nsol-security-monitor' ) } value={ formatNumber( summary.total ) } tone={ summary.total > 0 ? 'warning' : 'good' } />
					<KpiCard
						label={ __( 'Known malware', 'nsol-security-monitor' ) }
						value={ formatNumber( by?.known_malware ?? 0 ) }
						tone={ ( by?.known_malware ?? 0 ) > 0 ? 'danger' : 'neutral' }
						hint={ __( 'Matched a known signature', 'nsol-security-monitor' ) }
					/>
					<KpiCard
						label={ __( 'Suspicious', 'nsol-security-monitor' ) }
						value={ formatNumber( ( by?.suspicious_strong ?? 0 ) + ( by?.suspicious_weak ?? 0 ) ) }
						tone={ ( by?.suspicious_strong ?? 0 ) > 0 ? 'danger' : ( by?.suspicious_weak ?? 0 ) > 0 ? 'warning' : 'neutral' }
						hint={
							/* translators: %d: count */
							sprintf( __( '%d highly suspicious', 'nsol-security-monitor' ), by?.suspicious_strong ?? 0 )
						}
					/>
					<KpiCard
						label={ __( 'Core and file integrity', 'nsol-security-monitor' ) }
						value={ formatNumber( ( by?.integrity_mismatch ?? 0 ) + ( by?.unknown_file ?? 0 ) ) }
						tone={ ( by?.integrity_mismatch ?? 0 ) + ( by?.unknown_file ?? 0 ) > 0 ? 'warning' : 'neutral' }
						hint={ __( 'Modified core files and unexpected files', 'nsol-security-monitor' ) }
					/>
				</Grid>
			) }

			<Card flush>
				<form
					onSubmit={ ( e ) => {
						e.preventDefault();
						setApplied( filters );
					} }
				>
					<FilterBar
						active={ active }
						onReset={ () => {
							setFilters( DEFAULTS );
							setApplied( DEFAULTS );
						} }
					>
						<Select
							label={ __( 'Status', 'nsol-security-monitor' ) }
							value={ filters.status }
							onChange={ set( 'status' ) }
							options={ [
								{ value: 'open', label: __( 'Open', 'nsol-security-monitor' ) },
								{ value: 'ignored', label: __( 'Ignored', 'nsol-security-monitor' ) },
								{ value: 'false_positive', label: __( 'False positive', 'nsol-security-monitor' ) },
								{ value: 'resolved', label: __( 'Resolved', 'nsol-security-monitor' ) },
								{ value: 'quarantined', label: __( 'Quarantined', 'nsol-security-monitor' ) },
								{ value: 'all', label: __( 'All', 'nsol-security-monitor' ) },
							] }
						/>
						<Select
							label={ __( 'Type', 'nsol-security-monitor' ) }
							value={ filters.classification }
							onChange={ set( 'classification' ) }
							options={ [ { value: '', label: __( 'All types', 'nsol-security-monitor' ) }, ...CLASSIFICATIONS.map( ( c ) => ( { value: c, label: classificationLabel( c ) } ) ) ] }
						/>
						<Select
							label={ __( 'Minimum severity', 'nsol-security-monitor' ) }
							value={ filters.severity }
							onChange={ set( 'severity' ) }
							options={ [
								{ value: '', label: __( 'Any', 'nsol-security-monitor' ) },
								...( [ 'low', 'medium', 'high', 'critical' ] as const ).map( ( s ) => ( { value: s, label: findingSeverityLabel( s ) } ) ),
							] }
						/>
						<TextInput label={ __( 'Search', 'nsol-security-monitor' ) } value={ filters.search } onChange={ set( 'search' ) } placeholder={ __( 'Path, title or rule', 'nsol-security-monitor' ) } />
						<div className="nsolsm-control nsolsm-control--button">
							<Button type="submit" variant="primary">
								{ __( 'Apply', 'nsol-security-monitor' ) }
							</Button>
						</div>
					</FilterBar>
				</form>

				{ loading && <LoadingState /> }
				{ ! loading && error && <ErrorState message={ error } onRetry={ () => load( applied ) } /> }
				{ ! loading && ! error && items.length === 0 && (
					<EmptyState
						title={ active ? __( 'No findings match these filters', 'nsol-security-monitor' ) : __( 'No open findings', 'nsol-security-monitor' ) }
						description={
							active
								? __( 'Try another status or clear the filters.', 'nsol-security-monitor' )
								: __( 'Scans have not reported any open problems. That means nothing known was found, not that the site is guaranteed clean.', 'nsol-security-monitor' )
						}
					/>
				) }
				{ ! loading && ! error && items.length > 0 && (
					<>
						<table className="nsolsm-table nsolsm-table--interactive">
							<thead>
								<tr>
									<th>{ __( 'Severity', 'nsol-security-monitor' ) }</th>
									<th>{ __( 'Finding', 'nsol-security-monitor' ) }</th>
									<th>{ __( 'Type', 'nsol-security-monitor' ) }</th>
									<th>{ __( 'Status', 'nsol-security-monitor' ) }</th>
									<th>{ __( 'Last seen', 'nsol-security-monitor' ) }</th>
								</tr>
							</thead>
							<tbody>
								{ items.map( ( f ) => (
									<Fragment key={ f.id }>
										<tr
											className={ expanded === f.id ? 'is-expanded' : '' }
											onClick={ () => setExpanded( expanded === f.id ? null : f.id ) }
											tabIndex={ 0 }
											aria-expanded={ expanded === f.id }
											onKeyDown={ ( ev ) => {
												if ( ev.key === 'Enter' || ev.key === ' ' ) {
													ev.preventDefault();
													setExpanded( expanded === f.id ? null : f.id );
												}
											} }
										>
											<td>
												<Badge tone={ findingSeverityTone( f.severity ) } dot>
													{ findingSeverityLabel( f.severity ) }
												</Badge>
											</td>
											<td>
												<div className="nsolsm-table__primary">{ f.title }</div>
												<div className="nsolsm-table__secondary nsolsm-mono">{ f.path }</div>
											</td>
											<td>
												<span title={ classificationHelp( f.classification ) }>
													<Badge tone={ classificationTone( f.classification ) }>{ classificationLabel( f.classification ) }</Badge>
												</span>
											</td>
											<td>{ statusLabel( f.status ) }</td>
											<td className="nsolsm-nowrap" title={ formatDateTime( f.last_seen ) }>
												{ formatRelative( f.last_seen ) }
											</td>
										</tr>
										{ expanded === f.id && (
											<tr className="nsolsm-table__detail">
												<td colSpan={ 5 }>
													<Detail
														id={ f.id }
														canManage={ config.caps.manage }
														canQuarantine={ config.caps.quarantine }
														onChanged={ ( d ) => {
															setItems( ( prev ) => prev.map( ( x ) => ( x.id === d.id ? { ...x, status: d.status } : x ) ) );
															setToast( statusLabel( d.status ) );
														} }
														onMessage={ ( m ) => setToast( m ) }
													/>
												</td>
											</tr>
										) }
									</Fragment>
								) ) }
							</tbody>
						</table>
						{ hasMore && (
							<div className="nsolsm-loadmore">
								<Button onClick={ loadMore } busy={ loadingMore }>
									{ __( 'Load more', 'nsol-security-monitor' ) }
								</Button>
							</div>
						) }
					</>
				) }
			</Card>
			{ toast && <Toast message={ toast } onDone={ () => setToast( null ) } /> }
		</>
	);
}
