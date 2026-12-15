import { Fragment, useCallback, useEffect, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import {
	api,
	errorMessage,
	type ChangeDetail,
	type ChangeRow,
	type ChangesPage,
	type CompareResult,
	type DiffLine,
	type IntegrityJob,
	type IntegrityOverview,
} from '../lib/api';
import { getConfig } from '../lib/config';
import { formatDateTime, formatNumber, formatRelative } from '../lib/format';
import { findingSeverityLabel, findingSeverityTone } from '../lib/scanner';
import {
	AREAS,
	areaLabel,
	changeStatusLabel,
	changeStatusTone,
	changeTypeLabel,
	changeTypeTone,
	formatBytes,
	noteLabel,
	referenceLabel,
	scheduleLabel,
	shortHash,
	sizeDelta,
} from '../lib/integrity';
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

const ACTIVE = [ 'queued', 'running', 'cancelling' ];

interface Filters {
	status: string;
	risk: string;
	area: string;
	change_type: string;
	search: string;
	event_id: string;
}

const DEFAULTS: Filters = { status: 'unresolved', risk: '', area: '', change_type: '', search: '', event_id: '' };

function phaseText( job: IntegrityJob ): string {
	if ( job.status === 'cancelling' ) {
		return __( 'Stopping…', 'nsol-security-monitor' );
	}
	switch ( job.phase ) {
		case 'prepare':
			return __( 'Loading official checksums and installed versions…', 'nsol-security-monitor' );
		case 'walk':
			return sprintf(
				/* translators: %s: number of files */
				__( 'Comparing files with the baseline: %s checked', 'nsol-security-monitor' ),
				formatNumber( job.files_scanned )
			);
		case 'deletions':
			return __( 'Looking for deleted files…', 'nsol-security-monitor' );
		case 'finalize':
			return __( 'Wrapping up…', 'nsol-security-monitor' );
		default:
			return job.phase;
	}
}

/* ---------- Comparison view ---------- */

function DiffLines( props: { lines: DiffLine[]; oldStart?: number; newStart?: number } ) {
	let o = props.oldStart ?? 1;
	let n = props.newStart ?? 1;
	return (
		<tbody>
			{ props.lines.map( ( l, i ) => {
				const left = l.t === '+' ? '' : String( o++ );
				const right = l.t === '-' ? '' : String( n++ );
				const cls = l.t === '+' ? 'is-added' : l.t === '-' ? 'is-removed' : '';
				return (
					<tr key={ i } className={ cls }>
						<td className="nsolsm-diff__num">{ left }</td>
						<td className="nsolsm-diff__num">{ right }</td>
						<td className="nsolsm-diff__sign">{ l.t === ' ' ? '' : l.t }</td>
						<td className="nsolsm-diff__code">{ l.s }</td>
					</tr>
				);
			} ) }
		</tbody>
	);
}

export function CompareView( props: { result: CompareResult } ) {
	const r = props.result;
	const nothing = ! r.diff && ! r.lines;
	return (
		<div className="nsolsm-compare">
			<div className="nsolsm-compare__head">
				<span>
					<span className="nsolsm-diff__legend is-removed" /> { r.left?.label ?? __( 'No earlier version available', 'nsol-security-monitor' ) }
				</span>
				<span>
					<span className="nsolsm-diff__legend is-added" /> { r.right?.label ?? __( 'No current version (deleted)', 'nsol-security-monitor' ) }
				</span>
				{ r.diff && ! r.diff.too_different && (
					<span className="nsolsm-muted">
						{ sprintf(
							/* translators: 1: lines added, 2: lines removed */
							__( '%1$d lines added, %2$d removed', 'nsol-security-monitor' ),
							r.diff.added,
							r.diff.removed
						) }
					</span>
				) }
			</div>
			{ r.notes.map( ( n, i ) => (
				<p key={ i } className="nsolsm-muted nsolsm-compare__note">
					{ n }
				</p>
			) ) }
			{ r.redacted && (
				<Notice tone="info">
					{ __( 'Passwords, keys and similar values are replaced with [redacted:…] fingerprints. A changed fingerprint means the value changed.', 'nsol-security-monitor' ) }
				</Notice>
			) }
			{ r.diff && ! r.diff.too_different && r.diff.hunks.length === 0 && <p className="nsolsm-muted">{ __( 'The two versions have identical content.', 'nsol-security-monitor' ) }</p> }
			{ r.diff && ! r.diff.too_different && r.diff.hunks.length > 0 && (
				<div className="nsolsm-diff">
					{ r.diff.hunks.map( ( h, i ) => (
						<table key={ i } className="nsolsm-diff__hunk">
							<DiffLines lines={ h.lines } oldStart={ h.old_start } newStart={ h.new_start } />
						</table>
					) ) }
				</div>
			) }
			{ r.lines && (
				<div className="nsolsm-diff">
					<table className="nsolsm-diff__hunk">
						<DiffLines lines={ r.lines } />
					</table>
				</div>
			) }
			{ nothing && r.notes.length === 0 && <p className="nsolsm-muted">{ __( 'Nothing to show.', 'nsol-security-monitor' ) }</p> }
		</div>
	);
}

/* ---------- Change detail ---------- */

function ChangeDetailView( props: { id: number; canManage: boolean; onChanged: ( d: ChangeDetail ) => void } ) {
	const [ data, setData ] = useState< ChangeDetail | null >( null );
	const [ error, setError ] = useState< string | null >( null );
	const [ busy, setBusy ] = useState< string | null >( null );
	const [ confirmTrust, setConfirmTrust ] = useState( false );
	const [ compare, setCompare ] = useState< CompareResult | null >( null );
	const [ comparing, setComparing ] = useState( false );
	const [ compareError, setCompareError ] = useState< string | null >( null );

	useEffect( () => {
		api.change( props.id ).then( setData ).catch( ( e: unknown ) => setError( errorMessage( e ) ) );
	}, [ props.id ] );

	const setStatus = ( status: 'trusted' | 'investigating' | 'open' ) => {
		setBusy( status );
		api.setChangeStatus( props.id, status )
			.then( ( d ) => {
				setData( d );
				props.onChanged( d );
			} )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => {
				setBusy( null );
				setConfirmTrust( false );
			} );
	};

	const loadCompare = () => {
		setComparing( true );
		setCompareError( null );
		api.compareChange( props.id )
			.then( setCompare )
			.catch( ( e: unknown ) => setCompareError( errorMessage( e ) ) )
			.finally( () => setComparing( false ) );
	};

	if ( error ) {
		return <Notice tone="danger">{ error }</Notice>;
	}
	if ( ! data ) {
		return <LoadingState />;
	}
	const unresolved = data.status === 'open' || data.status === 'investigating';
	const note = noteLabel( data.note );
	return (
		<div className="nsolsm-finding">
			<div className="nsolsm-finding__main">
				<h4 className="nsolsm-finding__h">{ __( 'Why this risk level', 'nsol-security-monitor' ) }</h4>
				<ul className="nsolsm-reasons">
					{ data.reasons.map( ( r ) => (
						<li key={ r.code }>{ r.text }</li>
					) ) }
				</ul>
				{ data.event_label && (
					<p>
						<strong>{ __( 'Associated update:', 'nsol-security-monitor' ) }</strong> { data.event_label }
					</p>
				) }
				<h4 className="nsolsm-finding__h">{ __( 'Before and after', 'nsol-security-monitor' ) }</h4>
				<table className="nsolsm-table nsolsm-table--compact nsolsm-beforeafter">
					<thead>
						<tr>
							<th />
							<th>{ __( 'Baseline', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Detected', 'nsol-security-monitor' ) }</th>
						</tr>
					</thead>
					<tbody>
						<tr>
							<th>SHA-256</th>
							<td className="nsolsm-mono nsolsm-break">{ data.old_sha256 || '-' }</td>
							<td className="nsolsm-mono nsolsm-break">{ data.new_sha256 || '-' }</td>
						</tr>
						<tr>
							<th>{ __( 'Size', 'nsol-security-monitor' ) }</th>
							<td>{ formatBytes( data.old_size ) }</td>
							<td>
								{ formatBytes( data.new_size ) } <span className="nsolsm-muted">{ sizeDelta( data.old_size, data.new_size ) }</span>
							</td>
						</tr>
						<tr>
							<th>{ __( 'Permissions', 'nsol-security-monitor' ) }</th>
							<td className="nsolsm-mono">{ data.old_perms ?? '-' }</td>
							<td className="nsolsm-mono">{ data.new_perms ?? '-' }</td>
						</tr>
						<tr>
							<th>{ __( 'Modified', 'nsol-security-monitor' ) }</th>
							<td>{ data.old_mtime ? formatDateTime( data.old_mtime ) : '-' }</td>
							<td>{ data.new_mtime ? formatDateTime( data.new_mtime ) : '-' }</td>
						</tr>
					</tbody>
				</table>
				<p className="nsolsm-muted">
					{ __( 'Modification times are shown as reported by the file system; they can be faked, hashes cannot.', 'nsol-security-monitor' ) }
				</p>

				{ data.can_compare && data.change_type !== 'perms' && (
					<div className="nsolsm-compare-wrap">
						{ ! compare && (
							<Button size="sm" onClick={ loadCompare } busy={ comparing }>
								{ __( 'Compare versions', 'nsol-security-monitor' ) }
							</Button>
						) }
						{ compareError && <Notice tone="danger">{ compareError }</Notice> }
						{ compare && <CompareView result={ compare } /> }
					</div>
				) }
				{ ! data.can_compare && (
					<p className="nsolsm-muted">{ __( 'Only users who can manage NSOL Security Monitor can view file contents.', 'nsol-security-monitor' ) }</p>
				) }

				{ data.history.length > 1 && (
					<>
						<h4 className="nsolsm-finding__h">{ __( 'History of this file', 'nsol-security-monitor' ) }</h4>
						<ul className="nsolsm-history">
							{ data.history.map( ( h ) => (
								<li key={ h.id } className={ h.id === data.id ? 'is-current' : '' }>
									<span className="nsolsm-nowrap">{ formatDateTime( h.detected_at ) }</span> · { changeTypeLabel( h.change_type ) } ·{ ' ' }
									<Badge tone={ changeStatusTone( h.status ) }>{ changeStatusLabel( h.status ) }</Badge>
									{ h.event_label && <span className="nsolsm-muted"> · { h.event_label }</span> }
								</li>
							) ) }
						</ul>
					</>
				) }
			</div>
			<aside className="nsolsm-finding__side">
				<dl className="nsolsm-finding__facts">
					<dt>{ __( 'File', 'nsol-security-monitor' ) }</dt>
					<dd className="nsolsm-mono nsolsm-break">{ data.path }</dd>
					<dt>{ __( 'Belongs to', 'nsol-security-monitor' ) }</dt>
					<dd>
						{ areaLabel( data.area ) }
						{ data.source.includes( ':' ) && ` · ${ data.source.split( ':' )[ 1 ] }` }
						{ data.source_version && ` ${ data.source_version }` }
					</dd>
					<dt>{ __( 'Reference', 'nsol-security-monitor' ) }</dt>
					<dd>{ referenceLabel( data.reference, data.area ) }</dd>
					<dt>{ __( 'Detected', 'nsol-security-monitor' ) }</dt>
					<dd>{ formatDateTime( data.detected_at ) }</dd>
					<dt>{ __( 'File now', 'nsol-security-monitor' ) }</dt>
					<dd>
						{ data.change_type === 'deleted' && ( data.file.exists ? __( 'Exists again', 'nsol-security-monitor' ) : __( 'Still missing', 'nsol-security-monitor' ) ) }
						{ data.change_type !== 'deleted' && ! data.file.exists && __( 'No longer exists', 'nsol-security-monitor' ) }
						{ data.change_type !== 'deleted' && data.file.exists && ( data.file.same_as_detected ? __( 'Same as detected', 'nsol-security-monitor' ) : <Badge tone="warning">{ __( 'Changed again since detection', 'nsol-security-monitor' ) }</Badge> ) }
					</dd>
					{ data.baseline && (
						<>
							<dt>{ __( 'Changes recorded', 'nsol-security-monitor' ) }</dt>
							<dd>{ formatNumber( data.baseline.changes ) }</dd>
						</>
					) }
					<dt>{ __( 'Status', 'nsol-security-monitor' ) }</dt>
					<dd>
						{ changeStatusLabel( data.status ) }
						{ data.status_by && ` · ${ data.status_by }` }
						{ data.status_at && ` · ${ formatRelative( data.status_at ) }` }
						{ note && <div className="nsolsm-muted">{ note }</div> }
					</dd>
				</dl>
				{ props.canManage && unresolved && (
					<div className="nsolsm-finding__actions">
						<Button size="sm" variant="primary" onClick={ () => setConfirmTrust( true ) } busy={ busy === 'trusted' }>
							{ __( 'Trust this change', 'nsol-security-monitor' ) }
						</Button>
						{ data.status === 'open' ? (
							<Button size="sm" variant="ghost" onClick={ () => setStatus( 'investigating' ) } busy={ busy === 'investigating' }>
								{ __( 'Mark as investigating', 'nsol-security-monitor' ) }
							</Button>
						) : (
							<Button size="sm" variant="ghost" onClick={ () => setStatus( 'open' ) } busy={ busy === 'open' }>
								{ __( 'Back to needs review', 'nsol-security-monitor' ) }
							</Button>
						) }
					</div>
				) }
				{ unresolved && (
					<p className="nsolsm-muted nsolsm-finding__note">
						{ __( 'If the change is not legitimate, restore the file from a backup or the original package. The next check notices the restored file and closes this change as reverted.', 'nsol-security-monitor' ) }
					</p>
				) }
			</aside>
			{ confirmTrust && (
				<ConfirmDialog
					title={ __( 'Trust this change?', 'nsol-security-monitor' ) }
					confirmLabel={ __( 'Trust change', 'nsol-security-monitor' ) }
					busy={ busy === 'trusted' }
					onConfirm={ () => setStatus( 'trusted' ) }
					onCancel={ () => setConfirmTrust( false ) }
				>
					<p>
						{ data.change_type === 'deleted'
							? __( 'The file is removed from the baseline. If it reappears later, it is reported as a new file.', 'nsol-security-monitor' )
							: __( 'The detected version becomes the new baseline for this file. Future checks compare against it. Your name is recorded in the activity log.', 'nsol-security-monitor' ) }
					</p>
					{ ( data.risk === 'high' || data.risk === 'critical' ) && (
						<Notice tone="warning">{ __( 'This change is rated high-risk. Only trust it if you know who made it and why. Consider running a malware scan first.', 'nsol-security-monitor' ) }</Notice>
					) }
				</ConfirmDialog>
			) }
		</div>
	);
}

/* ---------- Last check report ---------- */

function CheckReport( props: { job: IntegrityJob } ) {
	const st = props.job.stats;
	const checksums = Object.entries( st.checksums ?? {} );
	const failed = checksums.filter( ( [ , v ] ) => v !== 'ok' );
	return (
		<div className="nsolsm-report">
			<dl className="nsolsm-report__grid">
				<div>
					<dt>{ __( 'Files checked', 'nsol-security-monitor' ) }</dt>
					<dd>{ formatNumber( st.files ?? 0 ) }</dd>
				</div>
				<div>
					<dt>{ __( 'Re-read (hashed)', 'nsol-security-monitor' ) }</dt>
					<dd>
						{ formatNumber( st.hashed ?? 0 ) }
						{ st.full && <span className="nsolsm-muted"> · { __( 'full check', 'nsol-security-monitor' ) }</span> }
					</dd>
				</div>
				{ st.mode === 'baseline' ? (
					<div>
						<dt>{ __( 'Baseline', 'nsol-security-monitor' ) }</dt>
						<dd>{ __( 'Recorded by this check', 'nsol-security-monitor' ) }</dd>
					</div>
				) : (
					<>
						<div>
							<dt>{ __( 'Changes to review', 'nsol-security-monitor' ) }</dt>
							<dd>{ formatNumber( st.unresolved ?? 0 ) }</dd>
						</div>
						<div>
							<dt>{ __( 'Verified and accepted', 'nsol-security-monitor' ) }</dt>
							<dd>{ formatNumber( st.trusted ?? 0 ) }</dd>
						</div>
					</>
				) }
				<div>
					<dt>{ __( 'WordPress core', 'nsol-security-monitor' ) }</dt>
					<dd>
						{ st.core?.status === 'verified'
							? /* translators: %s: version */ sprintf( __( 'Official %s checksums', 'nsol-security-monitor' ), st.core.version ?? '' )
							: __( 'Checksums unavailable; compared with the baseline only', 'nsol-security-monitor' ) }
					</dd>
				</div>
				<div>
					<dt>{ __( 'WordPress.org plugins', 'nsol-security-monitor' ) }</dt>
					<dd>
						{ st.wporg?.enabled === false
							? __( 'Checksum verification off', 'nsol-security-monitor' )
							: checksums.length === 0
							? sprintf(
									/* translators: %d: number of plugins */
									__( '%d recognised; no plugin file needed re-reading in this check', 'nsol-security-monitor' ),
									st.wporg?.plugins ?? 0
							  )
							: sprintf(
									/* translators: 1: plugins checked, 2: plugins */
									__( 'Re-read files of %1$d of %2$d compared with official checksums', 'nsol-security-monitor' ),
									checksums.length - failed.length,
									st.wporg?.plugins ?? 0
							  ) }
					</dd>
				</div>
			</dl>
			{ st.mode !== 'baseline' && (
				<p className="nsolsm-report__line">
					{ sprintf(
						/* translators: 1-4: counts */
						__( 'New: %1$d · Modified: %2$d · Deleted: %3$d · Permissions: %4$d · Reverted: %5$d', 'nsol-security-monitor' ),
						st.added ?? 0,
						st.modified ?? 0,
						st.deleted ?? 0,
						st.perms ?? 0,
						st.reverted ?? 0
					) }
				</p>
			) }
			{ ( st.ref_mismatches?.count ?? 0 ) > 0 && (
				<Notice tone="warning" title={ __( 'Files that differ from WordPress.org at baseline time', 'nsol-security-monitor' ) }>
					<p>
						{ __( 'These files were accepted into the baseline but do not match their official version. Run a malware scan and check them.', 'nsol-security-monitor' ) }
					</p>
					<ul className="nsolsm-mono">
						{ st.ref_mismatches?.sample.map( ( p ) => (
							<li key={ p }>{ p }</li>
						) ) }
					</ul>
				</Notice>
			) }
			{ ( ( st.skipped?.symlink ?? 0 ) > 0 || ( st.skipped?.unreadable ?? 0 ) > 0 || ( st.unreadable?.length ?? 0 ) > 0 || ( st.large ?? 0 ) > 0 ) && (
				<p className="nsolsm-report__line nsolsm-muted">
					{ sprintf(
						/* translators: 1: symlinks, 2: unreadable files, 3: unreadable folders, 4: large files */
						__( 'Not hashed: %1$d symbolic links (not followed), %2$d unreadable files, %3$d unreadable folders, %4$d files over 64 MB (tracked by size and time).', 'nsol-security-monitor' ),
						st.skipped?.symlink ?? 0,
						st.skipped?.unreadable ?? 0,
						st.unreadable?.length ?? 0,
						st.large ?? 0
					) }
				</p>
			) }
			{ failed.length > 0 && (
				<p className="nsolsm-report__line nsolsm-muted">
					{ __( 'Official checksums not available for:', 'nsol-security-monitor' ) } { failed.map( ( [ k ] ) => k ).join( ', ' ) }
				</p>
			) }
		</div>
	);
}

/* ---------- Page ---------- */

export function Integrity() {
	const config = getConfig();
	const canManage = config.caps.manage;
	const [ overview, setOverview ] = useState< IntegrityOverview | null >( null );
	const [ error, setError ] = useState< string | null >( null );
	const [ active, setActive ] = useState< IntegrityJob | null >( null );
	const [ starting, setStarting ] = useState< string | null >( null );
	const [ actionError, setActionError ] = useState< string | null >( null );
	const [ confirmBaseline, setConfirmBaseline ] = useState( false );
	const [ confirmCancel, setConfirmCancel ] = useState( false );
	const [ confirmEvent, setConfirmEvent ] = useState< { id: string; label: string; count: number } | null >( null );
	const [ confirmBulk, setConfirmBulk ] = useState( false );
	const [ filters, setFilters ] = useState< Filters >( DEFAULTS );
	const [ applied, setApplied ] = useState< Filters >( DEFAULTS );
	const [ page, setPage ] = useState< ChangesPage | null >( null );
	const [ items, setItems ] = useState< ChangeRow[] >( [] );
	const [ loading, setLoading ] = useState( true );
	const [ loadingMore, setLoadingMore ] = useState( false );
	const [ listError, setListError ] = useState< string | null >( null );
	const [ expanded, setExpanded ] = useState< number | null >( null );
	const [ selected, setSelected ] = useState< number[] >( [] );
	const [ bulkBusy, setBulkBusy ] = useState( false );
	const [ toast, setToast ] = useState< string | null >( null );
	const polling = useRef( false );

	const loadOverview = useCallback( () => {
		api.integrity()
			.then( ( o ) => {
				setOverview( o );
				setActive( o.active );
				setError( null );
			} )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) );
	}, [] );

	const loadChanges = useCallback( ( f: Filters ) => {
		setLoading( true );
		setListError( null );
		setSelected( [] );
		api.changes( { ...f, per_page: 50 } )
			.then( ( p ) => {
				setPage( p );
				setItems( p.items );
			} )
			.catch( ( e: unknown ) => setListError( errorMessage( e ) ) )
			.finally( () => setLoading( false ) );
	}, [] );

	useEffect( () => {
		loadOverview();
	}, [ loadOverview ] );

	useEffect( () => {
		loadChanges( applied );
	}, [ applied, loadChanges ] );

	// Drive a running check while the screen is open (it also continues in the background).
	useEffect( () => {
		if ( ! active || ! ACTIVE.includes( active.status ) ) {
			return;
		}
		let stopped = false;
		const step = () => {
			if ( stopped || polling.current ) {
				return;
			}
			polling.current = true;
			( canManage ? api.tickScan( active.id ) : api.scan( active.id ) )
				.then( ( s ) => {
					if ( stopped ) {
						return;
					}
					const job = s as unknown as IntegrityJob;
					setActive( job );
					if ( ! ACTIVE.includes( job.status ) ) {
						loadOverview();
						loadChanges( applied );
						if ( job.status === 'completed' ) {
							setToast(
								job.stats.mode === 'baseline'
									? __( 'Baseline recorded.', 'nsol-security-monitor' )
									: ( job.stats.unresolved ?? 0 ) > 0
									? /* translators: %d: count */ sprintf( _n( 'Check complete: %d change needs review.', 'Check complete: %d changes need review.', job.stats.unresolved ?? 0, 'nsol-security-monitor' ), job.stats.unresolved ?? 0 )
									: __( 'Check complete. No new changes need review.', 'nsol-security-monitor' )
							);
						}
					}
				} )
				.catch( () => undefined )
				.finally( () => {
					polling.current = false;
				} );
		};
		step();
		const timer = window.setInterval( step, 2500 );
		return () => {
			stopped = true;
			window.clearInterval( timer );
		};
	}, [ active?.id, active?.status, canManage ] ); // eslint-disable-line react-hooks/exhaustive-deps

	const start = ( mode: 'check' | 'full' | 'baseline' ) => {
		setStarting( mode );
		setActionError( null );
		api.startIntegrity( mode, mode === 'baseline' )
			.then( ( job ) => {
				setActive( job );
				setConfirmBaseline( false );
			} )
			.catch( ( e: unknown ) => setActionError( errorMessage( e ) ) )
			.finally( () => setStarting( null ) );
	};

	const cancel = () => {
		if ( ! active ) {
			return;
		}
		api.cancelScan( active.id )
			.then( ( s ) => setActive( s as unknown as IntegrityJob ) )
			.catch( ( e: unknown ) => setActionError( errorMessage( e ) ) )
			.finally( () => setConfirmCancel( false ) );
	};

	const bulk = ( status: 'trusted' | 'investigating', ids: number[], eventId = '' ) => {
		setBulkBusy( true );
		api.bulkChangeStatus( status, ids, eventId )
			.then( ( r ) => {
				setToast(
					/* translators: %d: count */
					sprintf( _n( '%d change updated.', '%d changes updated.', r.updated, 'nsol-security-monitor' ), r.updated )
				);
				loadOverview();
				loadChanges( applied );
			} )
			.catch( ( e: unknown ) => setActionError( errorMessage( e ) ) )
			.finally( () => {
				setBulkBusy( false );
				setConfirmEvent( null );
				setConfirmBulk( false );
			} );
	};

	const loadMore = () => {
		const last = items[ items.length - 1 ];
		if ( ! last ) {
			return;
		}
		setLoadingMore( true );
		api.changes( { ...applied, per_page: 50, before_id: last.id } )
			.then( ( p ) => {
				setItems( ( prev ) => [ ...prev, ...p.items ] );
				setPage( p );
			} )
			.catch( ( e: unknown ) => setListError( errorMessage( e ) ) )
			.finally( () => setLoadingMore( false ) );
	};

	if ( ! overview && ! error ) {
		return <LoadingState label={ __( 'Loading file integrity…', 'nsol-security-monitor' ) } />;
	}
	if ( error || ! overview ) {
		return <ErrorState message={ error ?? '' } onRetry={ loadOverview } />;
	}

	const running = !! active && ACTIVE.includes( active.status );
	const sum = overview.summary;
	const highRisk = ( sum.by_risk.high ?? 0 ) + ( sum.by_risk.critical ?? 0 );
	const noBaseline = overview.baseline.status !== 'ready';
	const set = ( key: keyof Filters ) => ( v: string ) => setFilters( ( prev ) => ( { ...prev, [ key ]: v } ) );
	const filtered = JSON.stringify( applied ) !== JSON.stringify( DEFAULTS );
	const selectable = items.filter( ( c ) => c.status === 'open' || c.status === 'investigating' );
	const allSelected = selectable.length > 0 && selectable.every( ( c ) => selected.includes( c.id ) );
	const eventFilterLabel = applied.event_id ? overview.by_event.find( ( e ) => e.event_id === applied.event_id )?.event_label ?? items[ 0 ]?.event_label : '';

	return (
		<>
			<PageHeader
				title={ __( 'File integrity', 'nsol-security-monitor' ) }
				description={ __( 'Every monitored file is compared with a recorded baseline. New, modified and deleted files and permission changes are reported with their risk; changes made by WordPress updates are recognised and, where WordPress.org publishes checksums, verified automatically.', 'nsol-security-monitor' ) }
				actions={
					config.routes.settings && canManage && (
						<Button href={ `${ config.routes.settings.url }#integrity` } variant="ghost">
							{ __( 'Monitoring settings', 'nsol-security-monitor' ) }
						</Button>
					)
				}
			/>

			{ actionError && (
				<Notice tone="danger" onDismiss={ () => setActionError( null ) }>
					{ actionError }
				</Notice>
			) }

			{ noBaseline && ! running && (
				<Notice tone="info" title={ overview.baseline.status === 'building' ? __( 'The baseline is not complete', 'nsol-security-monitor' ) : __( 'No baseline yet', 'nsol-security-monitor' ) }>
					<p>
						{ __( 'The first check records the current state of every monitored file. Changes are reported from then on. If you suspect the site is already compromised, clean it first (or run a malware scan), because the baseline accepts what is there now. WordPress core and WordPress.org plugins are still compared with their official checksums.', 'nsol-security-monitor' ) }
					</p>
					{ canManage && (
						<Button variant="primary" onClick={ () => start( 'baseline' ) } busy={ starting === 'baseline' } disabled={ !! overview.busy }>
							{ __( 'Record baseline now', 'nsol-security-monitor' ) }
						</Button>
					) }
				</Notice>
			) }

			{ overview.busy && ! running && (
				<Notice tone="info">{ __( 'A malware scan is running. Integrity checks can start when it has finished.', 'nsol-security-monitor' ) }</Notice>
			) }

			<Grid cols={ 4 }>
				<KpiCard
					label={ __( 'Changes to review', 'nsol-security-monitor' ) }
					value={ formatNumber( sum.total ) }
					tone={ sum.total > 0 ? 'warning' : 'good' }
					hint={
						/* translators: %d: count */
						sprintf( __( '%d high or critical', 'nsol-security-monitor' ), highRisk )
					}
				/>
				<KpiCard
					label={ __( 'Files monitored', 'nsol-security-monitor' ) }
					value={ formatNumber( overview.baseline.files ) }
					tone="neutral"
					hint={ overview.baseline.built_at ? sprintf( /* translators: %s: relative time */ __( 'Baseline from %s', 'nsol-security-monitor' ), formatRelative( overview.baseline.built_at ) ) : __( 'No baseline', 'nsol-security-monitor' ) }
				/>
				<KpiCard
					label={ __( 'Last check', 'nsol-security-monitor' ) }
					value={ overview.last?.finished_at ? formatRelative( overview.last.finished_at ) : '-' }
					tone={ overview.last ? 'neutral' : 'warning' }
					hint={ overview.last_full ? sprintf( /* translators: %s: relative time */ __( 'Last full re-read %s', 'nsol-security-monitor' ), formatRelative( overview.last_full ) ) : undefined }
				/>
				<KpiCard
					label={ __( 'Schedule', 'nsol-security-monitor' ) }
					value={ scheduleLabel( overview.schedule.frequency ) }
					tone={ overview.schedule.frequency === 'off' ? 'warning' : 'neutral' }
					hint={ overview.schedule.next ? sprintf( /* translators: %s: date */ __( 'Next: %s', 'nsol-security-monitor' ), formatDateTime( overview.schedule.next ) ) : undefined }
				/>
			</Grid>

			{ running && active && (
				<Card
					title={ active.stats?.mode === 'baseline' || ( active.phase === 'prepare' && noBaseline ) ? __( 'Recording baseline', 'nsol-security-monitor' ) : __( 'Integrity check in progress', 'nsol-security-monitor' ) }
					subtitle={ phaseText( active ) }
					actions={
						canManage && active.status !== 'cancelling' ? (
							<Button variant="ghost" onClick={ () => setConfirmCancel( true ) }>
								{ __( 'Cancel', 'nsol-security-monitor' ) }
							</Button>
						) : undefined
					}
				>
					<div className="nsolsm-progress nsolsm-progress--indeterminate">
						<div className="nsolsm-progress__track">
							<div className="nsolsm-progress__fill nsolsm-progress__fill--accent" />
						</div>
					</div>
					<p className="nsolsm-muted nsolsm-scan-note">{ __( 'You can leave this page; the check continues in the background.', 'nsol-security-monitor' ) }</p>
				</Card>
			) }

			{ canManage && ! noBaseline && (
				<Card title={ __( 'Run a check', 'nsol-security-monitor' ) }>
					<div className="nsolsm-integrity-actions">
						<div>
							<Button variant="primary" onClick={ () => start( 'check' ) } busy={ starting === 'check' } disabled={ running || !! overview.busy }>
								{ __( 'Check now', 'nsol-security-monitor' ) }
							</Button>
							<p className="nsolsm-muted">{ __( 'Re-reads only files whose size, timestamps or permissions changed. Takes seconds.', 'nsol-security-monitor' ) }</p>
						</div>
						<div>
							<Button onClick={ () => start( 'full' ) } busy={ starting === 'full' } disabled={ running || !! overview.busy }>
								{ __( 'Full check', 'nsol-security-monitor' ) }
							</Button>
							<p className="nsolsm-muted">{ __( 'Hashes every file again, which also catches changes with faked timestamps.', 'nsol-security-monitor' ) }</p>
						</div>
						<div>
							<Button variant="ghost" onClick={ () => setConfirmBaseline( true ) } disabled={ running || !! overview.busy }>
								{ __( 'Rebuild baseline', 'nsol-security-monitor' ) }
							</Button>
							<p className="nsolsm-muted">{ __( 'Accepts the current state of every file, for example after restoring a clean backup.', 'nsol-security-monitor' ) }</p>
						</div>
					</div>
				</Card>
			) }

			{ overview.by_event.length > 0 && (
				<Card title={ __( 'Changes made during updates', 'nsol-security-monitor' ) } subtitle={ __( 'These happened while a component without public checksums was updated or installed. Review them, then trust the update as a whole.', 'nsol-security-monitor' ) }>
					<ul className="nsolsm-event-list">
						{ overview.by_event.map( ( e ) => (
							<li key={ e.event_id }>
								<div>
									<div className="nsolsm-table__primary">{ e.event_label }</div>
									<div className="nsolsm-table__secondary">
										{ /* translators: %d: count */ sprintf( _n( '%d change', '%d changes', e.count, 'nsol-security-monitor' ), e.count ) }
									</div>
								</div>
								<div className="nsolsm-event-list__actions">
									<Button
										size="sm"
										variant="ghost"
										onClick={ () => {
											const f = { ...DEFAULTS, event_id: e.event_id };
											setFilters( f );
											setApplied( f );
										} }
									>
										{ __( 'Show', 'nsol-security-monitor' ) }
									</Button>
									{ canManage && (
										<Button size="sm" onClick={ () => setConfirmEvent( { id: e.event_id, label: e.event_label, count: e.count } ) }>
											{ __( 'Trust all', 'nsol-security-monitor' ) }
										</Button>
									) }
								</div>
							</li>
						) ) }
					</ul>
				</Card>
			) }

			<Card flush title={ __( 'File changes', 'nsol-security-monitor' ) }>
				<form
					onSubmit={ ( ev ) => {
						ev.preventDefault();
						setApplied( filters );
					} }
				>
					<FilterBar
						active={ filtered }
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
								{ value: 'unresolved', label: __( 'Needs review', 'nsol-security-monitor' ) },
								{ value: 'investigating', label: __( 'Investigating', 'nsol-security-monitor' ) },
								{ value: 'trusted', label: __( 'Trusted', 'nsol-security-monitor' ) },
								{ value: 'reverted', label: __( 'Reverted', 'nsol-security-monitor' ) },
								{ value: 'superseded', label: __( 'Changed again', 'nsol-security-monitor' ) },
								{ value: 'all', label: __( 'All', 'nsol-security-monitor' ) },
							] }
						/>
						<Select
							label={ __( 'Minimum risk', 'nsol-security-monitor' ) }
							value={ filters.risk }
							onChange={ set( 'risk' ) }
							options={ [ { value: '', label: __( 'Any', 'nsol-security-monitor' ) }, ...( [ 'low', 'medium', 'high', 'critical' ] as const ).map( ( r ) => ( { value: r, label: findingSeverityLabel( r ) } ) ) ] }
						/>
						<Select
							label={ __( 'Location', 'nsol-security-monitor' ) }
							value={ filters.area }
							onChange={ set( 'area' ) }
							options={ [ { value: '', label: __( 'Everywhere', 'nsol-security-monitor' ) }, ...AREAS.map( ( a ) => ( { value: a, label: areaLabel( a ) } ) ) ] }
						/>
						<Select
							label={ __( 'Change', 'nsol-security-monitor' ) }
							value={ filters.change_type }
							onChange={ set( 'change_type' ) }
							options={ [ { value: '', label: __( 'Any', 'nsol-security-monitor' ) }, ...( [ 'added', 'modified', 'deleted', 'perms' ] as const ).map( ( t ) => ( { value: t, label: changeTypeLabel( t ) } ) ) ] }
						/>
						<TextInput label={ __( 'Search', 'nsol-security-monitor' ) } value={ filters.search } onChange={ set( 'search' ) } placeholder={ __( 'Path', 'nsol-security-monitor' ) } />
						<div className="nsolsm-control nsolsm-control--button">
							<Button type="submit" variant="primary">
								{ __( 'Apply', 'nsol-security-monitor' ) }
							</Button>
						</div>
					</FilterBar>
				</form>

				{ applied.event_id && (
					<div className="nsolsm-filter-chip">
						{ __( 'Showing changes from:', 'nsol-security-monitor' ) } <strong>{ eventFilterLabel }</strong>{ ' ' }
						<Button
							size="sm"
							variant="ghost"
							onClick={ () => {
								const f = { ...applied, event_id: '' };
								setFilters( f );
								setApplied( f );
							} }
						>
							{ __( 'Show all', 'nsol-security-monitor' ) }
						</Button>
					</div>
				) }

				{ canManage && selected.length > 0 && (
					<div className="nsolsm-bulkbar">
						<span>
							{ /* translators: %d: count */ sprintf( _n( '%d selected', '%d selected', selected.length, 'nsol-security-monitor' ), selected.length ) }
						</span>
						<Button size="sm" variant="primary" onClick={ () => setConfirmBulk( true ) } busy={ bulkBusy }>
							{ __( 'Trust selected', 'nsol-security-monitor' ) }
						</Button>
						<Button size="sm" variant="ghost" onClick={ () => bulk( 'investigating', selected ) } busy={ bulkBusy }>
							{ __( 'Mark as investigating', 'nsol-security-monitor' ) }
						</Button>
						<Button size="sm" variant="ghost" onClick={ () => setSelected( [] ) }>
							{ __( 'Clear selection', 'nsol-security-monitor' ) }
						</Button>
					</div>
				) }

				{ loading && <LoadingState /> }
				{ ! loading && listError && <ErrorState message={ listError } onRetry={ () => loadChanges( applied ) } /> }
				{ ! loading && ! listError && items.length === 0 && (
					<EmptyState
						title={ filtered ? __( 'No changes match these filters', 'nsol-security-monitor' ) : noBaseline ? __( 'Nothing to compare yet', 'nsol-security-monitor' ) : __( 'No changes need review', 'nsol-security-monitor' ) }
						description={
							filtered
								? __( 'Try another status or clear the filters.', 'nsol-security-monitor' )
								: noBaseline
								? __( 'Record a baseline first.', 'nsol-security-monitor' )
								: __( 'Every monitored file matches its baseline or an accepted change. Verified update changes are listed under the "Trusted" status.', 'nsol-security-monitor' )
						}
					/>
				) }
				{ ! loading && ! listError && items.length > 0 && (
					<>
						<table className="nsolsm-table nsolsm-table--interactive">
							<thead>
								<tr>
									{ canManage && (
										<th className="nsolsm-table__check">
											<input
												type="checkbox"
												aria-label={ __( 'Select all changes that need review', 'nsol-security-monitor' ) }
												checked={ allSelected }
												disabled={ selectable.length === 0 }
												onChange={ () => setSelected( allSelected ? [] : selectable.map( ( c ) => c.id ) ) }
											/>
										</th>
									) }
									<th>{ __( 'Risk', 'nsol-security-monitor' ) }</th>
									<th>{ __( 'File', 'nsol-security-monitor' ) }</th>
									<th>{ __( 'Change', 'nsol-security-monitor' ) }</th>
									<th>{ __( 'Update', 'nsol-security-monitor' ) }</th>
									<th>{ __( 'Status', 'nsol-security-monitor' ) }</th>
									<th>{ __( 'Detected', 'nsol-security-monitor' ) }</th>
								</tr>
							</thead>
							<tbody>
								{ items.map( ( c ) => {
									const isOpen = c.status === 'open' || c.status === 'investigating';
									const toggle = () => setExpanded( expanded === c.id ? null : c.id );
									return (
										<Fragment key={ c.id }>
											<tr
												className={ expanded === c.id ? 'is-expanded' : '' }
												onClick={ toggle }
												tabIndex={ 0 }
												aria-expanded={ expanded === c.id }
												onKeyDown={ ( ev ) => {
													if ( ev.key === 'Enter' || ev.key === ' ' ) {
														ev.preventDefault();
														toggle();
													}
												} }
											>
												{ canManage && (
													<td className="nsolsm-table__check" onClick={ ( ev ) => ev.stopPropagation() }>
														{ isOpen && (
															<input
																type="checkbox"
																aria-label={ __( 'Select change', 'nsol-security-monitor' ) }
																checked={ selected.includes( c.id ) }
																onChange={ () => setSelected( ( prev ) => ( prev.includes( c.id ) ? prev.filter( ( x ) => x !== c.id ) : [ ...prev, c.id ] ) ) }
															/>
														) }
													</td>
												) }
												<td>
													<Badge tone={ findingSeverityTone( c.risk ) } dot>
														{ findingSeverityLabel( c.risk ) }
													</Badge>
												</td>
												<td>
													<div className="nsolsm-table__primary nsolsm-mono nsolsm-break">{ c.path }</div>
													<div className="nsolsm-table__secondary">
														{ areaLabel( c.area ) }
														{ c.source.includes( ':' ) && ` · ${ c.source.split( ':' )[ 1 ] }` }
														{ c.source_version && ` ${ c.source_version }` }
													</div>
												</td>
												<td>
													<Badge tone={ changeTypeTone( c.change_type ) }>{ changeTypeLabel( c.change_type ) }</Badge>
													{ c.change_type === 'modified' && <div className="nsolsm-table__secondary">{ sizeDelta( c.old_size, c.new_size ) }</div> }
													{ c.change_type === 'perms' && (
														<div className="nsolsm-table__secondary nsolsm-mono">
															{ c.old_perms } → { c.new_perms }
														</div>
													) }
												</td>
												<td className="nsolsm-table__secondary">{ c.event_label || '-' }</td>
												<td>
													<Badge tone={ changeStatusTone( c.status ) }>{ changeStatusLabel( c.status ) }</Badge>
													{ c.auto && c.status === 'trusted' && <div className="nsolsm-table__secondary">{ __( 'verified automatically', 'nsol-security-monitor' ) }</div> }
												</td>
												<td className="nsolsm-nowrap" title={ formatDateTime( c.detected_at ) }>
													{ formatRelative( c.detected_at ) }
												</td>
											</tr>
											{ expanded === c.id && (
												<tr className="nsolsm-table__detail">
													<td colSpan={ canManage ? 7 : 6 }>
														<ChangeDetailView
															id={ c.id }
															canManage={ canManage }
															onChanged={ ( d ) => {
																setItems( ( prev ) => prev.map( ( x ) => ( x.id === d.id ? { ...x, status: d.status, status_by: d.status_by } : x ) ) );
																setToast( changeStatusLabel( d.status ) );
																loadOverview();
															} }
														/>
													</td>
												</tr>
											) }
										</Fragment>
									);
								} ) }
							</tbody>
						</table>
						{ page?.has_more && (
							<div className="nsolsm-loadmore">
								<Button onClick={ loadMore } busy={ loadingMore }>
									{ __( 'Load more', 'nsol-security-monitor' ) }
								</Button>
							</div>
						) }
					</>
				) }
			</Card>

			<Grid cols={ 2 }>
				<Card title={ __( 'Last check', 'nsol-security-monitor' ) }>
					{ overview.last ? (
						<>
							<p className="nsolsm-muted">
								{ formatDateTime( overview.last.finished_at ?? '' ) } · { overview.last.triggered_by }
								{ overview.last.user_name && ` · ${ overview.last.user_name }` }
							</p>
							<CheckReport job={ overview.last } />
						</>
					) : (
						<p className="nsolsm-muted">{ __( 'No check has completed yet.', 'nsol-security-monitor' ) }</p>
					) }
				</Card>
				<Card title={ __( 'Repeatedly changed files', 'nsol-security-monitor' ) } subtitle={ __( 'Files with several changes in the last 30 days. Frequent changes to code files deserve a closer look; caches and generated files are better excluded.', 'nsol-security-monitor' ) }>
					{ overview.hotspots.length === 0 ? (
						<p className="nsolsm-muted">{ __( 'None.', 'nsol-security-monitor' ) }</p>
					) : (
						<table className="nsolsm-table nsolsm-table--compact">
							<tbody>
								{ overview.hotspots.map( ( h ) => (
									<tr key={ h.path }>
										<td className="nsolsm-mono nsolsm-break">{ h.path }</td>
										<td className="nsolsm-nowrap">
											{ /* translators: %d: count */ sprintf( _n( '%d change', '%d changes', h.changes, 'nsol-security-monitor' ), h.changes ) }
										</td>
									</tr>
								) ) }
							</tbody>
						</table>
					) }
					{ overview.events.length > 0 && (
						<>
							<h4 className="nsolsm-finding__h">{ __( 'Recent updates and installs', 'nsol-security-monitor' ) }</h4>
							<ul className="nsolsm-history">
								{ overview.events.map( ( e ) => (
									<li key={ e.id }>
										<span className="nsolsm-nowrap">{ formatRelative( e.time ) }</span> · { e.label }
									</li>
								) ) }
							</ul>
						</>
					) }
				</Card>
			</Grid>

			{ confirmBaseline && (
				<ConfirmDialog
					title={ __( 'Rebuild the baseline?', 'nsol-security-monitor' ) }
					confirmLabel={ __( 'Rebuild baseline', 'nsol-security-monitor' ) }
					busy={ starting === 'baseline' }
					onConfirm={ () => start( 'baseline' ) }
					onCancel={ () => setConfirmBaseline( false ) }
				>
					<p>{ __( 'The current state of every monitored file becomes the new baseline, and all changes that need review are closed as trusted.', 'nsol-security-monitor' ) }</p>
					{ sum.total > 0 && (
						<Notice tone="warning">
							{ sprintf(
								/* translators: %d: count */
								_n( '%d change has not been reviewed. Rebuilding accepts it without review.', '%d changes have not been reviewed. Rebuilding accepts them without review.', sum.total, 'nsol-security-monitor' ),
								sum.total
							) }
						</Notice>
					) }
				</ConfirmDialog>
			) }
			{ confirmCancel && (
				<ConfirmDialog title={ __( 'Cancel the check?', 'nsol-security-monitor' ) } confirmLabel={ __( 'Cancel check', 'nsol-security-monitor' ) } onConfirm={ cancel } onCancel={ () => setConfirmCancel( false ) }>
					<p>{ __( 'Changes found so far are kept. Deleted files are only detected by a check that finishes.', 'nsol-security-monitor' ) }</p>
				</ConfirmDialog>
			) }
			{ confirmEvent && (
				<ConfirmDialog
					title={ __( 'Trust all changes from this update?', 'nsol-security-monitor' ) }
					confirmLabel={ __( 'Trust all', 'nsol-security-monitor' ) }
					busy={ bulkBusy }
					onConfirm={ () => bulk( 'trusted', [], confirmEvent.id ) }
					onCancel={ () => setConfirmEvent( null ) }
				>
					<p>
						<strong>{ confirmEvent.label }</strong>
					</p>
					<p>
						{ sprintf(
							/* translators: %d: count */
							_n( '%d change becomes part of the baseline.', '%d changes become part of the baseline.', confirmEvent.count, 'nsol-security-monitor' ),
							confirmEvent.count
						) }{ ' ' }
						{ __( 'Do this if you started this update yourself and trust its source.', 'nsol-security-monitor' ) }
					</p>
				</ConfirmDialog>
			) }
			{ confirmBulk && (
				<ConfirmDialog
					title={ __( 'Trust the selected changes?', 'nsol-security-monitor' ) }
					confirmLabel={ __( 'Trust selected', 'nsol-security-monitor' ) }
					busy={ bulkBusy }
					onConfirm={ () => bulk( 'trusted', selected ) }
					onCancel={ () => setConfirmBulk( false ) }
				>
					<p>
						{ sprintf(
							/* translators: %d: count */
							_n( '%d change becomes part of the baseline.', '%d changes become part of the baseline.', selected.length, 'nsol-security-monitor' ),
							selected.length
						) }
					</p>
					{ items.some( ( c ) => selected.includes( c.id ) && ( c.risk === 'high' || c.risk === 'critical' ) ) && (
						<Notice tone="warning">{ __( 'The selection includes high-risk changes.', 'nsol-security-monitor' ) }</Notice>
					) }
				</ConfirmDialog>
			) }
			{ toast && <Toast message={ toast } onDone={ () => setToast( null ) } /> }
		</>
	);
}
