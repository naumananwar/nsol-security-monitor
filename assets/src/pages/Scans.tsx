import { Fragment, useCallback, useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { api, errorMessage, type ScanInfo, type ScansOverview } from '../lib/api';
import { getConfig } from '../lib/config';
import { formatDateTime, formatNumber, formatRelative } from '../lib/format';
import { classificationLabel, scanTypeHelp, skipReasonLabel } from '../lib/scanner';
import {
	Badge,
	Button,
	Card,
	ConfirmDialog,
	EmptyState,
	ErrorState,
	LoadingState,
	Notice,
	PageHeader,
	ProgressBar,
	Toast,
} from '../components/ui';

const ACTIVE = [ 'queued', 'running', 'cancelling' ];
const PRIMARY_TYPES = [ 'quick', 'full' ];
const MORE_TYPES = [ 'core', 'plugins', 'themes', 'uploads', 'custom', 'targeted' ];

function statusBadge( s: ScanInfo ) {
	switch ( s.status ) {
		case 'completed':
			return <Badge tone="good" dot>{ __( 'Completed', 'nsol-security-monitor' ) }</Badge>;
		case 'failed':
			return <Badge tone="danger" dot>{ __( 'Failed', 'nsol-security-monitor' ) }</Badge>;
		case 'cancelled':
			return <Badge tone="neutral" dot>{ __( 'Cancelled', 'nsol-security-monitor' ) }</Badge>;
		case 'cancelling':
			return <Badge tone="warning" dot>{ __( 'Cancelling', 'nsol-security-monitor' ) }</Badge>;
		case 'queued':
			return <Badge tone="info" dot>{ __( 'Queued', 'nsol-security-monitor' ) }</Badge>;
		default:
			return <Badge tone="accent" dot>{ __( 'Running', 'nsol-security-monitor' ) }</Badge>;
	}
}

function phaseLabel( s: ScanInfo ): string {
	if ( s.status === 'cancelling' ) {
		return __( 'Stopping after the current file…', 'nsol-security-monitor' );
	}
	switch ( s.phase ) {
		case 'prepare':
			return __( 'Verifying signatures and loading WordPress checksums…', 'nsol-security-monitor' );
		case 'discover':
			/* translators: %s: number of files */
			return sprintf( __( 'Finding files to inspect… %s queued so far', 'nsol-security-monitor' ), formatNumber( s.discovered ) );
		case 'analyze':
			return sprintf(
				/* translators: 1: files done, 2: total files */
				__( 'Inspecting files: %1$s of %2$s', 'nsol-security-monitor' ),
				formatNumber( s.files_scanned + s.files_skipped ),
				formatNumber( s.files_total )
			);
		case 'walk':
			/* translators: %s: number of files */
			return sprintf( __( 'Comparing files with the integrity baseline: %s checked', 'nsol-security-monitor' ), formatNumber( s.files_scanned ) );
		case 'deletions':
			return __( 'Looking for deleted files…', 'nsol-security-monitor' );
		case 'finalize':
			return __( 'Wrapping up…', 'nsol-security-monitor' );
		default:
			return s.phase;
	}
}

function duration( s: ScanInfo ): string {
	if ( ! s.started_at || ! s.finished_at ) {
		return '-';
	}
	const sec = Math.max( 0, Math.round( ( new Date( s.finished_at ).getTime() - new Date( s.started_at ).getTime() ) / 1000 ) );
	if ( sec < 60 ) {
		/* translators: %d: seconds */
		return sprintf( __( '%ds', 'nsol-security-monitor' ), sec );
	}
	/* translators: 1: minutes, 2: seconds */
	return sprintf( __( '%1$dm %2$ds', 'nsol-security-monitor' ), Math.floor( sec / 60 ), sec % 60 );
}

/** Explains what a finished scan did and did not cover. */
function ScanReport( props: { scan: ScanInfo } ) {
	const { scan } = props;
	const st = scan.stats;
	const reasons = Object.entries( st.skipped?.reasons ?? {} );
	const newBy = Object.entries( st.results?.new_by_class ?? {} );
	return (
		<div className="nsolsm-report">
			<dl className="nsolsm-report__grid">
				<div>
					<dt>{ __( 'Files inspected', 'nsol-security-monitor' ) }</dt>
					<dd>{ formatNumber( scan.files_scanned ) }</dd>
				</div>
				<div>
					<dt>{ __( 'Not inspected', 'nsol-security-monitor' ) }</dt>
					<dd>{ formatNumber( scan.files_skipped ) }</dd>
				</div>
				<div>
					<dt>{ __( 'Open findings', 'nsol-security-monitor' ) }</dt>
					<dd>{ formatNumber( scan.findings_count ) }</dd>
				</div>
				<div>
					<dt>{ __( 'Resolved by this scan', 'nsol-security-monitor' ) }</dt>
					<dd>{ formatNumber( st.resolved ?? 0 ) }</dd>
				</div>
				<div>
					<dt>{ __( 'WordPress core', 'nsol-security-monitor' ) }</dt>
					<dd>
						{ st.core?.status === 'verified' &&
							/* translators: %s: WordPress version */
							sprintf( __( 'Verified against official %s checksums', 'nsol-security-monitor' ), st.core.version ?? '' ) }
						{ st.core?.status === 'unavailable' && __( 'Not verified: official checksums could not be downloaded', 'nsol-security-monitor' ) }
						{ ( ! st.core || st.core.status === 'not_checked' ) && __( 'Not part of this scan type', 'nsol-security-monitor' ) }
					</dd>
				</div>
				<div>
					<dt>{ __( 'Signatures', 'nsol-security-monitor' ) }</dt>
					<dd>
						{ st.signatures
							? /* translators: 1: count, 2: version */ sprintf( __( '%1$d rules, version %2$s', 'nsol-security-monitor' ), st.signatures.count, st.signatures.version )
							: '-' }
					</dd>
				</div>
			</dl>
			{ newBy.length > 0 && (
				<p className="nsolsm-report__line">
					<strong>{ __( 'New or reopened:', 'nsol-security-monitor' ) }</strong>{ ' ' }
					{ newBy.map( ( [ c, n ] ) => `${ classificationLabel( c as never ) }: ${ n }` ).join( ' · ' ) }
				</p>
			) }
			{ st.quick_cutoff && (
				<p className="nsolsm-report__line nsolsm-muted">
					{ sprintf(
						/* translators: %s: date */
						__( 'Plugin and theme files were included if changed since %s. Modification times can be faked by malware; run a full scan regularly.', 'nsol-security-monitor' ),
						formatDateTime( st.quick_cutoff )
					) }
				</p>
			) }
			{ reasons.length > 0 && (
				<div className="nsolsm-report__line">
					<strong>{ __( 'Files not inspected', 'nsol-security-monitor' ) }</strong>
					<ul className="nsolsm-report__list">
						{ reasons.map( ( [ r, n ] ) => (
							<li key={ r }>
								{ skipReasonLabel( r ) }: { formatNumber( n ) }
							</li>
						) ) }
					</ul>
					{ ( st.skipped?.sample ?? [] ).length > 0 && (
						<details>
							<summary>{ __( 'Show files', 'nsol-security-monitor' ) }</summary>
							<ul className="nsolsm-report__paths nsolsm-mono">
								{ st.skipped?.sample.map( ( s ) => (
									<li key={ s.path }>
										{ s.path } <span className="nsolsm-muted">({ skipReasonLabel( s.note ) })</span>
									</li>
								) ) }
							</ul>
						</details>
					) }
				</div>
			) }
			{ ( st.unreadable ?? [] ).length > 0 && (
				<p className="nsolsm-report__line">
					<strong>{ __( 'Folders PHP could not open:', 'nsol-security-monitor' ) }</strong>{ ' ' }
					<span className="nsolsm-mono">{ st.unreadable?.join( ', ' ) }</span>
				</p>
			) }
			{ st.signatures?.disabled && Object.keys( st.signatures.disabled ).length > 0 && (
				<p className="nsolsm-report__line nsolsm-muted">
					{ sprintf(
						/* translators: %s: rule ids */
						__( 'Rules switched off during this scan after hitting regular-expression limits: %s', 'nsol-security-monitor' ),
						Object.keys( st.signatures.disabled ).join( ', ' )
					) }
				</p>
			) }
		</div>
	);
}

export function Scans() {
	const config = getConfig();
	const canManage = config.caps.manage;
	const [ overview, setOverview ] = useState< ScansOverview | null >( null );
	const [ error, setError ] = useState< string | null >( null );
	const [ active, setActive ] = useState< ScanInfo | null >( null );
	const [ starting, setStarting ] = useState< string | null >( null );
	const [ actionError, setActionError ] = useState< string | null >( null );
	const [ confirmCancel, setConfirmCancel ] = useState( false );
	const [ cancelling, setCancelling ] = useState( false );
	const [ pathsFor, setPathsFor ] = useState< 'custom' | 'targeted' | null >( null );
	const [ pathsText, setPathsText ] = useState( '' );
	const [ expanded, setExpanded ] = useState< number | null >( null );
	const [ toast, setToast ] = useState< string | null >( null );
	const polling = useRef( false );

	const loadOverview = useCallback( () => {
		api.scans()
			.then( ( o ) => {
				setOverview( o );
				setActive( o.active );
				setError( null );
			} )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) );
	}, [] );

	useEffect( () => {
		loadOverview();
	}, [ loadOverview ] );

	// While a scan runs and this screen is open, drive it forward. Background
	// processing continues without the screen; this only makes it faster.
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
					setActive( s );
					if ( ! ACTIVE.includes( s.status ) ) {
						loadOverview();
						if ( s.status === 'completed' ) {
							setToast(
								s.findings_count > 0
									? /* translators: %d: count */ sprintf( __( 'Scan complete: %d open findings.', 'nsol-security-monitor' ), s.findings_count )
									: __( 'Scan complete. No open findings.', 'nsol-security-monitor' )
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
	}, [ active?.id, active?.status, canManage, loadOverview ] ); // eslint-disable-line react-hooks/exhaustive-deps

	const start = ( type: string, paths: string[] = [] ) => {
		setStarting( type );
		setActionError( null );
		api.startScan( type, paths )
			.then( ( s ) => {
				setActive( s );
				setPathsFor( null );
				setPathsText( '' );
			} )
			.catch( ( e: unknown ) => setActionError( errorMessage( e ) ) )
			.finally( () => setStarting( null ) );
	};

	const cancel = () => {
		if ( ! active ) {
			return;
		}
		setCancelling( true );
		api.cancelScan( active.id )
			.then( setActive )
			.catch( ( e: unknown ) => setActionError( errorMessage( e ) ) )
			.finally( () => {
				setCancelling( false );
				setConfirmCancel( false );
			} );
	};

	if ( ! overview && ! error ) {
		return <LoadingState label={ __( 'Loading scans…', 'nsol-security-monitor' ) } />;
	}
	if ( error || ! overview ) {
		return <ErrorState message={ error ?? '' } onRetry={ loadOverview } />;
	}

	const running = !! active && ACTIVE.includes( active.status );
	const lastFinished = overview.history.find( ( h ) => ! ACTIVE.includes( h.status ) );

	return (
		<>
			<PageHeader
				title={ __( 'Malware scans', 'nsol-security-monitor' ) }
				description={ __( 'Scans read files and compare them with signatures of known malware, suspicious-code heuristics and the official WordPress checksums. Files are never changed by a scan.', 'nsol-security-monitor' ) }
				actions={
					config.routes.findings && (
						<Button href={ config.routes.findings.url } variant="ghost">
							{ __( 'View findings', 'nsol-security-monitor' ) }
						</Button>
					)
				}
			/>

			{ ! overview.signatures.valid && (
				<Notice tone="danger" title={ __( 'Signature database failed verification', 'nsol-security-monitor' ) }>
					{ sprintf(
						/* translators: %s: error code */
						__( 'The bundled signature database did not pass its cryptographic check (%s), so scans cannot run. Reinstall the plugin to restore it.', 'nsol-security-monitor' ),
						overview.signatures.error ?? ''
					) }
				</Notice>
			) }
			{ actionError && (
				<Notice tone="danger" onDismiss={ () => setActionError( null ) }>
					{ actionError }
				</Notice>
			) }

			{ running && active && (
				<Card
					title={ sprintf(
						/* translators: %s: scan type */
						__( '%s in progress', 'nsol-security-monitor' ),
						active.type_label
					) }
					subtitle={ phaseLabel( active ) }
					actions={
						canManage && active.status !== 'cancelling' ? (
							<Button variant="ghost" onClick={ () => setConfirmCancel( true ) }>
								{ __( 'Cancel scan', 'nsol-security-monitor' ) }
							</Button>
						) : undefined
					}
				>
					{ active.percent !== null ? (
						<ProgressBar value={ active.percent } label={ __( 'Progress', 'nsol-security-monitor' ) } />
					) : (
						<div className="nsolsm-progress nsolsm-progress--indeterminate">
							<div className="nsolsm-progress__track">
								<div className="nsolsm-progress__fill nsolsm-progress__fill--accent" />
							</div>
						</div>
					) }
					<p className="nsolsm-muted nsolsm-scan-note">
						{ __( 'You can leave this page; the scan continues in the background.', 'nsol-security-monitor' ) }
						{ active.stalled &&
							' ' +
								__( 'Background processing seems slow on this server (WP-Cron or loopback requests may be blocked). Keeping this page open advances the scan.', 'nsol-security-monitor' ) }
					</p>
				</Card>
			) }

			{ canManage && (
				<Card title={ __( 'Start a scan', 'nsol-security-monitor' ) } subtitle={ running ? __( 'One scan runs at a time.', 'nsol-security-monitor' ) : undefined }>
					<div className="nsolsm-scan-types">
						{ [ ...PRIMARY_TYPES, ...MORE_TYPES ].map( ( type ) => (
							<div key={ type } className={ `nsolsm-scan-type${ PRIMARY_TYPES.includes( type ) ? ' nsolsm-scan-type--primary' : '' }` }>
								<div>
									<div className="nsolsm-scan-type__title">{ overview.types[ type ] }</div>
									<div className="nsolsm-scan-type__help">{ scanTypeHelp( type ) }</div>
								</div>
								<Button
									variant={ type === 'quick' ? 'primary' : 'secondary' }
									size="sm"
									disabled={ running || ! overview.signatures.valid || ( !! starting && starting !== type ) }
									busy={ starting === type }
									onClick={ () => ( type === 'custom' || type === 'targeted' ? setPathsFor( type ) : start( type ) ) }
								>
									{ __( 'Start', 'nsol-security-monitor' ) }
								</Button>
							</div>
						) ) }
					</div>
					{ pathsFor && (
						<form
							className="nsolsm-paths-form"
							onSubmit={ ( e ) => {
								e.preventDefault();
								start( pathsFor, pathsText.split( '\n' ).map( ( p ) => p.trim() ).filter( Boolean ) );
							} }
						>
							<label className="nsolsm-field">
								<span className="nsolsm-field__label">
									{ pathsFor === 'custom'
										? __( 'Folders to scan, one per line, relative to the WordPress folder', 'nsol-security-monitor' )
										: __( 'Files to scan, one per line, relative to the WordPress folder', 'nsol-security-monitor' ) }
								</span>
								<textarea
									className="nsolsm-input nsolsm-textarea"
									rows={ 4 }
									value={ pathsText }
									placeholder={ pathsFor === 'custom' ? 'wp-content/mu-plugins' : 'wp-config.php' }
									onChange={ ( e ) => setPathsText( e.target.value ) }
								/>
							</label>
							<div className="nsolsm-paths-form__actions">
								<Button variant="ghost" onClick={ () => setPathsFor( null ) }>
									{ __( 'Cancel', 'nsol-security-monitor' ) }
								</Button>
								<Button type="submit" variant="primary" busy={ starting === pathsFor } disabled={ ! pathsText.trim() }>
									{ __( 'Start scan', 'nsol-security-monitor' ) }
								</Button>
							</div>
						</form>
					) }
					<p className="nsolsm-muted nsolsm-scan-note">
						{ overview.schedule.frequency === 'off'
							? __( 'Scheduled scans are off. Turn them on under Settings > Malware scanner.', 'nsol-security-monitor' )
							: sprintf(
									/* translators: 1: daily/weekly, 2: date */
									__( 'Scheduled scans: %1$s. Next run: %2$s.', 'nsol-security-monitor' ),
									overview.schedule.frequency === 'weekly' ? __( 'weekly', 'nsol-security-monitor' ) : __( 'daily', 'nsol-security-monitor' ),
									overview.schedule.next ? formatDateTime( overview.schedule.next ) : __( 'not scheduled yet', 'nsol-security-monitor' )
							  ) }
						{ ' ' }
						{ sprintf(
							/* translators: 1: number of rules, 2: version */
							__( 'Signature database: %1$d rules, version %2$s (verified).', 'nsol-security-monitor' ),
							overview.signatures.count,
							overview.signatures.version
						) }
					</p>
				</Card>
			) }

			{ lastFinished && ! running && (
				<Card
					title={ sprintf(
						/* translators: 1: scan type, 2: relative time */
						__( 'Last scan: %1$s, %2$s', 'nsol-security-monitor' ),
						lastFinished.type_label,
						formatRelative( lastFinished.finished_at ?? '' )
					) }
					actions={ statusBadge( lastFinished ) }
				>
					{ lastFinished.status === 'failed' && <Notice tone="danger">{ lastFinished.error }</Notice> }
					{ lastFinished.status === 'cancelled' && (
						<Notice tone="warning">{ __( 'This scan was cancelled before it finished. Findings it recorded are kept, but nothing was marked as resolved.', 'nsol-security-monitor' ) }</Notice>
					) }
					<ScanReport scan={ lastFinished } />
				</Card>
			) }

			<Card title={ __( 'Scan history', 'nsol-security-monitor' ) } flush>
				{ overview.history.length === 0 ? (
					<EmptyState title={ __( 'No scans yet', 'nsol-security-monitor' ) } description={ __( 'Start with a quick scan. It usually takes under a minute.', 'nsol-security-monitor' ) } />
				) : (
					<table className="nsolsm-table nsolsm-table--interactive">
						<thead>
							<tr>
								<th>{ __( 'Started', 'nsol-security-monitor' ) }</th>
								<th>{ __( 'Type', 'nsol-security-monitor' ) }</th>
								<th>{ __( 'Status', 'nsol-security-monitor' ) }</th>
								<th>{ __( 'Files', 'nsol-security-monitor' ) }</th>
								<th>{ __( 'Findings', 'nsol-security-monitor' ) }</th>
								<th>{ __( 'Duration', 'nsol-security-monitor' ) }</th>
								<th>{ __( 'Started by', 'nsol-security-monitor' ) }</th>
							</tr>
						</thead>
						<tbody>
							{ overview.history.map( ( s ) => (
								<Fragment key={ s.id }>
									<tr
										className={ expanded === s.id ? 'is-expanded' : '' }
										onClick={ () => setExpanded( expanded === s.id ? null : s.id ) }
										tabIndex={ 0 }
										aria-expanded={ expanded === s.id }
										onKeyDown={ ( ev ) => {
											if ( ev.key === 'Enter' || ev.key === ' ' ) {
												ev.preventDefault();
												setExpanded( expanded === s.id ? null : s.id );
											}
										} }
									>
										<td className="nsolsm-nowrap" title={ s.created_at ? formatDateTime( s.created_at ) : '' }>
											{ formatRelative( s.created_at ?? '' ) }
										</td>
										<td>
											<div className="nsolsm-table__primary">{ s.type_label }</div>
											{ s.options.paths && s.options.paths.length > 0 && <div className="nsolsm-table__secondary nsolsm-mono">{ s.options.paths.join( ', ' ) }</div> }
										</td>
										<td>{ statusBadge( s ) }</td>
										<td className="nsolsm-nowrap">
											{ formatNumber( s.files_scanned ) }
											{ s.files_skipped > 0 && <span className="nsolsm-muted"> (+{ formatNumber( s.files_skipped ) } { __( 'not inspected', 'nsol-security-monitor' ) })</span> }
										</td>
										<td>{ s.findings_count > 0 ? <Badge tone="warning">{ formatNumber( s.findings_count ) }</Badge> : <span className="nsolsm-muted">0</span> }</td>
										<td className="nsolsm-nowrap">{ duration( s ) }</td>
										<td>{ s.triggered_by === 'scheduled' ? __( 'Schedule', 'nsol-security-monitor' ) : s.triggered_by === 'cli' ? 'WP-CLI' : s.user_name || '-' }</td>
									</tr>
									{ expanded === s.id && (
										<tr className="nsolsm-table__detail">
											<td colSpan={ 7 }>
												{ s.status === 'failed' && <Notice tone="danger">{ s.error }</Notice> }
												{ ACTIVE.includes( s.status ) ? <p>{ phaseLabel( s ) }</p> : <ScanReport scan={ s } /> }
											</td>
										</tr>
									) }
								</Fragment>
							) ) }
						</tbody>
					</table>
				) }
			</Card>

			<Notice tone="info" title={ __( 'What scans can and cannot do', 'nsol-security-monitor' ) }>
				{ __(
					'Signature matching finds known malware; heuristics flag code that looks like malware but can be wrong in both directions; core verification proves whether WordPress files are original. Malware stored only in the database, on other sites on the same server, or in brand-new forms may not be detected. A clean result is not a guarantee.',
					'nsol-security-monitor'
				) }
			</Notice>

			{ confirmCancel && (
				<ConfirmDialog
					title={ __( 'Cancel this scan?', 'nsol-security-monitor' ) }
					confirmLabel={ __( 'Cancel scan', 'nsol-security-monitor' ) }
					busy={ cancelling }
					onConfirm={ cancel }
					onCancel={ () => setConfirmCancel( false ) }
				>
					{ __( 'Findings recorded so far are kept. Nothing will be marked as resolved because the scan did not finish.', 'nsol-security-monitor' ) }
				</ConfirmDialog>
			) }
			{ toast && <Toast message={ toast } onDone={ () => setToast( null ) } /> }
		</>
	);
}
