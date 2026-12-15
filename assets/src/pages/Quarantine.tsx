import { Modal } from '@wordpress/components';
import { Fragment, useCallback, useEffect, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { api, errorMessage, type CompareResult, type QuarantineDetail, type QuarantineOverview, type QuarantineRecord, type QuarantineResult, type RecoveryRow } from '../lib/api';
import { getConfig } from '../lib/config';
import { formatDateTime, formatNumber, formatRelative } from '../lib/format';
import { classificationLabel } from '../lib/scanner';
import type { Classification } from '../lib/api';
import { formatBytes, QuarantineDialog } from '../components/quarantine';
import { CompareView } from './Integrity';
import { Badge, Button, Card, ConfirmDialog, EmptyState, ErrorState, Grid, KpiCard, LoadingState, Notice, PageHeader, ShieldIcon, Toast } from '../components/ui';

type Tab = 'quarantined' | 'restored' | 'deleted' | 'all';

function reasonLabel( r: string ): string {
	switch ( r ) {
		case 'auto':
			return __( 'Automatic (known malware)', 'nsol-security-monitor' );
		case 'replaced':
			return __( 'Replaced (kept before overwrite)', 'nsol-security-monitor' );
		default:
			return __( 'Manual', 'nsol-security-monitor' );
	}
}

function actionLabel( a: string ): string {
	const map: Record< string, string > = {
		quarantine: __( 'Quarantine', 'nsol-security-monitor' ),
		restore: __( 'Restore', 'nsol-security-monitor' ),
		rollback: __( 'Automatic rollback', 'nsol-security-monitor' ),
		official_copy: __( 'Official copy', 'nsol-security-monitor' ),
		delete: __( 'Permanent deletion', 'nsol-security-monitor' ),
		download: __( 'Download', 'nsol-security-monitor' ),
		verify: __( 'Verification', 'nsol-security-monitor' ),
		compare: __( 'Comparison viewed', 'nsol-security-monitor' ),
		recover: __( 'Interrupted operation repaired', 'nsol-security-monitor' ),
		reindex: __( 'Re-indexed', 'nsol-security-monitor' ),
	};
	return map[ a ] ?? a;
}

function resultTone( r: string ): 'good' | 'danger' | 'warning' | 'neutral' {
	return r === 'success' ? 'good' : r === 'failed' ? 'danger' : r === 'blocked' ? 'warning' : 'neutral';
}

function viaLabel( v: string ): string {
	const map: Record< string, string > = {
		admin: __( 'admin', 'nsol-security-monitor' ),
		cli: 'WP-CLI',
		cron: __( 'scheduled', 'nsol-security-monitor' ),
		emergency: __( 'emergency restore', 'nsol-security-monitor' ),
		system: __( 'system', 'nsol-security-monitor' ),
	};
	return map[ v ] ?? v;
}

function StatusBadge( props: { r: QuarantineRecord } ) {
	if ( props.r.status === 'restored' ) {
		return <Badge tone="info">{ __( 'Restored', 'nsol-security-monitor' ) }</Badge>;
	}
	if ( props.r.status === 'deleted' ) {
		return <Badge tone="neutral">{ __( 'Deleted', 'nsol-security-monitor' ) }</Badge>;
	}
	return <Badge tone="warning">{ __( 'In quarantine', 'nsol-security-monitor' ) }</Badge>;
}

function HistoryList( props: { rows: RecoveryRow[]; showPath?: boolean } ) {
	if ( props.rows.length === 0 ) {
		return <p className="nsolsm-muted">{ __( 'No recovery actions recorded yet.', 'nsol-security-monitor' ) }</p>;
	}
	return (
		<ul className="nsolsm-checks">
			{ props.rows.map( ( h ) => (
				<li key={ h.id } className="nsolsm-checks__item">
					<Badge tone={ resultTone( h.result ) }>{ h.result }</Badge>
					<div>
						<div>
							<strong>{ actionLabel( h.action ) }</strong> · { h.message }
						</div>
						<div className="nsolsm-table__secondary">
							{ formatDateTime( h.created_at ) }
							{ h.user && ` · ${ h.user }` }
							{ h.via && ` · ${ viaLabel( h.via ) }` }
							{ props.showPath && h.path && (
								<>
									{ ' · ' }
									<span className="nsolsm-mono">{ h.path }</span>
								</>
							) }
						</div>
					</div>
				</li>
			) ) }
		</ul>
	);
}

/* ---------- Restore dialog ---------- */

function RestoreDialog( props: { item: QuarantineDetail; onDone: ( r: QuarantineResult ) => void; onCancel: () => void } ) {
	const pre = props.item.restore;
	const [ confirmed, setConfirmed ] = useState< string[] >( [] );
	const [ fp, setFp ] = useState( false );
	const [ phrase, setPhrase ] = useState( '' );
	const [ busy, setBusy ] = useState( false );
	const [ error, setError ] = useState< string | null >( null );
	const malware = !! pre?.warnings.some( ( w ) => w.code === 'malware' );
	const required = pre ? pre.warnings.filter( ( w ) => w.confirm ).map( ( w ) => w.code ) : [];
	const ready = !! pre?.allowed && required.every( ( c ) => confirmed.includes( c ) ) && ( ! malware || phrase.trim() === 'RESTORE MALWARE' );
	const MALWARE_PHRASE = 'RESTORE MALWARE';

	const run = () => {
		setBusy( true );
		setError( null );
		api.quarantineRestore( props.item.id, confirmed, fp )
			.then( props.onDone )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => setBusy( false ) );
	};

	return (
		<Modal title={ __( 'Restore file', 'nsol-security-monitor' ) } onRequestClose={ props.onCancel } className="nsolsm-modal nsolsm-modal--wide">
			<div className="nsolsm-modal__body">
				<p className="nsolsm-mono nsolsm-break">{ props.item.path }</p>
				{ error && <Notice tone="danger">{ error }</Notice> }
				{ pre?.blockers.map( ( b ) => (
					<Notice key={ b.code } tone="danger">
						{ b.message }
					</Notice>
				) ) }
				{ pre?.allowed && (
					<>
						<p>
							{ pre.identical
								? __( 'The identical file is already back in place. Restoring only marks this record as restored.', 'nsol-security-monitor' )
								: __( 'Before writing, NSOL Security Monitor decrypts the quarantined copy, checks it against the original SHA-256 hash and writes it to a temporary file next to the destination, which is then moved into place. The original permissions and modification time are restored.', 'nsol-security-monitor' ) }
						</p>
						{ pre.conflict && (
							<Notice tone="warning" title={ __( 'File at the original location', 'nsol-security-monitor' ) }>
								{ formatBytes( pre.conflict.size ) }
								{ pre.conflict.modified && ` · ${ __( 'modified', 'nsol-security-monitor' ) } ${ formatDateTime( pre.conflict.modified ) }` }
								{ ' · SHA-256 ' }
								<span className="nsolsm-mono">{ pre.conflict.sha256.slice( 0, 16 ) }…</span>
							</Notice>
						) }
						{ pre.warnings.map( ( w ) => (
							<label key={ w.code } className="nsolsm-check nsolsm-check--warning">
								<input type="checkbox" checked={ confirmed.includes( w.code ) } onChange={ ( e ) => setConfirmed( ( c ) => ( e.target.checked ? [ ...c, w.code ] : c.filter( ( x ) => x !== w.code ) ) ) } />
								<span>{ w.message }</span>
							</label>
						) ) }
						{ malware && (
							<label className="nsolsm-field">
								<span className="nsolsm-field__label">
									{ __( 'Type the following to confirm:', 'nsol-security-monitor' ) } <code>{ MALWARE_PHRASE }</code>
								</span>
								<input className="nsolsm-input" value={ phrase } onChange={ ( e ) => setPhrase( e.target.value ) } autoComplete="off" />
							</label>
						) }
						{ props.item.finding_id > 0 && (
							<label className="nsolsm-check">
								<input type="checkbox" checked={ fp } onChange={ ( e ) => setFp( e.target.checked ) } />
								<span>{ __( 'Mark the finding as a false positive (future scans will not report this exact file again; if it changes, it is checked again).', 'nsol-security-monitor' ) }</span>
							</label>
						) }
					</>
				) }
			</div>
			<div className="nsolsm-modal__actions">
				<Button variant="ghost" onClick={ props.onCancel }>
					{ __( 'Cancel', 'nsol-security-monitor' ) }
				</Button>
				{ pre?.allowed && (
					<Button variant={ malware ? 'danger' : 'primary' } onClick={ run } busy={ busy } disabled={ ! ready }>
						{ __( 'Restore file', 'nsol-security-monitor' ) }
					</Button>
				) }
			</div>
		</Modal>
	);
}

/* ---------- Detail ---------- */

function Detail( props: { id: number; canAct: boolean; onChanged: ( message: string ) => void } ) {
	const [ item, setItem ] = useState< QuarantineDetail | null >( null );
	const [ error, setError ] = useState< string | null >( null );
	const [ dialog, setDialog ] = useState< 'restore' | 'delete' | 'download' | null >( null );
	const [ busy, setBusy ] = useState< string | null >( null );
	const [ compare, setCompare ] = useState< CompareResult | null >( null );
	const [ verifyMsg, setVerifyMsg ] = useState< { ok: boolean; message: string } | null >( null );

	const load = useCallback( () => {
		api.quarantineItem( props.id )
			.then( setItem )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) );
	}, [ props.id ] );
	useEffect( load, [ load ] );

	if ( error ) {
		return <Notice tone="danger">{ error }</Notice>;
	}
	if ( ! item ) {
		return <LoadingState />;
	}

	const runCompare = ( against: 'current' | 'official' ) => {
		setBusy( `compare-${ against }` );
		setCompare( null );
		api.quarantineCompare( item.id, against )
			.then( setCompare )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => setBusy( null ) );
	};
	const verify = () => {
		setBusy( 'verify' );
		api.quarantineVerify( item.id )
			.then( setVerifyMsg )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => setBusy( null ) );
	};
	const remove = () => {
		setBusy( 'delete' );
		api.quarantineDelete( item.id )
			.then( () => props.onChanged( __( 'The quarantined copy was permanently deleted.', 'nsol-security-monitor' ) ) )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => {
				setBusy( null );
				setDialog( null );
			} );
	};

	const ev = item.evidence;
	return (
		<div className="nsolsm-finding">
			<div className="nsolsm-finding__main">
				{ ev.title ? (
					<>
						<h4 className="nsolsm-finding__h">{ __( 'Detection', 'nsol-security-monitor' ) }</h4>
						<p>
							<strong>{ ev.title }</strong>
							<br />
							<span className="nsolsm-mono">{ ev.rule_id }</span>
							{ ev.classification && ` · ${ classificationLabel( ev.classification as Classification ) }` }
							{ typeof ev.confidence === 'number' && ev.confidence > 0 && ` · ${ sprintf( /* translators: %d: percent */ __( 'confidence %d%%', 'nsol-security-monitor' ), ev.confidence ) }` }
						</p>
						{ ev.excerpt && <pre className="nsolsm-code">{ ev.excerpt }</pre> }
					</>
				) : (
					<p className="nsolsm-muted">{ item.reason === 'replaced' ? __( 'This version was kept because it was replaced by a restore.', 'nsol-security-monitor' ) : __( 'Quarantined without a linked scan finding.', 'nsol-security-monitor' ) }</p>
				) }
				{ item.restore && ! item.restore.allowed && item.status === 'quarantined' && (
					<Notice tone="warning" title={ __( 'Cannot be restored right now', 'nsol-security-monitor' ) }>
						{ item.restore.blockers.map( ( b ) => b.message ).join( ' ' ) }
					</Notice>
				) }
				{ verifyMsg && <Notice tone={ verifyMsg.ok ? 'good' : 'danger' }>{ verifyMsg.message }</Notice> }
				{ compare && <CompareView result={ compare } /> }
				<h4 className="nsolsm-finding__h">{ __( 'History', 'nsol-security-monitor' ) }</h4>
				<HistoryList rows={ item.history } />
			</div>
			<aside className="nsolsm-finding__side">
				<dl className="nsolsm-finding__facts">
					<dt>{ __( 'Code', 'nsol-security-monitor' ) }</dt>
					<dd className="nsolsm-mono">{ item.code }</dd>
					<dt>{ __( 'Original location', 'nsol-security-monitor' ) }</dt>
					<dd className="nsolsm-mono nsolsm-break">{ item.path }</dd>
					<dt>{ __( 'Original SHA-256', 'nsol-security-monitor' ) }</dt>
					<dd className="nsolsm-mono nsolsm-break">{ item.sha256 }</dd>
					<dt>{ __( 'Size', 'nsol-security-monitor' ) }</dt>
					<dd>{ formatBytes( item.size ) }</dd>
					{ item.perms && (
						<>
							<dt>{ __( 'Permissions', 'nsol-security-monitor' ) }</dt>
							<dd className="nsolsm-mono">{ item.perms }</dd>
						</>
					) }
					{ item.modified && (
						<>
							<dt>{ __( 'Last modified', 'nsol-security-monitor' ) }</dt>
							<dd>{ formatDateTime( item.modified ) }</dd>
						</>
					) }
					<dt>{ __( 'Quarantined', 'nsol-security-monitor' ) }</dt>
					<dd>
						{ formatDateTime( item.created_at ) }
						{ item.created_by ? ` · ${ item.created_by }` : '' }
						<br />
						{ reasonLabel( item.reason ) }
					</dd>
					{ item.restored_at && (
						<>
							<dt>{ __( 'Restored', 'nsol-security-monitor' ) }</dt>
							<dd>
								{ formatDateTime( item.restored_at ) }
								{ item.restored_by ? ` · ${ item.restored_by }` : '' }
							</dd>
						</>
					) }
					{ item.deleted_at && (
						<>
							<dt>{ __( 'Copy deleted', 'nsol-security-monitor' ) }</dt>
							<dd>
								{ formatDateTime( item.deleted_at ) }
								{ item.deleted_by ? ` · ${ item.deleted_by }` : '' }
							</dd>
						</>
					) }
					{ item.note && (
						<>
							<dt>{ __( 'Note', 'nsol-security-monitor' ) }</dt>
							<dd>{ item.note }</dd>
						</>
					) }
				</dl>
				{ props.canAct && item.has_copy && (
					<div className="nsolsm-finding__actions">
						{ item.status === 'quarantined' && (
							<Button size="sm" variant="primary" onClick={ () => setDialog( 'restore' ) } disabled={ ! item.restore?.allowed }>
								{ __( 'Restore…', 'nsol-security-monitor' ) }
							</Button>
						) }
						<Button size="sm" onClick={ () => runCompare( 'current' ) } busy={ busy === 'compare-current' }>
							{ item.current_exists ? __( 'Compare with current file', 'nsol-security-monitor' ) : __( 'View contents', 'nsol-security-monitor' ) }
						</Button>
						<Button size="sm" onClick={ () => runCompare( 'official' ) } busy={ busy === 'compare-official' }>
							{ __( 'Compare with official copy', 'nsol-security-monitor' ) }
						</Button>
						<Button size="sm" onClick={ verify } busy={ busy === 'verify' }>
							{ __( 'Verify copy', 'nsol-security-monitor' ) }
						</Button>
						{ item.download_url && (
							<Button size="sm" onClick={ () => setDialog( 'download' ) }>
								{ __( 'Download', 'nsol-security-monitor' ) }
							</Button>
						) }
						<Button size="sm" variant="danger" onClick={ () => setDialog( 'delete' ) }>
							{ __( 'Delete permanently…', 'nsol-security-monitor' ) }
						</Button>
					</div>
				) }
				{ props.canAct && item.has_copy && (
					<p className="nsolsm-muted nsolsm-finding__note">{ __( 'Contents are shown as plain text with passwords and keys redacted. Viewing, downloading and every action are recorded.', 'nsol-security-monitor' ) }</p>
				) }
			</aside>
			{ dialog === 'restore' && (
				<RestoreDialog
					item={ item }
					onCancel={ () => setDialog( null ) }
					onDone={ ( r ) => {
						setDialog( null );
						props.onChanged( r.message );
					} }
				/>
			) }
			{ dialog === 'delete' && (
				<ConfirmDialog
					title={ __( 'Delete the quarantined copy permanently?', 'nsol-security-monitor' ) }
					confirmLabel={ __( 'Delete permanently', 'nsol-security-monitor' ) }
					danger
					confirmPhrase="DELETE"
					busy={ busy === 'delete' }
					onConfirm={ remove }
					onCancel={ () => setDialog( null ) }
				>
					<p>{ __( 'The encrypted copy is removed from the quarantine folder and cannot be recovered by NSOL Security Monitor. The record and its history are kept.', 'nsol-security-monitor' ) }</p>
					{ item.status === 'quarantined' && <Notice tone="warning">{ __( 'This file is not on your site any more. After deletion, the only remaining copies are those in your own backups.', 'nsol-security-monitor' ) }</Notice> }
				</ConfirmDialog>
			) }
			{ dialog === 'download' && (
				<ConfirmDialog
					title={ __( 'Download quarantined file?', 'nsol-security-monitor' ) }
					confirmLabel={ __( 'Download', 'nsol-security-monitor' ) }
					onConfirm={ () => {
						setDialog( null );
						window.location.href = item.download_url;
					} }
					onCancel={ () => setDialog( null ) }
				>
					<p>
						{ __( 'The file is decrypted and downloaded inside a zip archive (or with a .quarantined extension), never opened in the browser. It may contain malicious code: do not upload it back to a website, and expect your antivirus to react. Use it for analysis or to send to a security professional.', 'nsol-security-monitor' ) }
					</p>
				</ConfirmDialog>
			) }
		</div>
	);
}

/* ---------- Page ---------- */

export function Quarantine() {
	const config = getConfig();
	const canAct = config.caps.quarantine;
	const [ tab, setTab ] = useState< Tab >( 'quarantined' );
	const [ items, setItems ] = useState< QuarantineRecord[] >( [] );
	const [ hasMore, setHasMore ] = useState( false );
	const [ overview, setOverview ] = useState< QuarantineOverview | null >( null );
	const [ loading, setLoading ] = useState( true );
	const [ error, setError ] = useState< string | null >( null );
	const [ expanded, setExpanded ] = useState< number | null >( null );
	const [ toast, setToast ] = useState< { message: string; tone: 'good' | 'warning' } | null >( null );
	const [ history, setHistory ] = useState< { items: RecoveryRow[]; has_more: boolean } | null >( null );
	const [ path, setPath ] = useState( '' );
	const [ dialogPath, setDialogPath ] = useState< string | null >( null );
	const [ busy, setBusy ] = useState< string | null >( null );

	const load = useCallback( () => {
		setLoading( true );
		api.quarantineList( tab === 'all' ? 'all' : tab )
			.then( ( r ) => {
				setItems( r.items );
				setHasMore( r.has_more );
				setOverview( r.overview );
				setError( null );
			} )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => setLoading( false ) );
		api.quarantineHistory()
			.then( setHistory )
			.catch( () => setHistory( null ) );
	}, [ tab ] );
	useEffect( load, [ load ] );

	const more = () => {
		const last = items[ items.length - 1 ];
		if ( ! last ) {
			return;
		}
		api.quarantineList( tab === 'all' ? 'all' : tab, '', last.id ).then( ( r ) => {
			setItems( ( cur ) => [ ...cur, ...r.items ] );
			setHasMore( r.has_more );
		} );
	};
	const moreHistory = () => {
		const last = history?.items[ history.items.length - 1 ];
		if ( ! last ) {
			return;
		}
		api.quarantineHistory( last.id ).then( ( r ) => setHistory( ( h ) => ( { items: [ ...( h?.items ?? [] ), ...r.items ], has_more: r.has_more } ) ) );
	};
	const changed = ( message: string, tone: 'good' | 'warning' = 'good' ) => {
		setExpanded( null );
		setToast( { message, tone } );
		load();
	};
	const selfTest = () => {
		setBusy( 'test' );
		api.quarantineSelfTest()
			.then( () => load() )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => setBusy( null ) );
	};
	const reindex = () => {
		setBusy( 'reindex' );
		api.quarantineReindex()
			.then( ( r ) => changed( sprintf( /* translators: 1: records added, 2: unreadable files */ __( 'Re-index finished: %1$d records recreated, %2$d unreadable files.', 'nsol-security-monitor' ), r.added, r.unreadable ) ) )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => setBusy( null ) );
	};

	const c = overview?.counts;
	const v = overview?.vault;
	const tabs: { id: Tab; label: string }[] = [
		{ id: 'quarantined', label: sprintf( /* translators: %d: count */ __( 'In quarantine (%d)', 'nsol-security-monitor' ), c?.quarantined ?? 0 ) },
		{ id: 'restored', label: sprintf( /* translators: %d: count */ __( 'Restored (%d)', 'nsol-security-monitor' ), c?.restored ?? 0 ) },
		{ id: 'deleted', label: sprintf( /* translators: %d: count */ __( 'Deleted (%d)', 'nsol-security-monitor' ), c?.deleted ?? 0 ) },
		{ id: 'all', label: __( 'All', 'nsol-security-monitor' ) },
	];
	const test = overview?.self_test;

	return (
		<>
			<PageHeader
				title={ __( 'Quarantine', 'nsol-security-monitor' ) }
				description={ __( 'Files moved out of your site into encrypted, protected storage. They cannot run there, and you can restore them at any time.', 'nsol-security-monitor' ) }
			/>
			{ toast && <Toast message={ toast.message } tone={ toast.tone } onDone={ () => setToast( null ) } /> }
			{ overview && ! overview.available && (
				<Notice tone="danger">{ __( 'Quarantine is unavailable: the libsodium encryption functions are missing on this server.', 'nsol-security-monitor' ) }</Notice>
			) }
			{ overview?.emergency && (
				<Notice tone="warning" title={ __( 'Emergency restore is active', 'nsol-security-monitor' ) }>
					{ __( 'NSOLSM_RESTORE is defined in wp-config.php. Remove that line once the files are back.', 'nsol-security-monitor' ) }
				</Notice>
			) }
			{ test?.result === 'exposed' && (
				<Notice tone="danger" title={ __( 'Your web server serves files from the quarantine folder', 'nsol-security-monitor' ) }>
					{ __( 'Quarantined files are encrypted and cannot run, but the folder should not be reachable. Your server ignores .htaccess rules (nginx, for example): add a rule that denies access to the folder shown below, or set NSOLSM_VAULT_DIR to a folder outside the web root.', 'nsol-security-monitor' ) }
				</Notice>
			) }

			<Grid cols={ 4 }>
				<KpiCard label={ __( 'In quarantine', 'nsol-security-monitor' ) } value={ c ? formatNumber( c.quarantined ) : '–' } hint={ c && c.last ? sprintf( /* translators: %s: relative time */ __( 'Last: %s', 'nsol-security-monitor' ), formatRelative( c.last ) ) : undefined } />
				<KpiCard label={ __( 'Restored', 'nsol-security-monitor' ) } value={ c ? formatNumber( c.restored ) : '–' } />
				<KpiCard label={ __( 'Storage used', 'nsol-security-monitor' ) } value={ v ? formatBytes( v.bytes ) : '–' } hint={ v ? sprintf( /* translators: %d: number of files */ __( '%d encrypted files', 'nsol-security-monitor' ), v.files ) : undefined } />
				<KpiCard
					label={ __( 'Automatic quarantine', 'nsol-security-monitor' ) }
					value={ overview ? ( overview.auto ? __( 'On', 'nsol-security-monitor' ) : __( 'Off', 'nsol-security-monitor' ) ) : '–' }
					hint={ __( 'Known malware only · Settings > Quarantine', 'nsol-security-monitor' ) }
				/>
			</Grid>

			<Card
				title={ __( 'Quarantined files', 'nsol-security-monitor' ) }
				subtitle={ __( 'Click a row for details, comparison, restore and history.', 'nsol-security-monitor' ) }
				actions={
					<div className="nsolsm-segmented" role="tablist" aria-label={ __( 'Status', 'nsol-security-monitor' ) }>
						{ tabs.map( ( t ) => (
							<button
								key={ t.id }
								type="button"
								role="tab"
								aria-selected={ tab === t.id }
								className={ `nsolsm-segmented__btn${ tab === t.id ? ' is-active' : '' }` }
								onClick={ () => {
									setTab( t.id );
									setExpanded( null );
								} }
							>
								{ t.label }
							</button>
						) ) }
					</div>
				}
				flush
			>
				{ loading && items.length === 0 && <LoadingState /> }
				{ error && <ErrorState message={ error } onRetry={ load } /> }
				{ ! loading && ! error && items.length === 0 && (
					<EmptyState
						icon={ <ShieldIcon /> }
						title={ tab === 'quarantined' ? __( 'No files in quarantine', 'nsol-security-monitor' ) : __( 'Nothing here yet', 'nsol-security-monitor' ) }
						description={ tab === 'quarantined' ? __( 'Quarantine a file from a scan finding (Findings > open a finding) or enter its path below.', 'nsol-security-monitor' ) : undefined }
					/>
				) }
				{ items.length > 0 && (
					<table className="nsolsm-table nsolsm-table--interactive">
						<thead>
							<tr>
								<th>{ __( 'File', 'nsol-security-monitor' ) }</th>
								<th>{ __( 'Detection', 'nsol-security-monitor' ) }</th>
								<th>{ __( 'Status', 'nsol-security-monitor' ) }</th>
								<th>{ __( 'Quarantined', 'nsol-security-monitor' ) }</th>
							</tr>
						</thead>
						<tbody>
							{ items.map( ( r ) => (
								<Fragment key={ r.id }>
									<tr
										className={ expanded === r.id ? 'is-expanded' : '' }
										tabIndex={ 0 }
										aria-expanded={ expanded === r.id }
										onClick={ () => setExpanded( expanded === r.id ? null : r.id ) }
										onKeyDown={ ( e ) => {
											if ( e.key === 'Enter' || e.key === ' ' ) {
												e.preventDefault();
												setExpanded( expanded === r.id ? null : r.id );
											}
										} }
									>
										<td>
											<div className="nsolsm-table__primary nsolsm-mono nsolsm-break">{ r.path }</div>
											<div className="nsolsm-table__secondary">
												<span className="nsolsm-mono">{ r.code }</span> · { formatBytes( r.size ) }
											</div>
										</td>
										<td>
											{ r.rule_id ? (
												<>
													<div className="nsolsm-table__primary">{ r.evidence.title || r.rule_id }</div>
													<div className="nsolsm-table__secondary">{ r.classification ? classificationLabel( r.classification as Classification ) : r.rule_id }</div>
												</>
											) : (
												<span className="nsolsm-muted">{ reasonLabel( r.reason ) }</span>
											) }
										</td>
										<td className="nsolsm-nowrap">
											<StatusBadge r={ r } />
										</td>
										<td className="nsolsm-nowrap">
											<div>{ formatRelative( r.created_at ) }</div>
											<div className="nsolsm-table__secondary">{ r.reason === 'auto' ? __( 'automatic', 'nsol-security-monitor' ) : r.created_by || '' }</div>
										</td>
									</tr>
									{ expanded === r.id && (
										<tr className="nsolsm-table__detail">
											<td colSpan={ 4 }>
												<Detail id={ r.id } canAct={ canAct } onChanged={ ( m ) => changed( m ) } />
											</td>
										</tr>
									) }
								</Fragment>
							) ) }
						</tbody>
					</table>
				) }
				{ hasMore && (
					<div className="nsolsm-card-footnote">
						<Button size="sm" onClick={ more }>
							{ __( 'Load more', 'nsol-security-monitor' ) }
						</Button>
					</div>
				) }
			</Card>

			{ canAct && (
				<Card title={ __( 'Quarantine a file', 'nsol-security-monitor' ) } subtitle={ __( 'For a file you know is unwanted. NSOL Security Monitor checks it first and explains any risk before anything is moved.', 'nsol-security-monitor' ) }>
					<form
						className="nsolsm-inline-form"
						onSubmit={ ( e ) => {
							e.preventDefault();
							if ( path.trim() ) {
								setDialogPath( path.trim() );
							}
						} }
					>
						<label className="nsolsm-control nsolsm-control--grow">
							<span className="nsolsm-control__label">{ __( 'Path relative to the WordPress folder', 'nsol-security-monitor' ) }</span>
							<input className="nsolsm-input nsolsm-mono" value={ path } placeholder="wp-content/uploads/2024/01/file.php" onChange={ ( e ) => setPath( e.target.value ) } />
						</label>
						<Button type="submit" disabled={ ! path.trim() }>
							{ __( 'Check file…', 'nsol-security-monitor' ) }
						</Button>
					</form>
				</Card>
			) }

			<Grid cols={ 2 }>
				<Card title={ __( 'Protected storage', 'nsol-security-monitor' ) }>
					{ ! v && <LoadingState /> }
					{ v && ! v.exists && <p className="nsolsm-muted">{ __( 'The quarantine folder is created the first time a file is quarantined.', 'nsol-security-monitor' ) }</p> }
					{ v && v.exists && (
						<dl className="nsolsm-finding__facts">
							<dt>{ __( 'Location', 'nsol-security-monitor' ) }</dt>
							<dd>
								<span className="nsolsm-mono">{ v.location }</span>
								<br />
								{ v.outside_webroot ? __( 'Outside the web root: cannot be requested from the internet.', 'nsol-security-monitor' ) : __( 'Inside the web root: access is denied with .htaccess and web.config rules.', 'nsol-security-monitor' ) }
								{ v.constant && ` ${ __( '(set with NSOLSM_VAULT_DIR)', 'nsol-security-monitor' ) }` }
							</dd>
							<dt>{ __( 'Protection', 'nsol-security-monitor' ) }</dt>
							<dd>{ __( 'Each file is encrypted (XChaCha20-Poly1305) and stored under a random name without an extension, so it can never run or be served as a script, even on servers that ignore .htaccess. Encryption also detects any change to a stored file.', 'nsol-security-monitor' ) }</dd>
							<dt>{ __( 'Status', 'nsol-security-monitor' ) }</dt>
							<dd>
								{ v.writable && v.key_ok ? <Badge tone="good">{ __( 'Writable, key present', 'nsol-security-monitor' ) }</Badge> : <Badge tone="danger">{ ! v.key_ok ? __( 'Key file missing or damaged', 'nsol-security-monitor' ) : __( 'Not writable', 'nsol-security-monitor' ) }</Badge> }
							</dd>
							<dt>{ __( 'Access test', 'nsol-security-monitor' ) }</dt>
							<dd>
								{ ! test && __( 'Not run yet.', 'nsol-security-monitor' ) }
								{ test?.result === 'blocked' && <Badge tone="good">{ __( 'Web server refuses the folder', 'nsol-security-monitor' ) }</Badge> }
								{ test?.result === 'outside' && <Badge tone="good">{ __( 'Not reachable over HTTP', 'nsol-security-monitor' ) }</Badge> }
								{ test?.result === 'exposed' && <Badge tone="danger">{ __( 'Folder is served', 'nsol-security-monitor' ) }</Badge> }
								{ test?.result === 'unknown' && <Badge tone="neutral">{ __( 'Could not test (loopback blocked)', 'nsol-security-monitor' ) }</Badge> }
								{ test && <span className="nsolsm-muted"> { formatRelative( test.time ) }</span> }
							</dd>
						</dl>
					) }
					{ canAct && (
						<div className="nsolsm-row">
							<Button size="sm" onClick={ selfTest } busy={ busy === 'test' }>
								{ __( 'Test access', 'nsol-security-monitor' ) }
							</Button>
							{ v?.exists && (
								<Button size="sm" variant="ghost" onClick={ reindex } busy={ busy === 'reindex' }>
									{ __( 'Re-index folder', 'nsol-security-monitor' ) }
								</Button>
							) }
						</div>
					) }
				</Card>

				<Card title={ __( 'Emergency recovery', 'nsol-security-monitor' ) } subtitle={ __( 'If your site or its dashboard stops working after a quarantine.', 'nsol-security-monitor' ) }>
					<ol className="nsolsm-bullets">
						<li>{ __( 'Automatic: after removing a code file, NSOL Security Monitor requests your home page and admin over loopback. If they worked before and fail afterwards, the file is put back immediately.', 'nsol-security-monitor' ) }</li>
						<li>
							{ __( 'WP-CLI (works without the dashboard; skip a broken plugin if needed):', 'nsol-security-monitor' ) }
							<pre className="nsolsm-code">{ 'wp nsolsm quarantine list\nwp --skip-plugins=broken-plugin nsolsm quarantine restore Q-1A2B3C4D' }</pre>
						</li>
						<li>
							{ __( 'Without WP-CLI: add this line to wp-config.php, load any page of your site once, then remove the line. Use the code shown in the list above, or "last" for the most recent quarantine of the past 24 hours.', 'nsol-security-monitor' ) }
							<pre className="nsolsm-code">{ "define( 'NSOLSM_RESTORE', 'Q-1A2B3C4D' );" }</pre>
							{ __( 'Access to wp-config.php is the proof of identity; there is no recovery link or password that could be abused. Each code is restored once, an existing different file is never overwritten, and known malware is only restored if you also define NSOLSM_RESTORE_MALWARE as true.', 'nsol-security-monitor' ) }
						</li>
						<li>{ __( 'If a plugin breaks WordPress before NSOL Security Monitor loads, use the recovery link WordPress emails to the administrator, or rename that plugin\'s folder via SFTP or your host\'s file manager.', 'nsol-security-monitor' ) }</li>
					</ol>
				</Card>
			</Grid>

			<Card title={ __( 'Recovery history', 'nsol-security-monitor' ) } subtitle={ __( 'Every quarantine, restore, replacement, download, verification and deletion, including failures and refused attempts.', 'nsol-security-monitor' ) } flush>
				{ ! history && <LoadingState /> }
				{ history && <HistoryList rows={ history.items } showPath /> }
				{ history?.has_more && (
					<div className="nsolsm-card-footnote">
						<Button size="sm" onClick={ moreHistory }>
							{ __( 'Load more', 'nsol-security-monitor' ) }
						</Button>
					</div>
				) }
			</Card>

			<p className="nsolsm-muted nsolsm-card-footnote">
				{ __( 'Limitations: quarantine removes a file, it does not clean it. Malware usually changes more than one file (and sometimes the database), so scan again after quarantining and replace infected plugins and themes with clean copies. Files larger than 64 MB, wp-config.php, WordPress core files (use the official copy instead) and NsolSecurityMonitor\'s own files are not quarantined. Anyone with access to your server files can read the quarantine folder and its key.', 'nsol-security-monitor' ) }
			</p>

			{ dialogPath && (
				<QuarantineDialog
					target={ { path: dialogPath } }
					onCancel={ () => setDialogPath( null ) }
					onDone={ ( r ) => {
						setDialogPath( null );
						setPath( '' );
						changed( r.message, r.rolled_back ? 'warning' : 'good' );
					} }
				/>
			) }
		</>
	);
}
