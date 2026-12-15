import { useCallback, useEffect, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { api, errorMessage, type AttemptRow, type LockoutRow, type LoginCheck, type LoginUserRow, type SecurityEvent } from '../lib/api';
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
	LockIcon,
	Notice,
	PageHeader,
	SeverityBadge,
	Toast,
	UserIcon,
} from '../components/ui';

type Tone = 'neutral' | 'good' | 'warning' | 'danger' | 'info' | 'accent';

const CHECK_TONE: Record< LoginCheck[ 'severity' ], Tone > = { info: 'info', low: 'neutral', medium: 'warning', high: 'danger' };

function checkLabel( s: LoginCheck[ 'severity' ] ): string {
	return { info: __( 'Info', 'nsol-security-monitor' ), low: __( 'Low', 'nsol-security-monitor' ), medium: __( 'Medium', 'nsol-security-monitor' ), high: __( 'High', 'nsol-security-monitor' ) }[ s ];
}

function minutes( seconds: number ): string {
	if ( seconds >= 3600 && seconds % 3600 === 0 ) {
		/* translators: %d: hours */
		return sprintf( _n( '%d hour', '%d hours', seconds / 3600, 'nsol-security-monitor' ), seconds / 3600 );
	}
	/* translators: %d: minutes */
	return sprintf( _n( '%d minute', '%d minutes', Math.round( seconds / 60 ), 'nsol-security-monitor' ), Math.round( seconds / 60 ) );
}

function kindLabel( k: string ): string {
	return (
		{
			password: __( 'Login form', 'nsol-security-monitor' ),
			xmlrpc: __( 'XML-RPC', 'nsol-security-monitor' ),
			rest: __( 'REST API', 'nsol-security-monitor' ),
			app_password: __( 'Application password', 'nsol-security-monitor' ),
			'2fa': __( 'Two-factor code', 'nsol-security-monitor' ),
		}[ k ] ?? k
	);
}

function Lockouts( props: { canManage: boolean; ownIp: string; onChange: () => void; notify: ( m: string ) => void } ) {
	const { data, error, loading, reload } = useApi( api.lockouts );
	const [ showHistory, setShowHistory ] = useState( false );
	const [ ip, setIp ] = useState( '' );
	const [ mins, setMins ] = useState( 1440 );
	const [ note, setNote ] = useState( '' );
	const [ busy, setBusy ] = useState< number | 'block' | null >( null );
	const [ err, setErr ] = useState< string | null >( null );

	const release = ( l: LockoutRow ) => {
		setBusy( l.id );
		setErr( null );
		api.releaseLockout( l.id )
			.then( () => {
				props.notify( sprintf( /* translators: %s: IP address */ __( 'Released %s.', 'nsol-security-monitor' ), l.ip ) );
				reload();
				props.onChange();
			} )
			.catch( ( e: unknown ) => setErr( errorMessage( e ) ) )
			.finally( () => setBusy( null ) );
	};
	const block = ( e: { preventDefault: () => void } ) => {
		e.preventDefault();
		setBusy( 'block' );
		setErr( null );
		api.blockIp( ip.trim(), mins, note )
			.then( ( l ) => {
				props.notify( sprintf( /* translators: %s: IP address */ __( 'Blocked %s.', 'nsol-security-monitor' ), l.ip ) );
				setIp( '' );
				setNote( '' );
				reload();
				props.onChange();
			} )
			.catch( ( x: unknown ) => setErr( errorMessage( x ) ) )
			.finally( () => setBusy( null ) );
	};

	const rows = data ? ( showHistory ? data.history : data.active ) : [];
	return (
		<Card
			title={ __( 'Lockouts', 'nsol-security-monitor' ) }
			subtitle={ __( 'Addresses that may not log in right now. Lockouts end on their own; release one early if it is you or a colleague.', 'nsol-security-monitor' ) }
			actions={
				<Button variant="ghost" size="sm" onClick={ () => setShowHistory( ! showHistory ) }>
					{ showHistory ? __( 'Show active', 'nsol-security-monitor' ) : __( 'Show history (30 days)', 'nsol-security-monitor' ) }
				</Button>
			}
			flush
		>
			{ err && <Notice tone="danger">{ err }</Notice> }
			{ loading && ! data && <LoadingState /> }
			{ error && <ErrorState message={ error } onRetry={ reload } /> }
			{ data && rows.length === 0 && <EmptyState title={ showHistory ? __( 'No lockouts in the last 30 days', 'nsol-security-monitor' ) : __( 'No address is locked out', 'nsol-security-monitor' ) } /> }
			{ rows.length > 0 && (
				<table className="nsolsm-table">
					<thead>
						<tr>
							<th>{ __( 'Address', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Reason', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Started', 'nsol-security-monitor' ) }</th>
							<th>{ showHistory ? __( 'Status', 'nsol-security-monitor' ) : __( 'Ends', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Refused while locked', 'nsol-security-monitor' ) }</th>
							{ props.canManage && ! showHistory && <th><span className="screen-reader-text">{ __( 'Actions', 'nsol-security-monitor' ) }</span></th> }
						</tr>
					</thead>
					<tbody>
						{ rows.map( ( l ) => (
							<tr key={ l.id }>
								<td className="nsolsm-mono">
									{ l.ip }
									{ props.ownIp && l.ip === props.ownIp && (
										<>
											{ ' ' }
											<Badge tone="warning">{ __( 'You', 'nsol-security-monitor' ) }</Badge>
										</>
									) }
								</td>
								<td>
									<div className="nsolsm-table__primary">
										{ l.reason === 'manual'
											? sprintf( /* translators: %s: username */ __( 'Blocked by %s', 'nsol-security-monitor' ), l.created_by || 'WP-CLI' )
											: sprintf(
												/* translators: 1: number of failed logins, 2: number of usernames */
												__( '%1$d failed logins, %2$d usernames', 'nsol-security-monitor' ),
												l.attempts,
												l.usernames
											) }
									</div>
									<div className="nsolsm-table__secondary">
										{ l.reason === 'brute_force' && l.level >= 2 && <Badge tone="danger">{ sprintf( /* translators: %d: lockout number */ __( 'Repeat lockout (level %d)', 'nsol-security-monitor' ), l.level ) }</Badge> }
										{ l.note }
									</div>
								</td>
								<td className="nsolsm-nowrap" title={ formatDateTime( l.created_at ) }>
									{ formatRelative( l.created_at ) }
								</td>
								<td className="nsolsm-nowrap">
									{ showHistory ? (
										<>
											<Badge tone={ l.status === 'active' ? 'danger' : 'neutral' }>
												{ { active: __( 'Active', 'nsol-security-monitor' ), expired: __( 'Ended', 'nsol-security-monitor' ), released: __( 'Released', 'nsol-security-monitor' ) }[ l.status ] }
											</Badge>
											{ l.status === 'released' && l.released_by && <div className="nsolsm-table__secondary">{ l.released_by }</div> }
										</>
									) : (
										<span title={ formatDateTime( l.expires_at ) }>{ formatRelative( l.expires_at ) }</span>
									) }
								</td>
								<td>{ formatNumber( l.blocked ) }</td>
								{ props.canManage && ! showHistory && (
									<td className="nsolsm-table__actions">
										<Button size="sm" onClick={ () => release( l ) } busy={ busy === l.id }>
											{ __( 'Release', 'nsol-security-monitor' ) }
										</Button>
									</td>
								) }
							</tr>
						) ) }
					</tbody>
				</table>
			) }
			{ props.canManage && (
				<form className="nsolsm-inline-form" onSubmit={ block }>
					<label className="nsolsm-control">
						<span className="nsolsm-control__label">{ __( 'Block an address', 'nsol-security-monitor' ) }</span>
						<input className="nsolsm-input nsolsm-mono" value={ ip } onChange={ ( e ) => setIp( e.target.value ) } placeholder="203.0.113.7" required />
					</label>
					<label className="nsolsm-control">
						<span className="nsolsm-control__label">{ __( 'For', 'nsol-security-monitor' ) }</span>
						<select className="nsolsm-select" value={ mins } onChange={ ( e ) => setMins( Number( e.target.value ) ) }>
							<option value={ 60 }>{ __( '1 hour', 'nsol-security-monitor' ) }</option>
							<option value={ 1440 }>{ __( '1 day', 'nsol-security-monitor' ) }</option>
							<option value={ 10080 }>{ __( '7 days', 'nsol-security-monitor' ) }</option>
							<option value={ 43200 }>{ __( '30 days', 'nsol-security-monitor' ) }</option>
						</select>
					</label>
					<label className="nsolsm-control nsolsm-control--grow">
						<span className="nsolsm-control__label">{ __( 'Note (optional)', 'nsol-security-monitor' ) }</span>
						<input className="nsolsm-input" value={ note } onChange={ ( e ) => setNote( e.target.value ) } maxLength={ 190 } />
					</label>
					<Button type="submit" busy={ busy === 'block' } disabled={ ip.trim() === '' }>
						{ __( 'Block', 'nsol-security-monitor' ) }
					</Button>
				</form>
			) }
		</Card>
	);
}

function Attempts( props: { refreshKey: number } ) {
	const [ hours, setHours ] = useState( 24 );
	const { data, error, loading, reload } = useApi( () => api.loginAttempts( hours ), [ hours, props.refreshKey ] );
	return (
		<Card
			title={ __( 'Failed attempts by address', 'nsol-security-monitor' ) }
			subtitle={ __( 'Recent failures that count toward a lockout. A successful login from an address clears its count. Usernames are stored only as fingerprints; existing accounts are named.', 'nsol-security-monitor' ) }
			actions={
				<select className="nsolsm-select" value={ hours } onChange={ ( e ) => setHours( Number( e.target.value ) ) } aria-label={ __( 'Time range', 'nsol-security-monitor' ) }>
					<option value={ 1 }>{ __( 'Last hour', 'nsol-security-monitor' ) }</option>
					<option value={ 24 }>{ __( 'Last 24 hours', 'nsol-security-monitor' ) }</option>
					<option value={ 48 }>{ __( 'Last 48 hours', 'nsol-security-monitor' ) }</option>
				</select>
			}
			flush
		>
			{ loading && ! data && <LoadingState /> }
			{ error && <ErrorState message={ error } onRetry={ reload } /> }
			{ data && data.items.length === 0 && <EmptyState title={ __( 'No failed logins in this period', 'nsol-security-monitor' ) } /> }
			{ data && data.items.length > 0 && (
				<table className="nsolsm-table">
					<thead>
						<tr>
							<th>{ __( 'Address', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Failed', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Usernames tried', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Through', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Last attempt', 'nsol-security-monitor' ) }</th>
						</tr>
					</thead>
					<tbody>
						{ data.items.map( ( a: AttemptRow ) => (
							<tr key={ a.ip }>
								<td className="nsolsm-mono">
									{ a.ip }{ ' ' }
									{ a.locked && <Badge tone="danger">{ __( 'Locked', 'nsol-security-monitor' ) }</Badge> }
									{ a.allowlisted && <Badge tone="info">{ __( 'Allow-listed', 'nsol-security-monitor' ) }</Badge> }
								</td>
								<td>{ formatNumber( a.failures ) }</td>
								<td>
									{ formatNumber( a.usernames ) }
									{ a.known_users.length > 0 && <div className="nsolsm-table__secondary">{ a.known_users.join( ', ' ) }</div> }
								</td>
								<td>{ a.kinds.map( kindLabel ).join( ', ' ) }</td>
								<td className="nsolsm-nowrap" title={ formatDateTime( a.last ) }>
									{ formatRelative( a.last ) }
								</td>
							</tr>
						) ) }
					</tbody>
				</table>
			) }
		</Card>
	);
}

function Accounts( props: { canManage: boolean; notify: ( m: string ) => void } ) {
	const [ search, setSearch ] = useState( '' );
	const [ query, setQuery ] = useState( '' );
	const [ page, setPage ] = useState( 1 );
	const { data, error, loading, reload } = useApi( () => api.loginUsers( query, page ), [ query, page ] );
	const [ confirm, setConfirm ] = useState< { user: LoginUserRow; action: 'reset-2fa' | 'logout-everywhere' } | null >( null );
	const [ busy, setBusy ] = useState( false );
	const [ err, setErr ] = useState< string | null >( null );
	const me = getConfig().user.id;

	const run = () => {
		if ( ! confirm ) {
			return;
		}
		setBusy( true );
		setErr( null );
		api.loginUserAction( confirm.user.id, confirm.action )
			.then( () => {
				props.notify( confirm.action === 'reset-2fa' ? __( 'Two-factor authentication was reset.', 'nsol-security-monitor' ) : __( 'The user was logged out everywhere.', 'nsol-security-monitor' ) );
				setConfirm( null );
				reload();
			} )
			.catch( ( e: unknown ) => setErr( errorMessage( e ) ) )
			.finally( () => setBusy( false ) );
	};

	return (
		<Card
			title={ __( 'Accounts', 'nsol-security-monitor' ) }
			subtitle={ __( 'Administrators, editors, shop managers and everyone with two-factor authentication. Search to find other users.', 'nsol-security-monitor' ) }
			actions={
				<form
					className="nsolsm-row"
					onSubmit={ ( e ) => {
						e.preventDefault();
						setPage( 1 );
						setQuery( search.trim() );
					} }
				>
					<input className="nsolsm-input" type="search" value={ search } onChange={ ( e ) => setSearch( e.target.value ) } placeholder={ __( 'Search users', 'nsol-security-monitor' ) } aria-label={ __( 'Search users', 'nsol-security-monitor' ) } />
					<Button type="submit" size="sm">
						{ __( 'Search', 'nsol-security-monitor' ) }
					</Button>
				</form>
			}
			flush
		>
			{ err && <Notice tone="danger">{ err }</Notice> }
			{ loading && ! data && <LoadingState /> }
			{ error && <ErrorState message={ error } onRetry={ reload } /> }
			{ data && data.items.length === 0 && <EmptyState title={ __( 'No matching users', 'nsol-security-monitor' ) } /> }
			{ data && data.items.length > 0 && (
				<table className="nsolsm-table">
					<thead>
						<tr>
							<th>{ __( 'User', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Role', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Two-factor', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Last login', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Sessions', 'nsol-security-monitor' ) }</th>
							{ props.canManage && <th><span className="screen-reader-text">{ __( 'Actions', 'nsol-security-monitor' ) }</span></th> }
						</tr>
					</thead>
					<tbody>
						{ data.items.map( ( u ) => (
							<tr key={ u.id }>
								<td>
									<div className="nsolsm-table__primary">
										{ u.edit_url ? <a href={ u.edit_url }>{ u.login }</a> : u.login }
									</div>
									<div className="nsolsm-table__secondary">{ u.name }</div>
								</td>
								<td>{ u.roles.join( ', ' ) || <span className="nsolsm-muted">-</span> }</td>
								<td>
									{ u.twofa ? (
										<Badge tone="good" dot>
											{ __( 'On', 'nsol-security-monitor' ) }
										</Badge>
									) : (
										<Badge tone={ u.overdue ? 'danger' : u.required || u.privileged ? 'warning' : 'neutral' } dot>
											{ u.overdue ? __( 'Required, overdue', 'nsol-security-monitor' ) : u.required ? __( 'Required, not set up', 'nsol-security-monitor' ) : __( 'Off', 'nsol-security-monitor' ) }
										</Badge>
									) }
									{ u.twofa && u.backup_left <= 2 && (
										<div className="nsolsm-table__secondary">
											{ sprintf( /* translators: %d: number of codes */ _n( '%d backup code left', '%d backup codes left', u.backup_left, 'nsol-security-monitor' ), u.backup_left ) }
										</div>
									) }
								</td>
								<td className="nsolsm-nowrap">{ u.last_login ? <span title={ formatDateTime( u.last_login ) }>{ formatRelative( u.last_login ) }</span> : <span className="nsolsm-muted">{ __( 'Not seen yet', 'nsol-security-monitor' ) }</span> }</td>
								<td>{ u.sessions }</td>
								{ props.canManage && (
									<td className="nsolsm-table__actions">
										{ u.twofa && u.id !== me && (
											<Button size="sm" variant="ghost" onClick={ () => setConfirm( { user: u, action: 'reset-2fa' } ) }>
												{ __( 'Reset 2FA', 'nsol-security-monitor' ) }
											</Button>
										) }
										{ u.sessions > 0 && u.id !== me && (
											<Button size="sm" variant="ghost" onClick={ () => setConfirm( { user: u, action: 'logout-everywhere' } ) }>
												{ __( 'Log out everywhere', 'nsol-security-monitor' ) }
											</Button>
										) }
									</td>
								) }
							</tr>
						) ) }
					</tbody>
				</table>
			) }
			{ data && data.total > 50 && (
				<div className="nsolsm-pager">
					<Button size="sm" variant="ghost" disabled={ page <= 1 } onClick={ () => setPage( page - 1 ) }>
						{ __( 'Previous', 'nsol-security-monitor' ) }
					</Button>
					<span>{ sprintf( /* translators: 1: page, 2: pages */ __( 'Page %1$d of %2$d', 'nsol-security-monitor' ), page, Math.ceil( data.total / 50 ) ) }</span>
					<Button size="sm" variant="ghost" disabled={ page * 50 >= data.total } onClick={ () => setPage( page + 1 ) }>
						{ __( 'Next', 'nsol-security-monitor' ) }
					</Button>
				</div>
			) }
			{ confirm && (
				<ConfirmDialog
					title={ confirm.action === 'reset-2fa' ? sprintf( /* translators: %s: username */ __( 'Reset two-factor for %s?', 'nsol-security-monitor' ), confirm.user.login ) : sprintf( /* translators: %s: username */ __( 'Log %s out everywhere?', 'nsol-security-monitor' ), confirm.user.login ) }
					confirmLabel={ confirm.action === 'reset-2fa' ? __( 'Reset two-factor', 'nsol-security-monitor' ) : __( 'Log out everywhere', 'nsol-security-monitor' ) }
					danger
					busy={ busy }
					onConfirm={ run }
					onCancel={ () => setConfirm( null ) }
				>
					<p>
						{ confirm.action === 'reset-2fa'
							? __( 'The authenticator app and backup codes of this user stop working. The user can log in with the password alone until setting two-factor up again. Do this only after confirming the person’s identity (for example, a lost phone).', 'nsol-security-monitor' )
							: __( 'Ends every login session of this user on every device. Use this if a session might not be theirs. If the password may be known to someone else, change it too.', 'nsol-security-monitor' ) }
					</p>
				</ConfirmDialog>
			) }
		</Card>
	);
}

function History() {
	const [ items, setItems ] = useState< SecurityEvent[] >( [] );
	const [ cursor, setCursor ] = useState< number | null >( null );
	const [ hasMore, setHasMore ] = useState( false );
	const [ loading, setLoading ] = useState( true );
	const [ error, setError ] = useState< string | null >( null );

	const load = useCallback( ( before?: number ) => {
		setLoading( true );
		setError( null );
		api.events( { group: 'login', per_page: 25, ...( before ? { before_id: before } : {} ) } )
			.then( ( page ) => {
				setItems( ( prev ) => ( before ? [ ...prev, ...page.items ] : page.items ) );
				setCursor( page.next_cursor );
				setHasMore( page.has_more );
			} )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => setLoading( false ) );
	}, [] );

	useEffect( () => {
		load();
	}, [ load ] );

	return (
		<Card title={ __( 'Login history', 'nsol-security-monitor' ) } subtitle={ __( 'Logins, failed logins, lockouts and two-factor events from the activity log.', 'nsol-security-monitor' ) } flush>
			{ error && <ErrorState message={ error } onRetry={ () => load() } /> }
			{ loading && items.length === 0 && <LoadingState /> }
			{ ! loading && ! error && items.length === 0 && <EmptyState title={ __( 'No login activity recorded yet', 'nsol-security-monitor' ) } /> }
			{ items.length > 0 && (
				<table className="nsolsm-table">
					<thead>
						<tr>
							<th>{ __( 'Time', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Event', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'User', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'IP address', 'nsol-security-monitor' ) }</th>
							<th>{ __( 'Device', 'nsol-security-monitor' ) }</th>
						</tr>
					</thead>
					<tbody>
						{ items.map( ( e ) => (
							<tr key={ e.id }>
								<td className="nsolsm-nowrap" title={ formatDateTime( e.created_at ) }>
									{ formatRelative( e.created_at ) }
								</td>
								<td>
									<div className="nsolsm-table__primary">
										{ e.label } { e.severity !== 'info' && <SeverityBadge severity={ e.severity } /> }
									</div>
									<div className="nsolsm-table__secondary">{ e.message }</div>
								</td>
								<td>{ e.user ? e.user.login : typeof e.meta.username === 'string' ? e.meta.username : <span className="nsolsm-muted">-</span> }</td>
								<td className="nsolsm-mono">{ e.ip || <span className="nsolsm-muted">-</span> }</td>
								<td className="nsolsm-table__secondary">{ typeof e.meta.device === 'string' ? e.meta.device : '' }</td>
							</tr>
						) ) }
					</tbody>
				</table>
			) }
			{ hasMore && (
				<div className="nsolsm-pager">
					<Button size="sm" variant="ghost" busy={ loading } onClick={ () => cursor && load( cursor ) }>
						{ __( 'Load more', 'nsol-security-monitor' ) }
					</Button>
				</div>
			) }
		</Card>
	);
}

function Emergency() {
	return (
		<Card title={ __( 'Emergency access', 'nsol-security-monitor' ) } subtitle={ __( 'How to get back in if you are locked out or lose your two-factor device. All of these need access to the server; none can be triggered from the internet.', 'nsol-security-monitor' ) }>
			<ol className="nsolsm-bullets">
				<li>
					<strong>{ __( 'Wait.', 'nsol-security-monitor' ) }</strong> { __( 'Automatic lockouts end on their own. Usernames are never locked, only slowed down, so you can always log in from another network (for example mobile data).', 'nsol-security-monitor' ) }
				</li>
				<li>
					<strong>{ __( 'Use a backup code', 'nsol-security-monitor' ) }</strong> { __( 'instead of the app code, or ask another administrator to reset two-factor for you.', 'nsol-security-monitor' ) }
				</li>
				<li>
					<strong>{ __( 'WP-CLI:', 'nsol-security-monitor' ) }</strong>
					<pre className="nsolsm-code">
						{ 'wp nsolsm login unlock --all\nwp nsolsm login unlock --ip=203.0.113.7\nwp nsolsm 2fa reset <username>' }
					</pre>
				</li>
				<li>
					<strong>{ __( 'Safe mode:', 'nsol-security-monitor' ) }</strong> { __( 'add this line to wp-config.php, log in, fix the problem, then remove the line again. It turns off lockouts, throttling and two-factor checks for everyone while it is there.', 'nsol-security-monitor' ) }
					<pre className="nsolsm-code">{ "define( 'NSOLSM_SAFE_MODE', true );" }</pre>
				</li>
				<li>
					<strong>{ __( 'Last resort:', 'nsol-security-monitor' ) }</strong> { __( 'rename the folder wp-content/plugins/nsol-security-monitor (for example over SFTP). WordPress then deactivates the plugin. Rename it back afterwards and reactivate it.', 'nsol-security-monitor' ) }
				</li>
			</ol>
		</Card>
	);
}

export function Login() {
	const { data, error, loading, reload } = useApi( api.login );
	const [ toast, setToast ] = useState< string | null >( null );
	const [ refreshKey, setRefreshKey ] = useState( 0 );
	const config = getConfig();
	const canManage = config.caps.manage;

	const changed = useCallback( () => {
		reload();
		setRefreshKey( ( k ) => k + 1 );
	}, [ reload ] );

	if ( loading && ! data ) {
		return <LoadingState label={ __( 'Loading login security…', 'nsol-security-monitor' ) } />;
	}
	if ( error || ! data ) {
		return <ErrorState message={ error ?? '' } onRetry={ reload } />;
	}
	const p = data.policy;

	return (
		<>
			<PageHeader
				title={ __( 'Login security', 'nsol-security-monitor' ) }
				description={
					p.enabled
						? sprintf(
							/* translators: 1: number of attempts, 2: duration, 3: duration */
							__( 'An address is locked out after %1$d failed logins within %2$s, for %3$s. Repeat offenders are locked out for longer.', 'nsol-security-monitor' ),
							p.max_attempts,
							minutes( p.window ),
							minutes( p.lockout )
						)
						: __( 'Failed login limits are turned off.', 'nsol-security-monitor' )
				}
				actions={
					<>
						<Button variant="ghost" onClick={ changed } busy={ loading }>
							{ __( 'Refresh', 'nsol-security-monitor' ) }
						</Button>
						{ config.routes.settings && canManage && (
							<Button href={ `${ config.routes.settings.url }#login` }>{ __( 'Login settings', 'nsol-security-monitor' ) }</Button>
						) }
					</>
				}
			/>
			{ toast && <Toast message={ toast } onDone={ () => setToast( null ) } /> }

			{ data.safe_mode && (
				<Notice tone="danger" title={ __( 'Safe mode is on', 'nsol-security-monitor' ) }>
					{ __( 'NSOLSM_SAFE_MODE is defined in wp-config.php. Lockouts, throttling and two-factor checks are turned off for everyone. Remove the line as soon as you have access again.', 'nsol-security-monitor' ) }
				</Notice>
			) }
			{ data.you.locked && (
				<Notice tone="warning" title={ __( 'Your own address is locked out', 'nsol-security-monitor' ) }>
					{ __( 'You are still logged in, but logging in again from this address is refused until the lockout ends or is released below.', 'nsol-security-monitor' ) }
				</Notice>
			) }

			<Grid cols={ 4 }>
				<KpiCard label={ __( 'Failed logins (24 h)', 'nsol-security-monitor' ) } value={ formatNumber( data.last_24h.failed_events ) } tone={ data.last_24h.failed_events > 50 ? 'warning' : 'neutral' } hint={ __( 'From the activity log', 'nsol-security-monitor' ) } icon={ <AlertIcon /> } />
				<KpiCard label={ __( 'Active lockouts', 'nsol-security-monitor' ) } value={ formatNumber( data.active ) } tone={ data.active > 0 ? 'info' : 'neutral' } hint={ sprintf( /* translators: %d: number of lockouts */ _n( '%d lockout in 24 h', '%d lockouts in 24 h', data.last_24h.lockouts, 'nsol-security-monitor' ), data.last_24h.lockouts ) } icon={ <LockIcon /> } />
				<KpiCard label={ __( 'Refused while locked (24 h)', 'nsol-security-monitor' ) } value={ formatNumber( data.last_24h.blocked ) } hint={ __( 'Login attempts refused during lockouts', 'nsol-security-monitor' ) } />
				<KpiCard
					label={ __( 'Administrators with 2FA', 'nsol-security-monitor' ) }
					value={ `${ data.admins.total - data.admins.no_2fa } / ${ data.admins.total }` }
					tone={ data.admins.no_2fa > 0 ? 'warning' : 'good' }
					hint={ data.admins.no_2fa > 0 ? __( 'Some administrators use only a password', 'nsol-security-monitor' ) : __( 'All administrators use two-factor', 'nsol-security-monitor' ) }
					icon={ <UserIcon /> }
				/>
			</Grid>

			<p className="nsolsm-muted">
				{ sprintf( /* translators: %s: IP address */ __( 'Your address as seen by this site: %s', 'nsol-security-monitor' ), data.you.ip || '-' ) }
				{ data.you.allowlisted && ` · ${ __( 'on the allow-list (never locked out)', 'nsol-security-monitor' ) }` }
			</p>

			{ data.checks.length > 0 && (
				<Card title={ __( 'Recommendations', 'nsol-security-monitor' ) } flush>
					<ul className="nsolsm-checks">
						{ data.checks.map( ( c ) => (
							<li key={ c.id } className="nsolsm-checks__item">
								<Badge tone={ CHECK_TONE[ c.severity ] }>{ checkLabel( c.severity ) }</Badge>
								<div>
									<div className="nsolsm-table__primary">{ c.title }</div>
									<div className="nsolsm-table__secondary">{ c.detail }</div>
									{ c.users.length > 0 && <div className="nsolsm-table__secondary nsolsm-mono">{ c.users.join( ', ' ) }</div> }
								</div>
							</li>
						) ) }
					</ul>
				</Card>
			) }

			<Lockouts canManage={ canManage } ownIp={ data.you.ip } onChange={ changed } notify={ setToast } />

			{ data.targeted.length > 0 && (
				<Card title={ __( 'Accounts targeted in the last 24 hours', 'nsol-security-monitor' ) } subtitle={ __( 'Existing accounts with failed logins. Make sure these users have strong passwords and two-factor authentication.', 'nsol-security-monitor' ) } flush>
					<table className="nsolsm-table">
						<thead>
							<tr>
								<th>{ __( 'User', 'nsol-security-monitor' ) }</th>
								<th>{ __( 'Failed logins', 'nsol-security-monitor' ) }</th>
								<th>{ __( 'From addresses', 'nsol-security-monitor' ) }</th>
								<th>{ __( 'Last attempt', 'nsol-security-monitor' ) }</th>
							</tr>
						</thead>
						<tbody>
							{ data.targeted.map( ( t ) => (
								<tr key={ t.user_id }>
									<td>{ t.login }</td>
									<td>{ formatNumber( t.failures ) }</td>
									<td>{ formatNumber( t.addresses ) }</td>
									<td className="nsolsm-nowrap" title={ formatDateTime( t.last ) }>
										{ formatRelative( t.last ) }
									</td>
								</tr>
							) ) }
						</tbody>
					</table>
				</Card>
			) }

			<Attempts refreshKey={ refreshKey } />
			<Accounts canManage={ canManage } notify={ setToast } />
			<History />
			<Emergency />
		</>
	);
}
