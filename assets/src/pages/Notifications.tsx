import { Fragment, useCallback, useEffect, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { api, errorMessage, type ChannelDelivery, type ChannelName, type NotificationItem, type NotificationsPage, type Severity, type Threshold } from '../lib/api';
import { getConfig } from '../lib/config';
import { formatDateTime, formatRelative } from '../lib/format';
import { Badge, Button, Card, EmptyState, ErrorState, FilterBar, Grid, KpiCard, LoadingState, Notice, PageHeader, Select, SeverityBadge, TextInput, Toast } from '../components/ui';

function channelLabel( c: ChannelName | 'dashboard' ): string {
	return { email: __( 'Email', 'nsol-security-monitor' ), slack: 'Slack', webhook: __( 'Webhook', 'nsol-security-monitor' ), dashboard: __( 'Dashboard', 'nsol-security-monitor' ) }[ c ];
}

function thresholdLabel( t: Threshold ): string {
	return {
		off: __( 'Off', 'nsol-security-monitor' ),
		critical: __( 'Critical only', 'nsol-security-monitor' ),
		high: __( 'High and critical', 'nsol-security-monitor' ),
		warning: __( 'Warning and above', 'nsol-security-monitor' ),
		info: __( 'Everything', 'nsol-security-monitor' ),
	}[ t ];
}

function deliveryTone( s: ChannelDelivery[ 'status' ] ): 'good' | 'warning' | 'danger' | 'neutral' | 'info' {
	return { sent: 'good', pending: 'info', retry: 'warning', failed: 'danger', skipped: 'neutral' }[ s ] as 'good' | 'warning' | 'danger' | 'neutral' | 'info';
}

function deliveryLabel( d: ChannelDelivery ): string {
	switch ( d.status ) {
		case 'sent':
			return __( 'sent', 'nsol-security-monitor' );
		case 'pending':
			return __( 'sending', 'nsol-security-monitor' );
		case 'retry':
			return __( 'will retry', 'nsol-security-monitor' );
		case 'skipped':
			return __( 'not sent', 'nsol-security-monitor' );
		default:
			return __( 'failed', 'nsol-security-monitor' );
	}
}

function settingsUrl( anchor = '' ): string {
	const route = getConfig().routes.settings;
	return route ? route.url + ( anchor ? `#${ anchor }` : '' ) : '';
}

function NotificationRow( props: { n: NotificationItem; canManage: boolean; onStatus: ( n: NotificationItem, s: NotificationItem[ 'status' ] ) => void; onRetry: ( n: NotificationItem ) => void; busy: boolean } ) {
	const { n } = props;
	const [ open, setOpen ] = useState( false );
	const failed = n.channels.some( ( c ) => c.status === 'failed' || c.status === 'skipped' || c.status === 'retry' );
	const long = n.body.length > 220 || n.body.includes( '\n' );
	return (
		<li className={ `nsolsm-notif${ n.status === 'unread' ? ' is-unread' : '' }` }>
			<div className="nsolsm-notif__head">
				<SeverityBadge severity={ n.severity } />
				<strong className="nsolsm-notif__title">{ n.title }</strong>
				{ n.repeats > 1 && (
					<Badge tone="neutral">
						{ /* translators: %d: number of times. */ sprintf( _n( '%d time', '%d times', n.repeats, 'nsol-security-monitor' ), n.repeats ) }
					</Badge>
				) }
				<span className="nsolsm-notif__time" title={ formatDateTime( n.created_at ) }>
					{ formatRelative( n.last_seen_at ) }
				</span>
			</div>
			<div className="nsolsm-table__secondary">{ n.type_label }</div>
			{ n.body && (
				<div className={ `nsolsm-notif__body${ open || ! long ? ' is-open' : '' }` }>
					{ n.body }
				</div>
			) }
			{ long && (
				<button type="button" className="nsolsm-linkbtn" onClick={ () => setOpen( ! open ) } aria-expanded={ open }>
					{ open ? __( 'Show less', 'nsol-security-monitor' ) : __( 'Show more', 'nsol-security-monitor' ) }
				</button>
			) }
			<div className="nsolsm-notif__foot">
				<div className="nsolsm-notif__channels">
					{ n.on_dashboard && <Badge tone="neutral">{ channelLabel( 'dashboard' ) }</Badge> }
					{ n.channels.map( ( c ) => (
						<span key={ c.channel } title={ c.last_error || ( c.sent_at ? formatDateTime( c.sent_at ) : '' ) }>
							<Badge tone={ deliveryTone( c.status ) }>
								{ channelLabel( c.channel ) }: { deliveryLabel( c ) }
							</Badge>
						</span>
					) ) }
				</div>
				<div className="nsolsm-notif__actions">
					{ n.link && (
						<Button size="sm" variant="secondary" href={ n.link }>
							{ __( 'Review', 'nsol-security-monitor' ) }
						</Button>
					) }
					{ n.status === 'unread' ? (
						<Button size="sm" variant="ghost" onClick={ () => props.onStatus( n, 'read' ) } disabled={ props.busy }>
							{ __( 'Mark as read', 'nsol-security-monitor' ) }
						</Button>
					) : (
						<Button size="sm" variant="ghost" onClick={ () => props.onStatus( n, 'unread' ) } disabled={ props.busy }>
							{ __( 'Mark as unread', 'nsol-security-monitor' ) }
						</Button>
					) }
					{ n.status !== 'dismissed' && (
						<Button size="sm" variant="ghost" onClick={ () => props.onStatus( n, 'dismissed' ) } disabled={ props.busy }>
							{ __( 'Dismiss', 'nsol-security-monitor' ) }
						</Button>
					) }
					{ failed && props.canManage && (
						<Button size="sm" variant="ghost" onClick={ () => props.onRetry( n ) } disabled={ props.busy }>
							{ __( 'Send again', 'nsol-security-monitor' ) }
						</Button>
					) }
				</div>
			</div>
			{ n.channels.filter( ( c ) => c.last_error && c.status !== 'sent' ).map( ( c ) => (
				<p key={ c.channel } className="nsolsm-field__error">
					{ channelLabel( c.channel ) }: { c.last_error }
					{ c.retry_at && ` ${ sprintf( /* translators: %s: relative time. */ __( 'Next attempt %s.', 'nsol-security-monitor' ), formatRelative( c.retry_at ) ) }` }
				</p>
			) ) }
		</li>
	);
}

function ChannelsCard( props: { data: NotificationsPage; onChanged: () => void; toast: ( m: string, tone?: 'good' | 'danger' ) => void } ) {
	const { config } = props.data;
	const [ slackUrl, setSlackUrl ] = useState( '' );
	const [ hookUrl, setHookUrl ] = useState( '' );
	const [ secret, setSecret ] = useState( '' );
	const [ busy, setBusy ] = useState( '' );
	const [ error, setError ] = useState( '' );

	const run = async ( key: string, fn: () => Promise< void > ) => {
		setBusy( key );
		setError( '' );
		try {
			await fn();
		} catch ( e ) {
			setError( errorMessage( e ) );
		} finally {
			setBusy( '' );
		}
	};

	const test = ( channel: ChannelName ) =>
		run( `test-${ channel }`, async () => {
			const r = await api.notificationTest( channel );
			props.toast( r.message );
			props.onChanged();
		} );

	return (
		<Card title={ __( 'Channels', 'nsol-security-monitor' ) } subtitle={ __( 'Where alerts are delivered. Severity thresholds, recipients and what is included are set under Settings > Notifications.', 'nsol-security-monitor' ) } actions={ <Button size="sm" variant="secondary" href={ settingsUrl( 'nsolsm-section-notifications' ) }>{ __( 'Notification settings', 'nsol-security-monitor' ) }</Button> }>
			{ error && <Notice tone="danger">{ error }</Notice> }
			<div className="nsolsm-channels">
				<div className="nsolsm-channel">
					<div className="nsolsm-channel__head">
						<strong>{ channelLabel( 'email' ) }</strong>
						<Badge tone={ config.email === 'off' ? 'neutral' : 'good' }>{ thresholdLabel( config.email ) }</Badge>
					</div>
					<p className="nsolsm-muted">
						{ config.recipients.length > 0
							? sprintf( /* translators: %s: email addresses. */ __( 'Sent to %s.', 'nsol-security-monitor' ), config.recipients.join( ', ' ) )
							: __( 'No valid recipient. Add one under Settings > Notifications.', 'nsol-security-monitor' ) }
					</p>
					<Button size="sm" onClick={ () => test( 'email' ) } busy={ busy === 'test-email' } disabled={ !! busy }>
						{ __( 'Send test email', 'nsol-security-monitor' ) }
					</Button>
				</div>

				<div className="nsolsm-channel">
					<div className="nsolsm-channel__head">
						<strong>Slack</strong>
						<Badge tone={ config.channels.slack.configured ? 'good' : 'neutral' }>
							{ config.channels.slack.configured ? thresholdLabel( config.slack ) : __( 'Not set up', 'nsol-security-monitor' ) }
						</Badge>
					</div>
					{ config.channels.slack.unreadable && <Notice tone="warning">{ __( 'The saved Slack address can no longer be decrypted (the site keys changed). Enter it again.', 'nsol-security-monitor' ) }</Notice> }
					{ config.channels.slack.configured ? (
						<Fragment>
							<p className="nsolsm-muted">
								<code>{ config.channels.slack.hint }</code>
							</p>
							<div className="nsolsm-row">
								<Button size="sm" onClick={ () => test( 'slack' ) } busy={ busy === 'test-slack' } disabled={ !! busy }>
									{ __( 'Send test', 'nsol-security-monitor' ) }
								</Button>
								<Button size="sm" variant="ghost" disabled={ !! busy } onClick={ () => run( 'slack-remove', async () => { await api.removeChannel( 'slack' ); props.onChanged(); } ) }>
									{ __( 'Remove', 'nsol-security-monitor' ) }
								</Button>
							</div>
						</Fragment>
					) : (
						<Fragment>
							<p className="nsolsm-muted">{ __( 'Create an incoming webhook in Slack (Apps > Incoming WebHooks) and paste its address. It is stored encrypted and never shown again.', 'nsol-security-monitor' ) }</p>
							<TextInput label={ __( 'Incoming webhook URL', 'nsol-security-monitor' ) } value={ slackUrl } onChange={ setSlackUrl } placeholder="https://hooks.slack.com/services/…" type="url" />
							<Button size="sm" variant="primary" disabled={ ! slackUrl || !! busy } busy={ busy === 'slack' } onClick={ () => run( 'slack', async () => { await api.setChannel( 'slack', slackUrl ); setSlackUrl( '' ); props.toast( __( 'Slack saved. Send a test to check it.', 'nsol-security-monitor' ) ); props.onChanged(); } ) }>
								{ __( 'Save', 'nsol-security-monitor' ) }
							</Button>
						</Fragment>
					) }
				</div>

				<div className="nsolsm-channel">
					<div className="nsolsm-channel__head">
						<strong>{ channelLabel( 'webhook' ) }</strong>
						<Badge tone={ config.channels.webhook.configured ? 'good' : 'neutral' }>
							{ config.channels.webhook.configured ? thresholdLabel( config.webhook ) : __( 'Not set up', 'nsol-security-monitor' ) }
						</Badge>
					</div>
					{ secret && (
						<Notice tone="warning" title={ __( 'Signing secret (shown once)', 'nsol-security-monitor' ) } onDismiss={ () => setSecret( '' ) }>
							<code className="nsolsm-secret">{ secret }</code>
							<p>{ __( 'Copy it into the receiving system now. Each request carries X-NSOLSM-Timestamp and X-NSOLSM-Signature: sha256=HMAC-SHA256(secret, timestamp + "." + body). Reject requests whose signature does not match or whose timestamp is more than five minutes old.', 'nsol-security-monitor' ) }</p>
						</Notice>
					) }
					{ config.channels.webhook.unreadable && <Notice tone="warning">{ __( 'The saved webhook can no longer be decrypted (the site keys changed). Enter it again.', 'nsol-security-monitor' ) }</Notice> }
					{ config.channels.webhook.configured ? (
						<Fragment>
							<p className="nsolsm-muted">
								{ sprintf( /* translators: %s: host name. */ __( 'Posts JSON to %s.', 'nsol-security-monitor' ), config.channels.webhook.hint ) }
							</p>
							<div className="nsolsm-row">
								<Button size="sm" onClick={ () => test( 'webhook' ) } busy={ busy === 'test-webhook' } disabled={ !! busy }>
									{ __( 'Send test', 'nsol-security-monitor' ) }
								</Button>
								<Button size="sm" variant="ghost" disabled={ !! busy } onClick={ () => run( 'webhook-remove', async () => { await api.removeChannel( 'webhook' ); setSecret( '' ); props.onChanged(); } ) }>
									{ __( 'Remove', 'nsol-security-monitor' ) }
								</Button>
							</div>
						</Fragment>
					) : (
						<Fragment>
							<p className="nsolsm-muted">{ __( 'Sends a signed JSON request to a monitoring tool or automation service. Public HTTPS addresses only; addresses in private networks are refused.', 'nsol-security-monitor' ) }</p>
							<TextInput label={ __( 'HTTPS URL', 'nsol-security-monitor' ) } value={ hookUrl } onChange={ setHookUrl } placeholder="https://" type="url" />
							<Button size="sm" variant="primary" disabled={ ! hookUrl || !! busy } busy={ busy === 'webhook' } onClick={ () => run( 'webhook', async () => { const r = await api.setChannel( 'webhook', hookUrl ); setHookUrl( '' ); setSecret( r.secret ); props.onChanged(); } ) }>
								{ __( 'Save', 'nsol-security-monitor' ) }
							</Button>
						</Fragment>
					) }
				</div>
			</div>
			<p className="nsolsm-muted nsolsm-mt">
				{ config.external === 'summary'
					? __( 'Slack and webhooks receive a summary only (alert type, severity, site and link), never user names, IP addresses or file paths.', 'nsol-security-monitor' )
					: __( 'Slack and webhooks receive the full description, which can name users, files and plugins.', 'nsol-security-monitor' ) }{ ' ' }
				{ __( 'Failed deliveries are retried after 5 minutes, 30 minutes and 2 hours.', 'nsol-security-monitor' ) }
			</p>
		</Card>
	);
}

export function Notifications() {
	const canManage = getConfig().caps.manage;
	const [ data, setData ] = useState< NotificationsPage | null >( null );
	const [ error, setError ] = useState( '' );
	const [ status, setStatus ] = useState( 'active' );
	const [ type, setType ] = useState( '' );
	const [ severity, setSeverity ] = useState( '' );
	const [ page, setPage ] = useState( 1 );
	const [ busy, setBusy ] = useState( false );
	const [ toast, setToast ] = useState< { message: string; tone: 'good' | 'danger' } | null >( null );
	const seq = useRef( 0 );

	const load = useCallback( () => {
		const mine = ++seq.current;
		setError( '' );
		api.notifications( { status, type, severity, page } )
			.then( ( d ) => {
				if ( mine === seq.current ) {
					setData( d );
				}
			} )
			.catch( ( e ) => mine === seq.current && setError( errorMessage( e ) ) );
	}, [ status, type, severity, page ] );

	useEffect( () => {
		load();
	}, [ load ] );

	const notify = useCallback( ( message: string, tone: 'good' | 'danger' = 'good' ) => setToast( { message, tone } ), [] );

	const act = async ( fn: () => Promise< unknown >, done?: string ) => {
		setBusy( true );
		try {
			await fn();
			if ( done ) {
				notify( done );
			}
			load();
		} catch ( e ) {
			notify( errorMessage( e ), 'danger' );
		} finally {
			setBusy( false );
		}
	};

	if ( error && ! data ) {
		return <ErrorState message={ error } onRetry={ load } />;
	}
	if ( ! data ) {
		return <LoadingState />;
	}

	const unreadTotal = Object.values( data.unread ).reduce( ( a, b ) => a + b, 0 );
	const pages = Math.max( 1, Math.ceil( data.total / data.per_page ) );
	const severityOptions: { value: string; label: string }[] = [
		{ value: '', label: __( 'Any severity', 'nsol-security-monitor' ) },
		{ value: 'warning', label: __( 'Warning and above', 'nsol-security-monitor' ) },
		{ value: 'high', label: __( 'High and above', 'nsol-security-monitor' ) },
		{ value: 'critical', label: __( 'Critical', 'nsol-security-monitor' ) },
	];
	const unreadKpi = ( s: Severity, label: string, tone: 'danger' | 'warning' | 'info' ) => <KpiCard label={ label } value={ data.unread[ s ] } tone={ data.unread[ s ] > 0 ? tone : 'neutral' } />;

	return (
		<Fragment>
			<PageHeader
				title={ __( 'Notifications', 'nsol-security-monitor' ) }
				description={ sprintf(
					/* translators: %d: days. */
					__( 'Security alerts raised by NSOL Security Monitor and where they were delivered. Repeats of the same alert are combined. History is kept for %d days.', 'nsol-security-monitor' ),
					data.retention_days
				) }
				actions={
					unreadTotal > 0 ? (
						<Button variant="secondary" disabled={ busy } onClick={ () => act( () => api.notificationStatus( [], 'read', true ), __( 'All notifications marked as read.', 'nsol-security-monitor' ) ) }>
							{ __( 'Mark all as read', 'nsol-security-monitor' ) }
						</Button>
					) : undefined
				}
			/>
			<Grid cols={ 4 }>
				{ unreadKpi( 'critical', __( 'Unread critical', 'nsol-security-monitor' ), 'danger' ) }
				{ unreadKpi( 'high', __( 'Unread high', 'nsol-security-monitor' ), 'danger' ) }
				{ unreadKpi( 'warning', __( 'Unread warnings', 'nsol-security-monitor' ), 'warning' ) }
				<KpiCard
					label={ __( 'Email alerts', 'nsol-security-monitor' ) }
					value={ thresholdLabel( data.config.email ) }
					hint={ sprintf( /* translators: %s: threshold. */ __( 'Dashboard: %s', 'nsol-security-monitor' ), thresholdLabel( data.config.dashboard ) ) }
				/>
			</Grid>

			{ canManage && <ChannelsCard data={ data } onChanged={ load } toast={ notify } /> }

			<Card title={ __( 'History', 'nsol-security-monitor' ) } flush>
				<FilterBar
					active={ status !== 'active' || type !== '' || severity !== '' }
					onReset={ () => {
						setStatus( 'active' );
						setType( '' );
						setSeverity( '' );
						setPage( 1 );
					} }
				>
					<Select
						label={ __( 'Show', 'nsol-security-monitor' ) }
						value={ status }
						onChange={ ( v ) => {
							setStatus( v );
							setPage( 1 );
						} }
						options={ [
							{ value: 'active', label: __( 'Not dismissed', 'nsol-security-monitor' ) },
							{ value: 'unread', label: __( 'Unread', 'nsol-security-monitor' ) },
							{ value: 'read', label: __( 'Read', 'nsol-security-monitor' ) },
							{ value: 'dismissed', label: __( 'Dismissed', 'nsol-security-monitor' ) },
							{ value: '', label: __( 'All', 'nsol-security-monitor' ) },
						] }
					/>
					<Select
						label={ __( 'Type', 'nsol-security-monitor' ) }
						value={ type }
						onChange={ ( v ) => {
							setType( v );
							setPage( 1 );
						} }
						options={ [ { value: '', label: __( 'All types', 'nsol-security-monitor' ) }, ...Object.entries( data.types ).map( ( [ value, label ] ) => ( { value, label } ) ) ] }
					/>
					<Select
						label={ __( 'Severity', 'nsol-security-monitor' ) }
						value={ severity }
						onChange={ ( v ) => {
							setSeverity( v );
							setPage( 1 );
						} }
						options={ severityOptions }
					/>
				</FilterBar>
				{ data.items.length === 0 ? (
					<EmptyState
						title={ __( 'No notifications', 'nsol-security-monitor' ) }
						description={ __( 'Alerts appear here when NSOL Security Monitor detects something at or above the dashboard severity you chose. Quiet is good.', 'nsol-security-monitor' ) }
					/>
				) : (
					<ul className="nsolsm-notifs">
						{ data.items.map( ( n ) => (
							<NotificationRow
								key={ n.id }
								n={ n }
								canManage={ canManage }
								busy={ busy }
								onStatus={ ( item, s ) => act( () => api.notificationStatus( [ item.id ], s ) ) }
								onRetry={ ( item ) => act( () => api.notificationRetry( item.id ), __( 'Delivery attempted again.', 'nsol-security-monitor' ) ) }
							/>
						) ) }
					</ul>
				) }
				{ pages > 1 && (
					<div className="nsolsm-pager">
						<Button size="sm" variant="ghost" disabled={ page <= 1 } onClick={ () => setPage( page - 1 ) }>
							{ __( 'Newer', 'nsol-security-monitor' ) }
						</Button>
						<span className="nsolsm-muted">{ sprintf( /* translators: 1: page, 2: pages. */ __( 'Page %1$d of %2$d', 'nsol-security-monitor' ), page, pages ) }</span>
						<Button size="sm" variant="ghost" disabled={ page >= pages } onClick={ () => setPage( page + 1 ) }>
							{ __( 'Older', 'nsol-security-monitor' ) }
						</Button>
					</div>
				) }
			</Card>
			{ toast && <Toast message={ toast.message } tone={ toast.tone } onDone={ () => setToast( null ) } /> }
		</Fragment>
	);
}
