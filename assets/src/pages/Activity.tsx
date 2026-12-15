import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { api, errorMessage, type EventFacets, type EventSummary, type SecurityEvent } from '../lib/api';
import { getConfig } from '../lib/config';
import { formatDateTime, formatNumber, formatRelative } from '../lib/format';
import {
	ActivityIcon,
	AlertIcon,
	Badge,
	Button,
	Card,
	DailyBars,
	EmptyState,
	ErrorState,
	FilterBar,
	Grid,
	KpiCard,
	LoadingState,
	Notice,
	PageHeader,
	Select,
	SeverityBadge,
	ShieldIcon,
	TextInput,
	UserIcon,
	severityLabel,
} from '../components/ui';

interface Filters {
	category: string;
	type: string;
	severity: string;
	result: string;
	user: string;
	ip: string;
	search: string;
	from: string;
	to: string;
	object_type: string;
	object_id: string;
}

const EMPTY: Filters = { category: '', type: '', severity: '', result: '', user: '', ip: '', search: '', from: '', to: '', object_type: '', object_id: '' };
const KEYS = Object.keys( EMPTY ) as ( keyof Filters )[];

/** Filters can arrive in the page URL (links from other screens) and are kept there, so a view can be bookmarked or shared. */
function filtersFromUrl(): Filters {
	const params = new URLSearchParams( window.location.search );
	const f = { ...EMPTY };
	KEYS.forEach( ( k ) => {
		const v = params.get( k );
		if ( v ) {
			f[ k ] = v.slice( 0, 191 );
		}
	} );
	return f;
}

function filtersToUrl( f: Filters ) {
	const url = new URL( window.location.href );
	KEYS.forEach( ( k ) => ( f[ k ] ? url.searchParams.set( k, f[ k ] ) : url.searchParams.delete( k ) ) );
	window.history.replaceState( null, '', url.toString() );
}

function toQuery( f: Filters ): Record< string, string > {
	return {
		...f,
		// Date inputs give local dates; send day bounds as ISO so the server converts to UTC.
		from: f.from ? new Date( `${ f.from }T00:00:00` ).toISOString() : '',
		to: f.to ? new Date( `${ f.to }T23:59:59` ).toISOString() : '',
	};
}

function localDate( daysAgo: number ): string {
	const d = new Date( Date.now() - daysAgo * 86400000 );
	return `${ d.getFullYear() }-${ String( d.getMonth() + 1 ).padStart( 2, '0' ) }-${ String( d.getDate() ).padStart( 2, '0' ) }`;
}

function dayLabel( iso: string ): string {
	const d = new Date( iso );
	const key = localDate( 0 );
	const day = `${ d.getFullYear() }-${ String( d.getMonth() + 1 ).padStart( 2, '0' ) }-${ String( d.getDate() ).padStart( 2, '0' ) }`;
	if ( day === key ) {
		return __( 'Today', 'nsol-security-monitor' );
	}
	if ( day === localDate( 1 ) ) {
		return __( 'Yesterday', 'nsol-security-monitor' );
	}
	return d.toLocaleDateString( undefined, { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' } );
}

function dayKey( iso: string ): string {
	const d = new Date( iso );
	return `${ d.getFullYear() }-${ d.getMonth() }-${ d.getDate() }`;
}

const RANGES: { id: string; label: string; days: number }[] = [
	{ id: '1', label: __( '24 hours', 'nsol-security-monitor' ), days: 1 },
	{ id: '7', label: __( '7 days', 'nsol-security-monitor' ), days: 7 },
	{ id: '30', label: __( '30 days', 'nsol-security-monitor' ), days: 30 },
	{ id: '90', label: __( '90 days', 'nsol-security-monitor' ), days: 90 },
];

export function Activity() {
	const initial = useMemo( filtersFromUrl, [] );
	const [ filters, setFilters ] = useState< Filters >( initial );
	const [ applied, setApplied ] = useState< Filters >( initial );
	const [ items, setItems ] = useState< SecurityEvent[] >( [] );
	const [ cursor, setCursor ] = useState< number | null >( null );
	const [ hasMore, setHasMore ] = useState( false );
	const [ loading, setLoading ] = useState( true );
	const [ loadingMore, setLoadingMore ] = useState( false );
	const [ error, setError ] = useState< string | null >( null );
	const [ facets, setFacets ] = useState< EventFacets | null >( null );
	const [ summary, setSummary ] = useState< EventSummary | null >( null );
	const [ expanded, setExpanded ] = useState< number | null >( null );
	// Only the newest request may update the screen; older responses that arrive late are ignored.
	const seq = useRef( 0 );

	useEffect( () => {
		api.eventFacets().then( setFacets ).catch( () => setFacets( null ) );
	}, [] );

	const load = useCallback( ( f: Filters ) => {
		setLoading( true );
		setError( null );
		setExpanded( null );
		filtersToUrl( f );
		const q = toQuery( f );
		const mine = ++seq.current;
		api.events( { ...q, per_page: 50 } )
			.then( ( page ) => {
				if ( mine !== seq.current ) {
					return;
				}
				setItems( page.items );
				setCursor( page.next_cursor );
				setHasMore( page.has_more );
			} )
			.catch( ( e: unknown ) => mine === seq.current && setError( errorMessage( e ) ) )
			.finally( () => mine === seq.current && setLoading( false ) );
		// The range of the chart follows the date filter (30 days by default, at most 90).
		const days = f.from ? Math.min( 90, Math.max( 7, Math.ceil( ( Date.now() - new Date( `${ f.from }T00:00:00` ).getTime() ) / 86400000 ) + 1 ) ) : 30;
		api.eventSummary( { ...q, days } )
			.then( ( s ) => mine === seq.current && setSummary( s ) )
			.catch( () => mine === seq.current && setSummary( null ) );
	}, [] );

	useEffect( () => {
		load( applied );
	}, [ applied, load ] );

	const loadMore = () => {
		if ( ! cursor ) {
			return;
		}
		setLoadingMore( true );
		const mine = seq.current;
		api.events( { ...toQuery( applied ), per_page: 50, before_id: cursor } )
			.then( ( page ) => {
				if ( mine !== seq.current ) {
					return;
				}
				setItems( ( prev ) => [ ...prev, ...page.items ] );
				setCursor( page.next_cursor );
				setHasMore( page.has_more );
			} )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => setLoadingMore( false ) );
	};

	const set = ( key: keyof Filters ) => ( v: string ) =>
		setFilters( ( prev ) => ( { ...prev, [ key ]: v, ...( key === 'category' ? { type: '' } : {} ) } ) );
	/** Apply one or more filter values immediately (pivots from rows and summaries). */
	const pivot = ( patch: Partial< Filters > ) => {
		const next = { ...applied, ...patch };
		setFilters( next );
		setApplied( next );
		window.scrollTo( { top: 0, behavior: 'smooth' } );
	};
	const active = JSON.stringify( applied ) !== JSON.stringify( EMPTY );
	const range = RANGES.find( ( r ) => applied.from === localDate( r.days - 1 ) && ! applied.to )?.id ?? '';

	const types = ( facets?.types ?? [] ).filter( ( t ) => ! filters.category || t.category === filters.category );

	const exportUrl = ( format: 'csv' | 'json' ) => {
		if ( ! facets?.export ) {
			return '';
		}
		const url = new URL( facets.export.url );
		url.searchParams.set( 'action', facets.export.action );
		url.searchParams.set( '_wpnonce', facets.export.nonce );
		url.searchParams.set( 'format', format );
		Object.entries( toQuery( applied ) ).forEach( ( [ k, v ] ) => v && url.searchParams.set( k, v ) );
		return url.toString();
	};

	// Group rows by local day for the timeline.
	const groups: { key: string; label: string; rows: SecurityEvent[] }[] = [];
	items.forEach( ( e ) => {
		const k = dayKey( e.created_at );
		const last = groups[ groups.length - 1 ];
		if ( last && last.key === k ) {
			last.rows.push( e );
		} else {
			groups.push( { key: k, label: dayLabel( e.created_at ), rows: [ e ] } );
		}
	} );

	return (
		<>
			<PageHeader
				title={ __( 'Activity log', 'nsol-security-monitor' ) }
				description={ __( 'A timeline of security-relevant events on this site: logins, account and role changes, plugins and themes, important settings, scans, file changes, quarantine and suspicious requests. Passwords and secrets are never logged.', 'nsol-security-monitor' ) }
				actions={
					facets?.export && (
						<>
							<Button href={ exportUrl( 'csv' ) }>{ __( 'Export CSV', 'nsol-security-monitor' ) }</Button>
							<Button variant="ghost" href={ exportUrl( 'json' ) }>
								{ __( 'Export JSON', 'nsol-security-monitor' ) }
							</Button>
						</>
					)
				}
			/>

			<SummaryPanel summary={ summary } onPivot={ pivot } />

			<Card flush>
				<div className="nsolsm-activity__ranges">
					<div className="nsolsm-segmented" role="group" aria-label={ __( 'Time range', 'nsol-security-monitor' ) }>
						{ RANGES.map( ( r ) => (
							<button
								key={ r.id }
								type="button"
								className={ `nsolsm-segmented__btn${ range === r.id ? ' is-active' : '' }` }
								aria-pressed={ range === r.id }
								onClick={ () => pivot( { from: localDate( r.days - 1 ), to: '' } ) }
							>
								{ r.label }
							</button>
						) ) }
						<button
							type="button"
							className={ `nsolsm-segmented__btn${ ! applied.from && ! applied.to ? ' is-active' : '' }` }
							aria-pressed={ ! applied.from && ! applied.to }
							onClick={ () => pivot( { from: '', to: '' } ) }
						>
							{ __( 'All', 'nsol-security-monitor' ) }
						</button>
					</div>
					{ applied.object_type && (
						<span className="nsolsm-chip">
							{ sprintf(
								/* translators: 1: object type, 2: object id */
								__( 'About %1$s: %2$s', 'nsol-security-monitor' ),
								applied.object_type,
								applied.object_id || __( 'any', 'nsol-security-monitor' )
							) }
							<button type="button" className="nsolsm-chip__x" aria-label={ __( 'Remove this filter', 'nsol-security-monitor' ) } onClick={ () => pivot( { object_type: '', object_id: '' } ) }>
								×
							</button>
						</span>
					) }
				</div>
				<form
					onSubmit={ ( e ) => {
						e.preventDefault();
						setApplied( filters );
					} }
				>
					<FilterBar
						active={ active }
						onReset={ () => {
							setFilters( EMPTY );
							setApplied( EMPTY );
						} }
					>
						<Select
							label={ __( 'Category', 'nsol-security-monitor' ) }
							value={ filters.category }
							onChange={ set( 'category' ) }
							options={ [ { value: '', label: __( 'All categories', 'nsol-security-monitor' ) }, ...( facets?.categories ?? [] ) ] }
						/>
						<Select
							label={ __( 'Event type', 'nsol-security-monitor' ) }
							value={ filters.type }
							onChange={ set( 'type' ) }
							options={ [ { value: '', label: __( 'All types', 'nsol-security-monitor' ) }, ...types.map( ( t ) => ( { value: t.value, label: t.label } ) ) ] }
						/>
						<Select
							label={ __( 'Minimum severity', 'nsol-security-monitor' ) }
							value={ filters.severity }
							onChange={ set( 'severity' ) }
							options={ [
								{ value: '', label: __( 'Any', 'nsol-security-monitor' ) },
								...( [ 'info', 'warning', 'high', 'critical' ] as const ).map( ( s ) => ( { value: s, label: severityLabel( s ) } ) ),
							] }
						/>
						<Select
							label={ __( 'Result', 'nsol-security-monitor' ) }
							value={ filters.result }
							onChange={ set( 'result' ) }
							options={ [
								{ value: '', label: __( 'Any', 'nsol-security-monitor' ) },
								{ value: 'success', label: __( 'Success', 'nsol-security-monitor' ) },
								{ value: 'failure', label: __( 'Failure', 'nsol-security-monitor' ) },
								{ value: 'blocked', label: __( 'Blocked', 'nsol-security-monitor' ) },
								{ value: 'info', label: __( 'Info', 'nsol-security-monitor' ) },
							] }
						/>
						<TextInput label={ __( 'User', 'nsol-security-monitor' ) } value={ filters.user } onChange={ set( 'user' ) } placeholder={ __( 'Username, email or ID', 'nsol-security-monitor' ) } />
						<TextInput label={ __( 'IP address', 'nsol-security-monitor' ) } value={ filters.ip } onChange={ set( 'ip' ) } placeholder="203.0.113.7" />
						<TextInput label={ __( 'From', 'nsol-security-monitor' ) } type="date" value={ filters.from } onChange={ set( 'from' ) } />
						<TextInput label={ __( 'To', 'nsol-security-monitor' ) } type="date" value={ filters.to } onChange={ set( 'to' ) } />
						<TextInput label={ __( 'Search', 'nsol-security-monitor' ) } value={ filters.search } onChange={ set( 'search' ) } placeholder={ __( 'Description or object', 'nsol-security-monitor' ) } />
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
						title={ active ? __( 'No events match these filters', 'nsol-security-monitor' ) : __( 'No events recorded yet', 'nsol-security-monitor' ) }
						description={ active ? __( 'Try widening the date range or clearing filters.', 'nsol-security-monitor' ) : __( 'Logins, user changes and plugin activity will appear here as they happen.', 'nsol-security-monitor' ) }
					/>
				) }
				{ ! loading && ! error && items.length > 0 && (
					<>
						<table className="nsolsm-table nsolsm-table--interactive nsolsm-timeline">
							<thead>
								<tr>
									<th>{ __( 'Time', 'nsol-security-monitor' ) }</th>
									<th>{ __( 'Severity', 'nsol-security-monitor' ) }</th>
									<th>{ __( 'Event', 'nsol-security-monitor' ) }</th>
									<th>{ __( 'User', 'nsol-security-monitor' ) }</th>
									<th>{ __( 'IP address', 'nsol-security-monitor' ) }</th>
									<th>{ __( 'Result', 'nsol-security-monitor' ) }</th>
								</tr>
							</thead>
							{ groups.map( ( g ) => (
								<tbody key={ g.key }>
									<tr className="nsolsm-timeline__day">
										<th colSpan={ 6 } scope="rowgroup">
											{ g.label }
											<span className="nsolsm-muted">
												{ ' · ' }
												{ sprintf(
													/* translators: %d: number of events */
													_n( '%d event', '%d events', g.rows.length, 'nsol-security-monitor' ),
													g.rows.length
												) }
												{ hasMore && g === groups[ groups.length - 1 ] ? ` ${ __( '(more below)', 'nsol-security-monitor' ) }` : '' }
											</span>
										</th>
									</tr>
									{ g.rows.map( ( e ) => (
										<Fragment key={ e.id }>
											<tr
												className={ `nsolsm-sev-row nsolsm-sev-row--${ e.severity }${ expanded === e.id ? ' is-expanded' : '' }` }
												onClick={ () => setExpanded( expanded === e.id ? null : e.id ) }
												tabIndex={ 0 }
												onKeyDown={ ( ev ) => {
													if ( ev.key === 'Enter' || ev.key === ' ' ) {
														ev.preventDefault();
														setExpanded( expanded === e.id ? null : e.id );
													}
												} }
												aria-expanded={ expanded === e.id }
											>
												<td className="nsolsm-nowrap" title={ formatDateTime( e.created_at ) }>
													{ new Date( e.created_at ).toLocaleTimeString( undefined, { hour: '2-digit', minute: '2-digit' } ) }
													<div className="nsolsm-table__secondary">{ formatRelative( e.created_at ) }</div>
												</td>
												<td>
													<SeverityBadge severity={ e.severity } />
												</td>
												<td>
													<div className="nsolsm-table__primary">{ e.label }</div>
													<div className="nsolsm-table__secondary">{ e.message }</div>
												</td>
												<td>{ e.user ? e.user.login : e.user_id ? `#${ e.user_id }` : <span className="nsolsm-muted">-</span> }</td>
												<td className="nsolsm-mono">{ e.ip || <span className="nsolsm-muted">-</span> }</td>
												<td>
													<ResultBadge result={ e.result } />
												</td>
											</tr>
											{ expanded === e.id && (
												<tr className="nsolsm-table__detail">
													<td colSpan={ 6 }>
														<EventDetail event={ e } onPivot={ pivot } />
													</td>
												</tr>
											) }
										</Fragment>
									) ) }
								</tbody>
							) ) }
						</table>
						{ hasMore && (
							<div className="nsolsm-loadmore">
								<Button onClick={ loadMore } busy={ loadingMore }>
									{ __( 'Load older events', 'nsol-security-monitor' ) }
								</Button>
							</div>
						) }
					</>
				) }
			</Card>

			<RetentionCard facets={ facets } />
		</>
	);
}

function SummaryPanel( props: { summary: EventSummary | null; onPivot: ( p: Partial< Filters > ) => void } ) {
	const s = props.summary;
	if ( ! s ) {
		return null;
	}
	return (
		<Card
			title={ __( 'Overview of the selected events', 'nsol-security-monitor' ) }
			subtitle={
				s.first && s.last
					? sprintf(
							/* translators: 1: first event time, 2: last event time */
							__( 'From %1$s to %2$s. Click a value to filter by it.', 'nsol-security-monitor' ),
							formatDateTime( s.first ),
							formatDateTime( s.last )
					  )
					: __( 'No events in this selection.', 'nsol-security-monitor' )
			}
		>
			<Grid cols={ 4 }>
				<KpiCard label={ __( 'Events', 'nsol-security-monitor' ) } value={ formatNumber( s.total ) } icon={ <ActivityIcon /> } />
				<KpiCard
					label={ __( 'Warning or higher', 'nsol-security-monitor' ) }
					value={ formatNumber( s.elevated ) }
					tone={ s.by_severity.critical > 0 ? 'danger' : s.elevated > 0 ? 'warning' : 'neutral' }
					hint={ s.by_severity.critical > 0 ? sprintf( /* translators: %d: count */ __( '%d critical', 'nsol-security-monitor' ), s.by_severity.critical ) : undefined }
					icon={ <AlertIcon /> }
				/>
				<KpiCard label={ __( 'Failed or blocked', 'nsol-security-monitor' ) } value={ formatNumber( s.failed ) } tone={ s.failed > 0 ? 'warning' : 'neutral' } icon={ <ShieldIcon /> } />
				<KpiCard
					label={ __( 'Users and addresses', 'nsol-security-monitor' ) }
					value={ `${ formatNumber( s.users ) } / ${ formatNumber( s.ips ) }` }
					hint={ __( 'Distinct users / IP addresses', 'nsol-security-monitor' ) }
					icon={ <UserIcon /> }
				/>
			</Grid>
			{ s.total > 0 && (
				<div className="nsolsm-activity__summary">
					<div className="nsolsm-activity__chart">
						<DailyBars data={ s.daily } />
					</div>
					<div className="nsolsm-activity__tops">
						<TopList
							title={ __( 'Most frequent events', 'nsol-security-monitor' ) }
							rows={ s.top_types.map( ( t ) => ( { key: t.type, label: t.label, count: t.count, onClick: () => props.onPivot( { type: t.type, category: '' } ) } ) ) }
						/>
						<TopList
							title={ __( 'Most active IP addresses', 'nsol-security-monitor' ) }
							mono
							rows={ s.top_ips.map( ( t ) => ( {
								key: t.ip,
								label: t.ip,
								count: t.count,
								note: t.failed > 0 ? sprintf( /* translators: %d: count */ __( '%d failed', 'nsol-security-monitor' ), t.failed ) : '',
								onClick: () => props.onPivot( { ip: t.ip } ),
							} ) ) }
						/>
						<TopList
							title={ __( 'Most active users', 'nsol-security-monitor' ) }
							rows={ s.top_users.map( ( t ) => ( {
								key: String( t.user_id ),
								label: t.user ? t.user.login : `#${ t.user_id }`,
								count: t.count,
								onClick: () => props.onPivot( { user: t.user ? t.user.login : `#${ t.user_id }` } ),
							} ) ) }
						/>
					</div>
				</div>
			) }
		</Card>
	);
}

function TopList( props: { title: string; mono?: boolean; rows: { key: string; label: string; count: number; note?: string; onClick: () => void }[] } ) {
	return (
		<div className="nsolsm-toplist">
			<h3 className="nsolsm-toplist__title">{ props.title }</h3>
			{ props.rows.length === 0 ? (
				<p className="nsolsm-muted">{ __( 'None', 'nsol-security-monitor' ) }</p>
			) : (
				<ul>
					{ props.rows.map( ( r ) => (
						<li key={ r.key }>
							<button type="button" className={ `nsolsm-linkbtn${ props.mono ? ' nsolsm-mono' : '' }` } onClick={ r.onClick }>
								{ r.label }
							</button>
							<span className="nsolsm-muted">
								{ formatNumber( r.count ) }
								{ r.note ? ` · ${ r.note }` : '' }
							</span>
						</li>
					) ) }
				</ul>
			) }
		</div>
	);
}

function RetentionCard( props: { facets: EventFacets | null } ) {
	const f = props.facets;
	if ( ! f ) {
		return null;
	}
	const routes = getConfig().routes;
	const ip =
		f.privacy.ip_storage === 'none'
			? __( 'IP addresses are not stored.', 'nsol-security-monitor' )
			: f.privacy.ip_storage === 'anonymized'
			? __( 'IP addresses are stored anonymized (last part removed).', 'nsol-security-monitor' )
			: __( 'Full IP addresses are stored.', 'nsol-security-monitor' );
	return (
		<Card
			title={ __( 'Retention and privacy', 'nsol-security-monitor' ) }
			actions={ routes.settings && <Button href={ routes.settings.url }>{ __( 'Change in Settings', 'nsol-security-monitor' ) }</Button> }
		>
			<dl className="nsolsm-finding__facts">
				<dt>{ __( 'Kept for', 'nsol-security-monitor' ) }</dt>
				<dd>
					{ f.retention.important_days > f.retention.days
						? sprintf(
								/* translators: 1: days, 2: days */
								__( '%1$d days; high and critical events %2$d days', 'nsol-security-monitor' ),
								f.retention.days,
								f.retention.important_days
						  )
						: sprintf( /* translators: %d: days */ __( '%d days', 'nsol-security-monitor' ), f.retention.days ) }
				</dd>
				<dt>{ __( 'Stored events', 'nsol-security-monitor' ) }</dt>
				<dd>
					{ formatNumber( f.retention.total ) }
					{ f.retention.oldest &&
						` · ${ sprintf( /* translators: %s: date */ __( 'oldest from %s', 'nsol-security-monitor' ), formatDateTime( f.retention.oldest ) ) }` }
				</dd>
				<dt>{ __( 'Last clean-up', 'nsol-security-monitor' ) }</dt>
				<dd>{ f.retention.last_maintenance ? formatRelative( f.retention.last_maintenance ) : __( 'Not run yet', 'nsol-security-monitor' ) }</dd>
				<dt>{ __( 'Stored details', 'nsol-security-monitor' ) }</dt>
				<dd>
					{ ip }{ ' ' }
					{ f.privacy.user_agent ? __( 'Browser user agents are stored.', 'nsol-security-monitor' ) : __( 'Browser user agents are not stored.', 'nsol-security-monitor' ) }
				</dd>
				<dt>{ __( 'Probing detection', 'nsol-security-monitor' ) }</dt>
				<dd>{ f.privacy.probes ? __( 'On', 'nsol-security-monitor' ) : __( 'Off', 'nsol-security-monitor' ) }</dd>
			</dl>
			<Notice tone="info" title={ __( 'Never logged', 'nsol-security-monitor' ) }>
				{ __( 'Passwords, two-factor codes and secrets, form contents, and usernames that do not exist (only a short non-reversible fingerprint is kept, because people sometimes type their password into the username field). Email addresses in account changes are reduced to their domain. Personal data in the log is included in WordPress\'s "Export Personal Data" tool and removed by "Erase Personal Data".', 'nsol-security-monitor' ) }
			</Notice>
			<p className="nsolsm-muted nsolsm-finding__note">
				{ __( 'Limitations: the log records what WordPress reports. Changes made directly in the database or files, and actions by other software on the server, appear only indirectly (for example as file changes or unexplained administrators). Anyone with database access can alter or delete log entries; export important events to keep an independent copy.', 'nsol-security-monitor' ) }
			</p>
		</Card>
	);
}

function ResultBadge( props: { result: SecurityEvent[ 'result' ] } ) {
	switch ( props.result ) {
		case 'failure':
			return <Badge tone="warning">{ __( 'Failure', 'nsol-security-monitor' ) }</Badge>;
		case 'blocked':
			return <Badge tone="danger">{ __( 'Blocked', 'nsol-security-monitor' ) }</Badge>;
		case 'info':
			return <Badge>{ __( 'Info', 'nsol-security-monitor' ) }</Badge>;
		default:
			return <Badge tone="good">{ __( 'Success', 'nsol-security-monitor' ) }</Badge>;
	}
}

function EventDetail( props: { event: SecurityEvent; onPivot: ( p: Partial< Filters > ) => void } ) {
	const e = props.event;
	return (
		<>
			<dl className="nsolsm-detail">
				<div>
					<dt>{ __( 'Event ID', 'nsol-security-monitor' ) }</dt>
					<dd className="nsolsm-mono">{ e.id }</dd>
				</div>
				<div>
					<dt>{ __( 'Type', 'nsol-security-monitor' ) }</dt>
					<dd className="nsolsm-mono">{ e.type }</dd>
				</div>
				<div>
					<dt>{ __( 'Exact time', 'nsol-security-monitor' ) }</dt>
					<dd>{ formatDateTime( e.created_at ) }</dd>
				</div>
				{ e.object_type && (
					<div>
						<dt>{ __( 'Affected object', 'nsol-security-monitor' ) }</dt>
						<dd className="nsolsm-mono nsolsm-break">
							{ e.object_type }: { e.object_id }
						</dd>
					</div>
				) }
				{ e.user_agent && (
					<div className="nsolsm-detail__wide">
						<dt>{ __( 'User agent', 'nsol-security-monitor' ) }</dt>
						<dd className="nsolsm-mono">{ e.user_agent }</dd>
					</div>
				) }
				{ Object.keys( e.meta ).length > 0 && (
					<div className="nsolsm-detail__wide">
						<dt>{ __( 'Details', 'nsol-security-monitor' ) }</dt>
						<dd>
							{ /* Rendered as text, never HTML. */ }
							<pre className="nsolsm-code">{ JSON.stringify( e.meta, null, 2 ) }</pre>
						</dd>
					</div>
				) }
			</dl>
			<div className="nsolsm-finding__actions">
				{ e.ip && (
					<Button size="sm" onClick={ () => props.onPivot( { ip: e.ip } ) }>
						{ __( 'All events from this IP address', 'nsol-security-monitor' ) }
					</Button>
				) }
				{ e.user_id > 0 && (
					<Button size="sm" onClick={ () => props.onPivot( { user: e.user ? e.user.login : `#${ e.user_id }` } ) }>
						{ __( 'All events by this user', 'nsol-security-monitor' ) }
					</Button>
				) }
				{ e.object_type && e.object_id && (
					<Button size="sm" onClick={ () => props.onPivot( { object_type: e.object_type, object_id: e.object_id } ) }>
						{ __( 'Everything about this object', 'nsol-security-monitor' ) }
					</Button>
				) }
				<Button size="sm" variant="ghost" onClick={ () => props.onPivot( { type: e.type, category: '' } ) }>
					{ __( 'More events of this type', 'nsol-security-monitor' ) }
				</Button>
			</div>
		</>
	);
}
