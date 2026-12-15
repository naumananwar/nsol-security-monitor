import { Fragment, useCallback, useEffect, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { api, errorMessage, type CheckStatus, type HardeningCheck, type HardeningOverview } from '../lib/api';
import { getConfig } from '../lib/config';
import { formatDateTime, formatRelative } from '../lib/format';
import { Badge, Button, Card, ConfirmDialog, ErrorState, LoadingState, Notice, PageHeader, Toast } from '../components/ui';

const STATUS_ORDER: CheckStatus[] = [ 'fail', 'warning', 'info', 'unknown', 'pass' ];

function statusLabel( s: CheckStatus ): string {
	return {
		fail: __( 'Needs attention', 'nsol-security-monitor' ),
		warning: __( 'Recommended', 'nsol-security-monitor' ),
		info: __( 'Good to know', 'nsol-security-monitor' ),
		unknown: __( 'Not tested', 'nsol-security-monitor' ),
		pass: __( 'OK', 'nsol-security-monitor' ),
	}[ s ];
}

function statusTone( s: CheckStatus ): 'danger' | 'warning' | 'info' | 'neutral' | 'good' {
	return ( { fail: 'danger', warning: 'warning', info: 'info', unknown: 'neutral', pass: 'good' } as const )[ s ];
}

function settingUrl( section: string, key: string ): string {
	const route = getConfig().routes.settings;
	return route ? `${ route.url }#nsolsm-${ section }-${ key }` : '';
}

type Pending = { kind: 'policy'; check: HardeningCheck; policy: string; enable: boolean } | { kind: 'rule'; check: HardeningCheck; rule: string; apply: boolean };

function CheckRow( props: { c: HardeningCheck; canManage: boolean; busy: boolean; onAction: ( p: Pending ) => void; regressed: boolean } ) {
	const { c } = props;
	const [ open, setOpen ] = useState( c.status === 'fail' );
	const a = c.action;
	let action = null;
	if ( a && props.canManage ) {
		if ( a.kind === 'policy' ) {
			action = (
				<Button size="sm" variant={ a.enabled ? 'ghost' : 'primary' } disabled={ props.busy } onClick={ () => props.onAction( { kind: 'policy', check: c, policy: a.policy, enable: ! a.enabled } ) }>
					{ a.enabled ? __( 'Turn off', 'nsol-security-monitor' ) : __( 'Turn on', 'nsol-security-monitor' ) }
				</Button>
			);
		} else if ( a.kind === 'setting' ) {
			action = (
				<Button size="sm" href={ settingUrl( a.section, a.key ) }>
					{ a.label }
				</Button>
			);
		} else if ( a.kind === 'link' ) {
			action = (
				<Button size="sm" href={ a.url }>
					{ a.label }
				</Button>
			);
		} else if ( a.kind === 'server_rule' && a.supported ) {
			action = (
				<Button size="sm" variant={ a.applied ? 'ghost' : 'primary' } disabled={ props.busy } onClick={ () => props.onAction( { kind: 'rule', check: c, rule: a.rule, apply: ! a.applied } ) }>
					{ a.applied ? __( 'Remove rule', 'nsol-security-monitor' ) : __( 'Add rule', 'nsol-security-monitor' ) }
				</Button>
			);
		}
	}
	const perms = Array.isArray( c.details ) ? c.details : [];
	const hasDetail = c.issue || c.risk || c.fix;
	return (
		<li className={ `nsolsm-hcheck nsolsm-hcheck--${ c.status }` }>
			<div className="nsolsm-hcheck__head">
				<Badge tone={ statusTone( c.status ) } dot>
					{ statusLabel( c.status ) }
				</Badge>
				<div className="nsolsm-hcheck__main">
					<strong>{ c.title }</strong>
					{ props.regressed && (
						<Fragment>
							{ ' ' }
							<Badge tone="danger">{ __( 'Got worse', 'nsol-security-monitor' ) }</Badge>
						</Fragment>
					) }
					<div className="nsolsm-hcheck__summary">{ c.summary }</div>
				</div>
				<div className="nsolsm-hcheck__actions">
					{ action }
					{ hasDetail && (
						<button type="button" className="nsolsm-linkbtn" aria-expanded={ open } onClick={ () => setOpen( ! open ) }>
							{ open ? __( 'Hide details', 'nsol-security-monitor' ) : __( 'Details', 'nsol-security-monitor' ) }
						</button>
					) }
				</div>
			</div>
			{ open && hasDetail && (
				<dl className="nsolsm-hcheck__details">
					{ c.issue && (
						<Fragment>
							<dt>{ __( 'What it is', 'nsol-security-monitor' ) }</dt>
							<dd>{ c.issue }</dd>
						</Fragment>
					) }
					{ c.risk && (
						<Fragment>
							<dt>{ __( 'Risk', 'nsol-security-monitor' ) }</dt>
							<dd>{ c.risk }</dd>
						</Fragment>
					) }
					{ c.fix && (
						<Fragment>
							<dt>{ __( 'Suggested fix', 'nsol-security-monitor' ) }</dt>
							<dd>
								{ c.fix }
								{ a && a.kind === 'server_rule' && ! a.supported && <pre className="nsolsm-code">{ a.nginx }</pre> }
							</dd>
						</Fragment>
					) }
					{ c.reversible && (
						<Fragment>
							<dt>{ __( 'Can it be undone?', 'nsol-security-monitor' ) }</dt>
							<dd>{ c.reversible }</dd>
						</Fragment>
					) }
					{ c.compatibility && (
						<Fragment>
							<dt>{ __( 'Possible side effects', 'nsol-security-monitor' ) }</dt>
							<dd>{ c.compatibility }</dd>
						</Fragment>
					) }
					{ perms.length > 0 && (
						<Fragment>
							<dt>{ __( 'Affected paths', 'nsol-security-monitor' ) }</dt>
							<dd>
								<ul className="nsolsm-plainlist">
									{ perms.map( ( p ) => (
										<li key={ p.path }>
											<code>{ p.path }</code> { p.mode }
										</li>
									) ) }
								</ul>
							</dd>
						</Fragment>
					) }
				</dl>
			) }
		</li>
	);
}

export function Hardening() {
	const canManage = getConfig().caps.manage;
	const [ data, setData ] = useState< HardeningOverview | null >( null );
	const [ error, setError ] = useState( '' );
	const [ busy, setBusy ] = useState( false );
	const [ pending, setPending ] = useState< Pending | null >( null );
	const [ toast, setToast ] = useState< { message: string; tone: 'good' | 'danger' | 'warning' } | null >( null );

	const load = useCallback( () => {
		setError( '' );
		api.hardening()
			.then( setData )
			.catch( ( e ) => setError( errorMessage( e ) ) );
	}, [] );

	useEffect( () => {
		load();
	}, [ load ] );

	const recheck = async () => {
		setBusy( true );
		try {
			setData( await api.hardeningCheck() );
			setToast( { message: __( 'Checks completed.', 'nsol-security-monitor' ), tone: 'good' } );
		} catch ( e ) {
			setToast( { message: errorMessage( e ), tone: 'danger' } );
		} finally {
			setBusy( false );
		}
	};

	const confirm = async () => {
		if ( ! pending ) {
			return;
		}
		setBusy( true );
		try {
			const res = pending.kind === 'policy' ? await api.hardeningPolicy( pending.policy, pending.enable ) : await api.hardeningRule( pending.rule, pending.apply ? 'apply' : 'revert' );
			setData( res );
			setToast( { message: res.message ?? __( 'Saved.', 'nsol-security-monitor' ), tone: res.ok === false ? 'warning' : 'good' } );
			setPending( null );
		} catch ( e ) {
			setToast( { message: errorMessage( e ), tone: 'danger' } );
		} finally {
			setBusy( false );
		}
	};

	if ( error && ! data ) {
		return <ErrorState message={ error } onRetry={ load } />;
	}
	if ( ! data ) {
		return <LoadingState label={ __( 'Checking the site…', 'nsol-security-monitor' ) } />;
	}

	const byGroup: Record< string, HardeningCheck[] > = {};
	data.results.forEach( ( c ) => {
		( byGroup[ c.group ] = byGroup[ c.group ] ?? [] ).push( c );
	} );
	Object.values( byGroup ).forEach( ( list ) => list.sort( ( x, y ) => STATUS_ORDER.indexOf( x.status ) - STATUS_ORDER.indexOf( y.status ) ) );

	const enabling = pending && ( pending.kind === 'policy' ? pending.enable : pending.apply );

	return (
		<Fragment>
			<PageHeader
				title={ __( 'Hardening', 'nsol-security-monitor' ) }
				description={ __( 'A checklist of configuration that makes attacks harder. NSOL Security Monitor never changes server files or wp-config.php on its own: every measure here is optional, explained, and can be undone.', 'nsol-security-monitor' ) }
				actions={
					canManage ? (
						<Button variant="primary" onClick={ recheck } busy={ busy && ! pending } disabled={ busy }>
							{ __( 'Run checks again', 'nsol-security-monitor' ) }
						</Button>
					) : undefined
				}
			/>
			<div className="nsolsm-hsummary">
				{ STATUS_ORDER.map( ( s ) => (
					<Badge key={ s } tone={ data.counts[ s ] > 0 ? statusTone( s ) : 'neutral' }>
						{ statusLabel( s ) }: { data.counts[ s ] }
					</Badge>
				) ) }
				{ data.checked_at && (
					<span className="nsolsm-muted" title={ formatDateTime( data.checked_at ) }>
						{ sprintf( /* translators: %s: relative time. */ __( 'Checked %s. Checks run again daily; you are alerted if one gets worse.', 'nsol-security-monitor' ), formatRelative( data.checked_at ) ) }
					</span>
				) }
			</div>
			{ data.regressions.length > 0 && (
				<Notice tone="warning" title={ __( 'Something changed since the previous check', 'nsol-security-monitor' ) }>
					{ __( 'Checks marked "Got worse" passed before. If you did not make that change, find out who did in the Activity Log.', 'nsol-security-monitor' ) }
				</Notice>
			) }
			<Notice tone="info">
				{ __( 'There is no overall score on purpose: the checks are not equally important, and a perfect checklist does not make a site immune. Updates, strong unique passwords with two-factor authentication, and backups matter most.', 'nsol-security-monitor' ) }
			</Notice>
			{ Object.entries( data.groups ).map( ( [ id, label ] ) =>
				byGroup[ id ] ? (
					<Card key={ id } title={ label } flush>
						<ul className="nsolsm-hchecks">
							{ byGroup[ id ].map( ( c ) => (
								<CheckRow key={ c.id } c={ c } canManage={ canManage } busy={ busy } onAction={ setPending } regressed={ data.regressions.includes( c.id ) } />
							) ) }
						</ul>
					</Card>
				) : null
			) }
			{ ! data.server.htaccess && (
				<p className="nsolsm-muted">
					{ sprintf( /* translators: %s: server software. */ __( 'Server: %s. This server does not read .htaccess files, so server rules are shown as configuration to give to your host instead of being added automatically.', 'nsol-security-monitor' ), data.server.software || __( 'unknown', 'nsol-security-monitor' ) ) }
				</p>
			) }
			{ pending && (
				<ConfirmDialog
					title={ pending.check.title }
					confirmLabel={
						pending.kind === 'rule'
							? pending.apply
								? __( 'Add rule and test the site', 'nsol-security-monitor' )
								: __( 'Remove rule', 'nsol-security-monitor' )
							: pending.enable
								? __( 'Turn on', 'nsol-security-monitor' )
								: __( 'Turn off', 'nsol-security-monitor' )
					}
					danger={ ! enabling }
					busy={ busy }
					onConfirm={ confirm }
					onCancel={ () => setPending( null ) }
				>
					{ enabling ? (
						<Fragment>
							<p>{ pending.check.fix }</p>
							{ pending.check.compatibility && (
								<p>
									<strong>{ __( 'Possible side effects:', 'nsol-security-monitor' ) }</strong> { pending.check.compatibility }
								</p>
							) }
							{ pending.check.reversible && (
								<p>
									<strong>{ __( 'Undo:', 'nsol-security-monitor' ) }</strong> { pending.check.reversible }
								</p>
							) }
						</Fragment>
					) : (
						<p>{ __( 'This removes the protection. You can turn it on again at any time.', 'nsol-security-monitor' ) }</p>
					) }
				</ConfirmDialog>
			) }
			{ toast && <Toast message={ toast.message } tone={ toast.tone } onDone={ () => setToast( null ) } /> }
		</Fragment>
	);
}
