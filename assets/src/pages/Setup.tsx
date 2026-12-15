import { Fragment, useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { api, errorMessage, type ScanInfo, type SetupOverview, type SetupProtection } from '../lib/api';
import { getConfig } from '../lib/config';
import { formatNumber, formatRelative } from '../lib/format';
import { routeUrl } from '../components/health';
import { Badge, Button, Card, ErrorState, LoadingState, Notice, ProgressBar, ShieldIcon, StatusDot } from '../components/ui';

export function setupUrl(): string {
	const base = routeUrl( 'dashboard' );
	return base ? `${ base }${ base.includes( '?' ) ? '&' : '?' }wdl_view=setup` : '';
}

export function isSetupView(): boolean {
	return new URLSearchParams( window.location.search ).get( 'wdl_view' ) === 'setup';
}

export function SetupBanner( props: { onDismiss: () => void } ) {
	const [ busy, setBusy ] = useState( false );
	const dismiss = () => {
		setBusy( true );
		api.setupState( 'dismiss' )
			.then( props.onDismiss )
			.catch( () => setBusy( false ) );
	};
	return (
		<div className="nsolsm-setup-banner">
			<span className="nsolsm-setup-banner__icon" aria-hidden="true">
				<ShieldIcon />
			</span>
			<div className="nsolsm-setup-banner__text">
				<strong>{ __( 'Finish setting up NSOL Security Monitor', 'nsol-security-monitor' ) }</strong>
				<span>{ __( 'Five short steps: check your server, choose what to monitor, record a file baseline and run a first scan. Nothing is deleted or moved, and scheduled checks start only after setup.', 'nsol-security-monitor' ) }</span>
			</div>
			<Button variant="primary" href={ setupUrl() }>
				{ __( 'Start setup', 'nsol-security-monitor' ) }
			</Button>
			<Button variant="ghost" onClick={ dismiss } busy={ busy }>
				{ __( 'Not now', 'nsol-security-monitor' ) }
			</Button>
		</div>
	);
}

const STEPS = [
	__( 'Welcome', 'nsol-security-monitor' ),
	__( 'Security check', 'nsol-security-monitor' ),
	__( 'Protection', 'nsol-security-monitor' ),
	__( 'File baseline', 'nsol-security-monitor' ),
	__( 'First scan', 'nsol-security-monitor' ),
	__( 'Done', 'nsol-security-monitor' ),
];

const ACTIVE = [ 'queued', 'running', 'cancelling' ];

/** Runs a background job to completion while showing real progress. */
function useJob() {
	const [ job, setJob ] = useState< ScanInfo | null >( null );
	const polling = useRef( false );
	useEffect( () => {
		if ( ! job || ! ACTIVE.includes( job.status ) ) {
			return;
		}
		let stopped = false;
		const step = () => {
			if ( stopped || polling.current ) {
				return;
			}
			polling.current = true;
			api.tickScan( job.id )
				.then( ( s ) => ! stopped && setJob( s ) )
				.catch( () => undefined )
				.finally( () => {
					polling.current = false;
				} );
		};
		step();
		const t = window.setInterval( step, 2000 );
		return () => {
			stopped = true;
			window.clearInterval( t );
		};
	}, [ job?.id, job?.status ] ); // eslint-disable-line react-hooks/exhaustive-deps
	return { job, setJob, running: !! job && ACTIVE.includes( job.status ) };
}

function JobProgress( props: { job: ScanInfo } ) {
	const j = props.job;
	const running = ACTIVE.includes( j.status );
	return (
		<div className="nsolsm-setup__job" aria-live="polite">
			<ProgressBar value={ j.percent ?? ( running ? 0 : 100 ) } label={ j.phase || j.status } tone={ j.status === 'failed' ? 'danger' : 'accent' } />
			<p className="nsolsm-muted">
				{ sprintf(
					/* translators: 1: files processed, 2: files found */
					__( '%1$s of %2$s files processed', 'nsol-security-monitor' ),
					formatNumber( j.files_scanned ),
					formatNumber( Math.max( j.files_total, j.discovered ) )
				) }
				{ j.status === 'completed' && ` · ${ __( 'Finished', 'nsol-security-monitor' ) }` }
				{ j.status === 'failed' && ` · ${ j.error || __( 'Failed', 'nsol-security-monitor' ) }` }
			</p>
		</div>
	);
}

export function Setup() {
	const config = getConfig();
	const [ step, setStep ] = useState( 0 );
	const [ data, setData ] = useState< SetupOverview | null >( null );
	const [ error, setError ] = useState( '' );
	const [ form, setForm ] = useState< SetupProtection | null >( null );
	const [ saving, setSaving ] = useState( false );
	const [ actionError, setActionError ] = useState( '' );
	const baseline = useJob();
	const scan = useJob();
	const heading = useRef< HTMLHeadingElement >( null );

	const load = () =>
		api.setup()
			.then( ( d ) => {
				setData( d );
				setForm( ( f ) => f ?? d.protection );
			} )
			.catch( ( e ) => setError( errorMessage( e ) ) );

	useEffect( () => {
		load();
	}, [] ); // eslint-disable-line react-hooks/exhaustive-deps

	useEffect( () => {
		heading.current?.focus();
		setActionError( '' );
	}, [ step ] );

	if ( ! config.caps.manage ) {
		return <ErrorState message={ __( 'Only administrators who can manage NSOL Security Monitor can run the setup.', 'nsol-security-monitor' ) } />;
	}
	if ( error && ! data ) {
		return <ErrorState message={ error } onRetry={ load } />;
	}
	if ( ! data || ! form ) {
		return <LoadingState label={ __( 'Checking your site…', 'nsol-security-monitor' ) } />;
	}

	const env = data.environment;
	const next = () => setStep( ( s ) => Math.min( s + 1, STEPS.length - 1 ) );
	const back = () => setStep( ( s ) => Math.max( s - 1, 0 ) );

	const saveProtection = () => {
		setSaving( true );
		setActionError( '' );
		api.setupProtection( form )
			.then( ( d ) => {
				setData( d );
				next();
			} )
			.catch( ( e ) => setActionError( errorMessage( e ) ) )
			.finally( () => setSaving( false ) );
	};

	const startBaseline = () => {
		setActionError( '' );
		api.startIntegrity( 'baseline', true )
			.then( ( j ) => baseline.setJob( j as unknown as ScanInfo ) )
			.catch( ( e ) => setActionError( errorMessage( e ) ) );
	};

	const startScan = () => {
		setActionError( '' );
		api.startScan( 'quick', [], 'setup' )
			.then( scan.setJob )
			.catch( ( e ) => setActionError( errorMessage( e ) ) );
	};

	const finish = () => {
		setSaving( true );
		api.setupState( 'complete' )
			.then( () => {
				window.location.href = routeUrl( 'dashboard' );
			} )
			.catch( ( e ) => {
				setActionError( errorMessage( e ) );
				setSaving( false );
			} );
	};

	const set = < K extends keyof SetupProtection >( key: K, value: SetupProtection[ K ] ) => setForm( { ...form, [ key ]: value } );
	const found = scan.job?.findings_count ?? 0;

	let body;
	switch ( step ) {
		case 0:
			body = (
				<Fragment>
					<p className="nsolsm-setup__lead">{ __( 'NSOL Security Monitor watches your WordPress site for threats and helps you recover safely. This setup takes a few minutes.', 'nsol-security-monitor' ) }</p>
					<ul className="nsolsm-setup__features">
						<li><strong>{ __( 'Malware scanning', 'nsol-security-monitor' ) }</strong> { __( 'Signed signatures and code analysis find known malware and suspicious code; core files are compared with WordPress.org.', 'nsol-security-monitor' ) }</li>
						<li><strong>{ __( 'File integrity', 'nsol-security-monitor' ) }</strong> { __( 'You are told when files are added, changed or deleted.', 'nsol-security-monitor' ) }</li>
						<li><strong>{ __( 'Login protection', 'nsol-security-monitor' ) }</strong> { __( 'Failed login limits and two-factor authentication.', 'nsol-security-monitor' ) }</li>
						<li><strong>{ __( 'Vulnerabilities', 'nsol-security-monitor' ) }</strong> { __( 'Warnings about vulnerable, outdated and abandoned software.', 'nsol-security-monitor' ) }</li>
						<li><strong>{ __( 'Quarantine and logs', 'nsol-security-monitor' ) }</strong> { __( 'Encrypted quarantine with recovery, alerts and an activity log.', 'nsol-security-monitor' ) }</li>
					</ul>
					<Notice tone="info">{ __( 'Setup does not delete, move or quarantine any file, and it does not change server configuration. NSOL Security Monitor is application-level monitoring: it does not replace backups, updates or a server firewall.', 'nsol-security-monitor' ) }</Notice>
				</Fragment>
			);
			break;
		case 1:
			body = (
				<Fragment>
					<div className="nsolsm-setup__env">
						<div><span className="nsolsm-muted">{ __( 'WordPress', 'nsol-security-monitor' ) }</span><strong>{ env.wordpress }</strong></div>
						<div><span className="nsolsm-muted">{ __( 'PHP', 'nsol-security-monitor' ) }</span><strong>{ env.php }</strong></div>
						<div><span className="nsolsm-muted">{ __( 'Plugins', 'nsol-security-monitor' ) }</span><strong>{ sprintf( /* translators: 1: active, 2: total */ __( '%1$d active of %2$d', 'nsol-security-monitor' ), env.plugins.active, env.plugins.total ) }</strong></div>
						<div><span className="nsolsm-muted">{ __( 'Themes', 'nsol-security-monitor' ) }</span><strong>{ sprintf( /* translators: 1: count, 2: active theme name */ __( '%1$d (active: %2$s)', 'nsol-security-monitor' ), env.themes, env.theme ) }</strong></div>
					</div>
					{ env.php_note && <Notice tone={ env.php_ok ? 'info' : 'warning' }>{ env.php_note }</Notice> }
					<h3 className="nsolsm-setup__h3">{ __( 'Server capabilities', 'nsol-security-monitor' ) }</h3>
					<ul className="nsolsm-plainlist nsolsm-setup__checks">
						{ env.checks.map( ( c ) => (
							<li key={ c.id }>
								<StatusDot status={ c.status === 'good' ? 'good' : c.status === 'bad' ? 'bad' : c.status === 'warning' ? 'warning' : 'unknown' } />
								<span>{ c.label }</span>
								<strong>{ c.value }</strong>
								{ c.help && c.status !== 'good' && <span className="nsolsm-muted">{ c.help }</span> }
							</li>
						) ) }
					</ul>
					<p className="nsolsm-muted">{ __( 'Installed plugins and themes are checked for known vulnerabilities in the background after setup.', 'nsol-security-monitor' ) }</p>
				</Fragment>
			);
			break;
		case 2:
			body = (
				<Fragment>
					<p>{ __( 'Choose what NSOL Security Monitor watches. Everything can be changed later under Settings.', 'nsol-security-monitor' ) }</p>
					<div className="nsolsm-setup__options">
						<label className="nsolsm-setup__option">
							<input type="checkbox" checked={ form.login } onChange={ ( e ) => set( 'login', e.target.checked ) } />
							<span>
								<strong>{ __( 'Login monitoring and failed login limits', 'nsol-security-monitor' ) }</strong>
								<span className="nsolsm-muted">{ __( 'Addresses that fail to log in too often are paused. Accounts are never locked, so you cannot be locked out of your own account.', 'nsol-security-monitor' ) }</span>
							</span>
						</label>
						<label className="nsolsm-setup__option">
							<span className="nsolsm-setup__optionhead">
								<strong>{ __( 'File integrity checks', 'nsol-security-monitor' ) }</strong>
								<select className="nsolsm-select" value={ form.integrity } onChange={ ( e ) => set( 'integrity', e.target.value as SetupProtection[ 'integrity' ] ) }>
									<option value="daily">{ __( 'Daily', 'nsol-security-monitor' ) }</option>
									<option value="twicedaily">{ __( 'Twice daily', 'nsol-security-monitor' ) }</option>
									<option value="hourly">{ __( 'Hourly', 'nsol-security-monitor' ) }</option>
									<option value="off">{ __( 'Off (manual only)', 'nsol-security-monitor' ) }</option>
								</select>
							</span>
							<span className="nsolsm-muted">{ __( 'Compares files with the baseline you record in the next step.', 'nsol-security-monitor' ) }</span>
						</label>
						<label className="nsolsm-setup__option">
							<span className="nsolsm-setup__optionhead">
								<strong>{ __( 'Scheduled malware scans', 'nsol-security-monitor' ) }</strong>
								<select className="nsolsm-select" value={ form.scanner } onChange={ ( e ) => set( 'scanner', e.target.value as SetupProtection[ 'scanner' ] ) }>
									<option value="weekly">{ __( 'Weekly', 'nsol-security-monitor' ) }</option>
									<option value="daily">{ __( 'Daily', 'nsol-security-monitor' ) }</option>
									<option value="off">{ __( 'Off (manual only)', 'nsol-security-monitor' ) }</option>
								</select>
							</span>
							<span className="nsolsm-muted">{ __( 'Scans run in the background in short steps and do not slow down visitors.', 'nsol-security-monitor' ) }</span>
						</label>
						<label className="nsolsm-setup__option">
							<input type="checkbox" checked={ form.vulnerabilities } onChange={ ( e ) => set( 'vulnerabilities', e.target.checked ) } />
							<span>
								<strong>{ __( 'Daily vulnerability checks', 'nsol-security-monitor' ) }</strong>
								<span className="nsolsm-muted">{ __( 'Contacts WordPress.org once a day. Plugin and theme vulnerabilities additionally need your own free Wordfence Intelligence key (Vulnerabilities screen).', 'nsol-security-monitor' ) }</span>
							</span>
						</label>
						<label className="nsolsm-setup__option">
							<input type="checkbox" checked={ form.email_alerts } onChange={ ( e ) => set( 'email_alerts', e.target.checked ) } />
							<span>
								<strong>{ __( 'Email alerts for serious problems', 'nsol-security-monitor' ) }</strong>
								<span className="nsolsm-muted">{ __( 'High and critical alerts by default, with an hourly limit.', 'nsol-security-monitor' ) }</span>
							</span>
						</label>
						{ form.email_alerts && (
							<label className="nsolsm-setup__recipients">
								<span>{ __( 'Send alerts to (comma-separated; empty = site admin email)', 'nsol-security-monitor' ) }</span>
								<input type="text" className="nsolsm-input" value={ form.email_recipients } onChange={ ( e ) => set( 'email_recipients', e.target.value ) } />
							</label>
						) }
					</div>
					<p className="nsolsm-muted">{ __( 'Hardening measures that could affect other plugins (security headers, file editor, server rules) are not turned on here. Review them on the Hardening screen.', 'nsol-security-monitor' ) }</p>
				</Fragment>
			);
			break;
		case 3:
			body = (
				<Fragment>
					<p>{ __( 'A baseline is a fingerprint (SHA-256 hash, size, permissions and time) of WordPress core, plugins, themes and configuration files as they are now. Later checks compare every file with it, so you learn about files that are added, changed or deleted. Record it when you trust the current state of the site.', 'nsol-security-monitor' ) }</p>
					{ data.baseline.status === 'ready' && ! baseline.job && (
						<Notice tone="info">
							{ sprintf( /* translators: %s: relative time */ __( 'A baseline was already recorded %s. You can keep it or record a new one.', 'nsol-security-monitor' ), formatRelative( data.baseline.built_at ) ) }
						</Notice>
					) }
					{ baseline.job && <JobProgress job={ baseline.job } /> }
					{ ! baseline.job && (
						<Button variant="primary" onClick={ startBaseline }>
							{ data.baseline.status === 'ready' ? __( 'Record a new baseline', 'nsol-security-monitor' ) : __( 'Record baseline', 'nsol-security-monitor' ) }
						</Button>
					) }
				</Fragment>
			);
			break;
		case 4:
			body = (
				<Fragment>
					<p>{ __( 'A quick scan checks WordPress core against the official checksums, recently changed plugin and theme files and PHP files in the uploads folder. A full scan of every file is available any time from the Scans screen.', 'nsol-security-monitor' ) }</p>
					{ data.protection.auto_quarantine && <Notice tone="info">{ __( 'Automatic quarantine is on, but it is skipped for this first scan: you review the results yourself.', 'nsol-security-monitor' ) }</Notice> }
					{ scan.job && <JobProgress job={ scan.job } /> }
					{ scan.job?.status === 'completed' && (
						<Notice tone={ found > 0 ? 'warning' : 'good' }>
							{ found > 0
								? sprintf( /* translators: %d: number of findings */ __( 'The scan reported %d findings. Review them on the Findings screen; nothing was moved or deleted.', 'nsol-security-monitor' ), found )
								: __( 'The quick scan found nothing to report. This does not prove the site is clean; schedule regular full scans.', 'nsol-security-monitor' ) }
						</Notice>
					) }
					{ ! scan.job && (
						<Button variant="primary" onClick={ startScan }>
							{ __( 'Run quick scan', 'nsol-security-monitor' ) }
						</Button>
					) }
				</Fragment>
			);
			break;
		default:
			body = (
				<Fragment>
					<p className="nsolsm-setup__lead">{ __( 'NSOL Security Monitor is set up. The dashboard shows the security health checks and what to do next.', 'nsol-security-monitor' ) }</p>
					<ul className="nsolsm-plainlist nsolsm-setup__summary">
						<li><Badge tone={ form.login ? 'good' : 'warning' } dot>{ form.login ? __( 'On', 'nsol-security-monitor' ) : __( 'Off', 'nsol-security-monitor' ) }</Badge> { __( 'Failed login limits', 'nsol-security-monitor' ) }</li>
						<li><Badge tone={ form.integrity !== 'off' ? 'good' : 'warning' } dot>{ form.integrity !== 'off' ? __( 'Scheduled', 'nsol-security-monitor' ) : __( 'Manual', 'nsol-security-monitor' ) }</Badge> { __( 'File integrity checks', 'nsol-security-monitor' ) }</li>
						<li><Badge tone={ form.scanner !== 'off' ? 'good' : 'warning' } dot>{ form.scanner !== 'off' ? __( 'Scheduled', 'nsol-security-monitor' ) : __( 'Manual', 'nsol-security-monitor' ) }</Badge> { __( 'Malware scans', 'nsol-security-monitor' ) }</li>
						<li><Badge tone={ form.vulnerabilities ? 'good' : 'warning' } dot>{ form.vulnerabilities ? __( 'Daily', 'nsol-security-monitor' ) : __( 'Manual', 'nsol-security-monitor' ) }</Badge> { __( 'Vulnerability checks', 'nsol-security-monitor' ) }</li>
						<li><Badge tone={ form.email_alerts ? 'good' : 'neutral' } dot>{ form.email_alerts ? __( 'On', 'nsol-security-monitor' ) : __( 'Off', 'nsol-security-monitor' ) }</Badge> { __( 'Email alerts', 'nsol-security-monitor' ) }</li>
					</ul>
					<p className="nsolsm-muted">{ __( 'Recommended next: turn on two-factor authentication for your own account (Users > Two-Factor Authentication) and review the Hardening checklist.', 'nsol-security-monitor' ) }</p>
				</Fragment>
			);
	}

	const canContinue = ( step !== 3 || ! baseline.running ) && ( step !== 4 || ! scan.running );
	const nextLabel = step === 3 && ! baseline.job && data.baseline.status !== 'ready' ? __( 'Skip for now', 'nsol-security-monitor' ) : step === 4 && ! scan.job ? __( 'Skip for now', 'nsol-security-monitor' ) : __( 'Continue', 'nsol-security-monitor' );

	return (
		<div className="nsolsm-setup">
			<ol className="nsolsm-stepper" aria-label={ __( 'Setup steps', 'nsol-security-monitor' ) }>
				{ STEPS.map( ( label, i ) => (
					<li key={ label } className={ `nsolsm-stepper__item${ i === step ? ' is-current' : '' }${ i < step ? ' is-done' : '' }` } aria-current={ i === step ? 'step' : undefined }>
						<span className="nsolsm-stepper__num">{ i + 1 }</span>
						<span className="nsolsm-stepper__label">{ label }</span>
					</li>
				) ) }
			</ol>
			<Card>
				<h2 className="nsolsm-setup__title" tabIndex={ -1 } ref={ heading }>
					{ step === 0 ? sprintf( /* translators: %s: product name */ __( 'Welcome to %s', 'nsol-security-monitor' ), config.branding.name ) : STEPS[ step ] }
				</h2>
				{ body }
				{ actionError && <Notice tone="danger">{ actionError }</Notice> }
				<div className="nsolsm-setup__nav">
					{ step > 0 && step < STEPS.length - 1 && (
						<Button variant="ghost" onClick={ back } disabled={ saving || ! canContinue }>
							{ __( 'Back', 'nsol-security-monitor' ) }
						</Button>
					) }
					{ step === 0 && (
						<Button variant="ghost" href={ routeUrl( 'dashboard' ) }>
							{ __( 'Cancel', 'nsol-security-monitor' ) }
						</Button>
					) }
					<span className="nsolsm-spacer" />
					{ step === 2 && (
						<Button variant="primary" onClick={ saveProtection } busy={ saving }>
							{ __( 'Save and continue', 'nsol-security-monitor' ) }
						</Button>
					) }
					{ step !== 2 && step < STEPS.length - 1 && (
						<Button variant={ step === 3 || step === 4 ? 'secondary' : 'primary' } onClick={ next } disabled={ ! canContinue }>
							{ step === 0 ? __( 'Start', 'nsol-security-monitor' ) : nextLabel }
						</Button>
					) }
					{ step === STEPS.length - 1 && (
						<Button variant="primary" onClick={ finish } busy={ saving }>
							{ __( 'Go to the dashboard', 'nsol-security-monitor' ) }
						</Button>
					) }
				</div>
			</Card>
		</div>
	);
}
