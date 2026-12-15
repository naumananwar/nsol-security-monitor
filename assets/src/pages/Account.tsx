import { Modal } from '@wordpress/components';
import { useMemo, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { api, errorMessage, type TwoFactorSetup, type TwoFactorStatus } from '../lib/api';
import { formatDateTime } from '../lib/format';
import { qrMatrix, qrPath } from '../lib/qr';
import { useApi } from '../lib/useApi';
import { Badge, Button, Card, ErrorState, LoadingState, Notice, PageHeader, Toast } from '../components/ui';

/** Asks for the current password before a sensitive change. */
function PasswordDialog( props: { title: string; intro: string; confirmLabel: string; danger?: boolean; onSubmit: ( password: string ) => Promise< void >; onCancel: () => void } ) {
	const [ password, setPassword ] = useState( '' );
	const [ busy, setBusy ] = useState( false );
	const [ error, setError ] = useState< string | null >( null );
	const submit = ( e: { preventDefault: () => void } ) => {
		e.preventDefault();
		setBusy( true );
		setError( null );
		props.onSubmit( password ).catch( ( err: unknown ) => {
			setError( errorMessage( err ) );
			setBusy( false );
		} );
	};
	return (
		<Modal title={ props.title } onRequestClose={ props.onCancel } className="nsolsm-modal">
			<form onSubmit={ submit }>
				<div className="nsolsm-modal__body">
					<p>{ props.intro }</p>
					<label className="nsolsm-field">
						<span className="nsolsm-field__label">{ __( 'Your current password', 'nsol-security-monitor' ) }</span>
						<input className="nsolsm-input" type="password" value={ password } onChange={ ( e ) => setPassword( e.target.value ) } autoComplete="current-password" required />
					</label>
					{ error && <p className="nsolsm-field__error">{ error }</p> }
				</div>
				<div className="nsolsm-modal__actions">
					<Button variant="ghost" onClick={ props.onCancel }>
						{ __( 'Cancel', 'nsol-security-monitor' ) }
					</Button>
					<Button type="submit" variant={ props.danger ? 'danger' : 'primary' } busy={ busy } disabled={ password === '' }>
						{ props.confirmLabel }
					</Button>
				</div>
			</form>
		</Modal>
	);
}

function QrCode( props: { text: string } ) {
	const svg = useMemo( () => {
		try {
			const m = qrMatrix( props.text );
			return { size: m.length + 8, d: qrPath( m ) };
		} catch {
			return null;
		}
	}, [ props.text ] );
	if ( ! svg ) {
		return null;
	}
	return (
		<svg className="nsolsm-qr" viewBox={ `0 0 ${ svg.size } ${ svg.size }` } role="img" aria-label={ __( 'QR code with your setup key', 'nsol-security-monitor' ) } shapeRendering="crispEdges">
			<rect width={ svg.size } height={ svg.size } fill="#fff" />
			<path d={ svg.d } fill="#000" />
		</svg>
	);
}

function BackupCodes( props: { codes: string[]; onDone: () => void } ) {
	const [ copied, setCopied ] = useState( false );
	const text = props.codes.join( '\n' );
	const copy = () => {
		navigator.clipboard?.writeText( text ).then( () => setCopied( true ) ).catch( () => setCopied( false ) );
	};
	const download = () => {
		const header = sprintf(
			/* translators: %s: site address */
			__( 'Backup codes for %s. Each code works once.', 'nsol-security-monitor' ),
			window.location.host
		);
		const blob = new Blob( [ `${ header }\n\n${ text }\n` ], { type: 'text/plain' } );
		const url = URL.createObjectURL( blob );
		const a = document.createElement( 'a' );
		a.href = url;
		a.download = `backup-codes-${ window.location.host }.txt`;
		a.click();
		URL.revokeObjectURL( url );
	};
	return (
		<Card title={ __( 'Save your backup codes', 'nsol-security-monitor' ) } subtitle={ __( 'If you lose your phone, each of these codes lets you log in once. They are shown only now: store them in a password manager or print them.', 'nsol-security-monitor' ) }>
			<ol className="nsolsm-codes">
				{ props.codes.map( ( c ) => (
					<li key={ c }>
						<code>{ c }</code>
					</li>
				) ) }
			</ol>
			<div className="nsolsm-row">
				<Button onClick={ copy }>{ copied ? __( 'Copied', 'nsol-security-monitor' ) : __( 'Copy', 'nsol-security-monitor' ) }</Button>
				<Button onClick={ download }>{ __( 'Download', 'nsol-security-monitor' ) }</Button>
				<Button variant="primary" onClick={ props.onDone }>
					{ __( 'I have saved them', 'nsol-security-monitor' ) }
				</Button>
			</div>
		</Card>
	);
}

function Setup( props: { setup: TwoFactorSetup; onConfirmed: ( codes: string[] ) => void; onCancel: () => void } ) {
	const [ code, setCode ] = useState( '' );
	const [ busy, setBusy ] = useState( false );
	const [ error, setError ] = useState< string | null >( null );
	const grouped = props.setup.secret.replace( /(.{4})/g, '$1 ' ).trim();
	const submit = ( e: { preventDefault: () => void } ) => {
		e.preventDefault();
		setBusy( true );
		setError( null );
		api.twofaConfirm( code )
			.then( ( r ) => props.onConfirmed( r.backup_codes ) )
			.catch( ( err: unknown ) => setError( errorMessage( err ) ) )
			.finally( () => setBusy( false ) );
	};
	return (
		<Card title={ __( 'Set up your authenticator app', 'nsol-security-monitor' ) }>
			<div className="nsolsm-setup">
				<div className="nsolsm-setup__qr">
					<QrCode text={ props.setup.uri } />
				</div>
				<div className="nsolsm-setup__steps">
					<ol>
						<li>{ __( 'Open an authenticator app on your phone (for example 1Password, Bitwarden, Google Authenticator, Microsoft Authenticator or Authy).', 'nsol-security-monitor' ) }</li>
						<li>{ __( 'Scan the QR code, or enter the setup key by hand.', 'nsol-security-monitor' ) }</li>
						<li>{ __( 'Enter the 6-digit code the app shows.', 'nsol-security-monitor' ) }</li>
					</ol>
					<p className="nsolsm-muted">{ __( 'Setup key', 'nsol-security-monitor' ) }</p>
					<p>
						<code className="nsolsm-secret">{ grouped }</code>
					</p>
					<p className="nsolsm-muted">
						{ sprintf(
							/* translators: 1: site name, 2: username */
							__( 'Account: %1$s (%2$s). Time-based, 6 digits, 30 seconds.', 'nsol-security-monitor' ),
							props.setup.issuer,
							props.setup.account
						) }
					</p>
					<form onSubmit={ submit } className="nsolsm-row">
						<label className="nsolsm-control">
							<span className="nsolsm-control__label">{ __( 'Code from the app', 'nsol-security-monitor' ) }</span>
							<input
								className="nsolsm-input nsolsm-input--code"
								value={ code }
								onChange={ ( e ) => setCode( e.target.value.replace( /[^0-9 ]/g, '' ) ) }
								inputMode="numeric"
								autoComplete="one-time-code"
								maxLength={ 7 }
								required
							/>
						</label>
						<Button type="submit" variant="primary" busy={ busy } disabled={ code.replace( / /g, '' ).length !== 6 }>
							{ __( 'Turn on', 'nsol-security-monitor' ) }
						</Button>
						<Button variant="ghost" onClick={ props.onCancel }>
							{ __( 'Cancel', 'nsol-security-monitor' ) }
						</Button>
					</form>
					{ error && <Notice tone="danger">{ error }</Notice> }
					<p className="nsolsm-muted">{ __( 'The QR code is created in your browser. The setup key is not sent to any other service.', 'nsol-security-monitor' ) }</p>
				</div>
			</div>
		</Card>
	);
}

type Dialog = 'setup' | 'codes' | 'disable' | null;

export function Account() {
	const { data, error, loading, reload } = useApi< TwoFactorStatus >( () => api.twofa() );
	const [ dialog, setDialog ] = useState< Dialog >( null );
	const [ setup, setSetup ] = useState< TwoFactorSetup | null >( null );
	const [ codes, setCodes ] = useState< string[] | null >( null );
	const [ toast, setToast ] = useState< string | null >( null );

	if ( loading && ! data ) {
		return <LoadingState />;
	}
	if ( error || ! data ) {
		return <ErrorState message={ error ?? '' } onRetry={ reload } />;
	}

	const header = (
		<PageHeader
			title={ __( 'Two-factor authentication', 'nsol-security-monitor' ) }
			description={ __( 'After your password, you also enter a code from an app on your phone. A stolen or guessed password alone is then not enough to log in as you.', 'nsol-security-monitor' ) }
		/>
	);

	if ( codes ) {
		return (
			<>
				{ header }
				<BackupCodes
					codes={ codes }
					onDone={ () => {
						setCodes( null );
						reload();
					} }
				/>
			</>
		);
	}

	if ( setup ) {
		return (
			<>
				{ header }
				<Setup
					setup={ setup }
					onConfirmed={ ( c ) => {
						setSetup( null );
						setCodes( c );
					} }
					onCancel={ () => setSetup( null ) }
				/>
			</>
		);
	}

	return (
		<>
			{ header }
			{ toast && <Toast message={ toast } onDone={ () => setToast( null ) } /> }
			{ data.safe_mode && (
				<Notice tone="warning" title={ __( 'Safe mode is on', 'nsol-security-monitor' ) }>
					{ __( 'NSOLSM_SAFE_MODE is set in wp-config.php, so two-factor codes are not asked for at login right now.', 'nsol-security-monitor' ) }
				</Notice>
			) }
			{ data.key_changed && (
				<Notice tone="danger" title={ __( 'Your two-factor key can no longer be read', 'nsol-security-monitor' ) }>
					{ __( 'The site encryption key (NSOLSM_ENCRYPTION_KEY or the WordPress salts) changed after you set up two-factor authentication. Set it up again below. Until then, log in with your backup codes.', 'nsol-security-monitor' ) }
				</Notice>
			) }
			{ ! data.enabled && data.required && data.deadline && (
				<Notice tone={ data.overdue ? 'danger' : 'warning' } title={ __( 'Your role requires two-factor authentication', 'nsol-security-monitor' ) }>
					{ data.overdue
						? __( 'The grace period has ended. Set it up now to continue using the dashboard.', 'nsol-security-monitor' )
						: sprintf(
							/* translators: %s: date */
							__( 'Please set it up before %s. After that you can only use this screen until it is set up.', 'nsol-security-monitor' ),
							formatDateTime( data.deadline )
						) }
				</Notice>
			) }

			<Card
				title={ __( 'Status', 'nsol-security-monitor' ) }
				actions={ data.enabled ? <Badge tone="good" dot>{ __( 'On', 'nsol-security-monitor' ) }</Badge> : <Badge tone="warning" dot>{ __( 'Off', 'nsol-security-monitor' ) }</Badge> }
			>
				{ data.enabled ? (
					<>
						<dl className="nsolsm-dl">
							<dt>{ __( 'Turned on', 'nsol-security-monitor' ) }</dt>
							<dd>{ data.enabled_at ? formatDateTime( data.enabled_at ) : '-' }</dd>
							<dt>{ __( 'Backup codes left', 'nsol-security-monitor' ) }</dt>
							<dd>
								{ data.backup_left }
								{ data.backup_left <= 2 && (
									<>
										{ ' ' }
										<Badge tone="warning">{ __( 'Create new codes', 'nsol-security-monitor' ) }</Badge>
									</>
								) }
							</dd>
						</dl>
						<div className="nsolsm-row">
							<Button variant={ data.key_changed ? 'primary' : 'secondary' } onClick={ () => setDialog( 'setup' ) }>
								{ data.key_changed ? __( 'Set up again', 'nsol-security-monitor' ) : __( 'Move to a new phone', 'nsol-security-monitor' ) }
							</Button>
							<Button onClick={ () => setDialog( 'codes' ) }>{ __( 'Create new backup codes', 'nsol-security-monitor' ) }</Button>
							{ ! data.required && (
								<Button variant="danger" onClick={ () => setDialog( 'disable' ) }>
									{ __( 'Turn off', 'nsol-security-monitor' ) }
								</Button>
							) }
						</div>
						{ data.required && <p className="nsolsm-muted">{ __( 'Your role requires two-factor authentication, so you cannot turn it off.', 'nsol-security-monitor' ) }</p> }
					</>
				) : (
					<>
						<p>{ __( 'You need an authenticator app on your phone. Setup takes about a minute.', 'nsol-security-monitor' ) }</p>
						<Button variant="primary" onClick={ () => setDialog( 'setup' ) }>
							{ __( 'Set up two-factor authentication', 'nsol-security-monitor' ) }
						</Button>
					</>
				) }
			</Card>

			<Card title={ __( 'If you lose your phone', 'nsol-security-monitor' ) }>
				<ul className="nsolsm-bullets">
					<li>{ __( 'Log in with one of your backup codes instead of the app code.', 'nsol-security-monitor' ) }</li>
					<li>{ __( 'Or ask another administrator to reset two-factor for your account (Users screen or Login Security).', 'nsol-security-monitor' ) }</li>
					<li>{ __( 'Site owners with server access can run: wp nsolsm 2fa reset <username>', 'nsol-security-monitor' ) }</li>
				</ul>
			</Card>

			{ dialog === 'setup' && (
				<PasswordDialog
					title={ __( 'Confirm it is you', 'nsol-security-monitor' ) }
					intro={ data.enabled ? __( 'Enter your password to connect a new authenticator app. Your current app keeps working until you confirm a code from the new one.', 'nsol-security-monitor' ) : __( 'Enter your password to start setting up two-factor authentication.', 'nsol-security-monitor' ) }
					confirmLabel={ __( 'Continue', 'nsol-security-monitor' ) }
					onCancel={ () => setDialog( null ) }
					onSubmit={ ( pw ) =>
						api.twofaSetup( pw ).then( ( s ) => {
							setDialog( null );
							setSetup( s );
						} )
					}
				/>
			) }
			{ dialog === 'codes' && (
				<PasswordDialog
					title={ __( 'Create new backup codes', 'nsol-security-monitor' ) }
					intro={ __( 'Your old backup codes stop working.', 'nsol-security-monitor' ) }
					confirmLabel={ __( 'Create new codes', 'nsol-security-monitor' ) }
					onCancel={ () => setDialog( null ) }
					onSubmit={ ( pw ) =>
						api.twofaNewCodes( pw ).then( ( r ) => {
							setDialog( null );
							setCodes( r.backup_codes );
						} )
					}
				/>
			) }
			{ dialog === 'disable' && (
				<PasswordDialog
					title={ __( 'Turn off two-factor authentication?', 'nsol-security-monitor' ) }
					intro={ __( 'Your password alone will be enough to log in. Your backup codes stop working.', 'nsol-security-monitor' ) }
					confirmLabel={ __( 'Turn off', 'nsol-security-monitor' ) }
					danger
					onCancel={ () => setDialog( null ) }
					onSubmit={ ( pw ) =>
						api.twofaDisable( pw ).then( () => {
							setDialog( null );
							setToast( __( 'Two-factor authentication is off.', 'nsol-security-monitor' ) );
							reload();
						} )
					}
				/>
			) }
		</>
	);
}
