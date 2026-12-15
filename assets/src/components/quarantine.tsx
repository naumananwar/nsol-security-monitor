import { Modal } from '@wordpress/components';
import { useEffect, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { api, errorMessage, type QuarantinePreflight, type QuarantineResult, type QuarantineTarget } from '../lib/api';
import { Button, LoadingState, Notice } from './ui';

function formatBytes( n: number ): string {
	if ( n < 1024 ) {
		return sprintf( /* translators: %d: bytes */ __( '%d bytes', 'nsol-security-monitor' ), n );
	}
	if ( n < 1048576 ) {
		return `${ ( n / 1024 ).toFixed( 1 ) } KB`;
	}
	return `${ ( n / 1048576 ).toFixed( 1 ) } MB`;
}

export { formatBytes };

/**
 * Checks a file, explains blockers and warnings, collects confirmations,
 * then quarantines it. For files with an official WordPress.org copy it
 * explains how to restore the original by re-installing.
 */
export function QuarantineDialog( props: { target: QuarantineTarget; onDone: ( r: QuarantineResult ) => void; onCancel: () => void } ) {
	const [ check, setCheck ] = useState< QuarantinePreflight | null >( null );
	const [ error, setError ] = useState< string | null >( null );
	const [ confirmed, setConfirmed ] = useState< string[] >( [] );
	const [ note, setNote ] = useState( '' );
	const [ busy, setBusy ] = useState< 'quarantine' | null >( null );

	useEffect( () => {
		api.quarantinePreflight( props.target )
			.then( setCheck )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) );
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, [] );

	const required = check ? check.warnings.filter( ( w ) => w.confirm ).map( ( w ) => w.code ) : [];
	const ready = required.every( ( c ) => confirmed.includes( c ) );
	const officialPossible = !! check?.official && ! check.official.matches;

	const run = () => {
		setBusy( 'quarantine' );
		setError( null );
		api.quarantineFile( props.target, confirmed, note )
			.then( props.onDone )
			.catch( ( e: unknown ) => setError( errorMessage( e ) ) )
			.finally( () => setBusy( null ) );
	};

	const toggle = ( code: string, on: boolean ) => setConfirmed( ( c ) => ( on ? [ ...c, code ] : c.filter( ( x ) => x !== code ) ) );

	return (
		<Modal title={ __( 'Quarantine file', 'nsol-security-monitor' ) } onRequestClose={ props.onCancel } className="nsolsm-modal nsolsm-modal--wide">
			<div className="nsolsm-modal__body">
				{ ! check && ! error && <LoadingState label={ __( 'Checking the file…', 'nsol-security-monitor' ) } /> }
				{ error && <Notice tone="danger">{ error }</Notice> }
				{ check && (
					<>
						<p className="nsolsm-mono nsolsm-break">{ check.path }</p>
						{ check.sha256 && (
							<p className="nsolsm-muted">
								{ formatBytes( check.size ) } · SHA-256 <span className="nsolsm-mono">{ check.sha256.slice( 0, 16 ) }…</span>
							</p>
						) }
						{ check.blockers.map( ( b ) => (
							<Notice key={ b.code } tone={ b.code === 'core' || b.code === 'missing' ? 'warning' : 'danger' }>
								{ b.message }
							</Notice>
						) ) }
						{ check.allowed && (
							<>
								<p>
									{ __( 'The file is copied into the encrypted quarantine folder, the copy is verified, and only then is the original removed. You can restore it at any time. If your site returns errors right afterwards, the file is put back automatically.', 'nsol-security-monitor' ) }
								</p>
								{ check.warnings.map( ( w ) =>
									w.confirm ? (
										<label key={ w.code } className="nsolsm-check nsolsm-check--warning">
											<input type="checkbox" checked={ confirmed.includes( w.code ) } onChange={ ( e ) => toggle( w.code, e.target.checked ) } />
											<span>{ w.message }</span>
										</label>
									) : (
										<Notice key={ w.code } tone="info">
											{ w.message }
										</Notice>
									)
								) }
								<label className="nsolsm-field">
									<span className="nsolsm-field__label">{ __( 'Note (optional)', 'nsol-security-monitor' ) }</span>
									<input className="nsolsm-input" value={ note } maxLength={ 191 } onChange={ ( e ) => setNote( e.target.value ) } />
								</label>
							</>
						) }
						{ officialPossible && check.official && (
							<Notice tone="info" title={ __( 'Restore the original', 'nsol-security-monitor' ) }>
								{ check.official.kind === 'core'
									? sprintf(
										/* translators: %s: source, e.g. "WordPress 6.6.2" */
										__( 'This file differs from %s. To restore the original files, re-install WordPress from Dashboard > Updates ("Re-install version").', 'nsol-security-monitor' ),
										check.official.label
									)
									: sprintf(
										/* translators: %s: source, e.g. "Akismet 5.3" */
										__( 'This file differs from %s on WordPress.org. To restore the original files, re-install the plugin (delete it and install it again from Plugins > Add New, or upload the same version).', 'nsol-security-monitor' ),
										check.official.label
									) }
							</Notice>
						) }
					</>
				) }
			</div>
			<div className="nsolsm-modal__actions">
				<Button variant="ghost" onClick={ props.onCancel }>
					{ __( 'Cancel', 'nsol-security-monitor' ) }
				</Button>
				{ check?.allowed && (
					<Button variant="danger" onClick={ run } busy={ busy === 'quarantine' } disabled={ ! ready || !! busy }>
						{ __( 'Quarantine file', 'nsol-security-monitor' ) }
					</Button>
				) }
			</div>
		</Modal>
	);
}
