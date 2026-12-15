import { useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { api, errorMessage, type AddonInfo, type LicenseState } from '../lib/api';
import { formatDateTime } from '../lib/format';
import { useApi } from '../lib/useApi';
import { Badge, Button, Card, Notice, Toast } from './ui';

function licenseLabel( s: LicenseState[ 'state' ] ): [ string, 'good' | 'warning' | 'danger' | 'neutral' ] {
	return {
		valid: [ __( 'Licence active', 'nsol-security-monitor' ), 'good' ],
		expired: [ __( 'Licence expired', 'nsol-security-monitor' ), 'warning' ],
		invalid: [ __( 'Licence not valid', 'nsol-security-monitor' ), 'danger' ],
		inactive: [ __( 'Not activated', 'nsol-security-monitor' ), 'neutral' ],
		unknown: [ __( 'Licence state unknown', 'nsol-security-monitor' ), 'neutral' ],
	}[ s ] as [ string, 'good' | 'warning' | 'danger' | 'neutral' ];
}

function Addon( props: { addon: AddonInfo; onChange: () => void } ) {
	const a = props.addon;
	const [ key, setKey ] = useState( '' );
	const [ busy, setBusy ] = useState( '' );
	const [ toast, setToast ] = useState< { m: string; t: 'good' | 'danger' } | null >( null );
	const act = ( action: 'activate' | 'deactivate' | 'refresh' ) => {
		setBusy( action );
		api.addonLicense( a.id, action, action === 'activate' ? key : '' )
			.then( () => {
				setKey( '' );
				setToast( { m: __( 'Licence updated.', 'nsol-security-monitor' ), t: 'good' } );
				props.onChange();
			} )
			.catch( ( e ) => setToast( { m: errorMessage( e ), t: 'danger' } ) )
			.finally( () => setBusy( '' ) );
	};
	const lic = a.license;
	const [ label, tone ] = lic ? licenseLabel( lic.state ) : [ '', 'neutral' as const ];
	return (
		<div className="nsolsm-addon">
			<div className="nsolsm-addon__head">
				<strong>{ a.name }</strong>
				<span className="nsolsm-muted">{ a.version }</span>
				{ a.status === 'active' ? <Badge tone="good" dot>{ __( 'Active', 'nsol-security-monitor' ) }</Badge> : <Badge tone="danger" dot>{ __( 'Not loaded', 'nsol-security-monitor' ) }</Badge> }
				{ lic && <Badge tone={ tone }>{ label }</Badge> }
			</div>
			{ a.error && <p className="nsolsm-text-warning">{ a.error }</p> }
			{ lic && (
				<div className="nsolsm-muted">
					{ [
						lic.plan,
						lic.key_hint && sprintf( /* translators: %s: last characters of the key */ __( 'Key %s', 'nsol-security-monitor' ), lic.key_hint ),
						lic.expires_at ? sprintf( /* translators: %s: date */ __( 'Ends %s', 'nsol-security-monitor' ), formatDateTime( new Date( lic.expires_at * 1000 ).toISOString() ) ) : '',
						lic.sites_max !== null ? sprintf( /* translators: 1: used, 2: limit */ __( '%1$d of %2$d sites', 'nsol-security-monitor' ), lic.sites_used ?? 0, lic.sites_max ) : '',
						lic.message,
					]
						.filter( Boolean )
						.join( ' · ' ) }
				</div>
			) }
			{ lic && (
				<div className="nsolsm-addon__license">
					{ lic.state !== 'valid' && (
						<>
							<input type="password" className="nsolsm-input nsolsm-input--narrow" autoComplete="off" placeholder={ __( 'Licence key', 'nsol-security-monitor' ) } aria-label={ __( 'Licence key', 'nsol-security-monitor' ) } value={ key } onChange={ ( e ) => setKey( e.target.value ) } />
							<Button size="sm" variant="primary" onClick={ () => act( 'activate' ) } busy={ busy === 'activate' } disabled={ ! key.trim() || !! busy }>
								{ __( 'Activate', 'nsol-security-monitor' ) }
							</Button>
						</>
					) }
					<Button size="sm" onClick={ () => act( 'refresh' ) } busy={ busy === 'refresh' } disabled={ !! busy }>
						{ __( 'Check again', 'nsol-security-monitor' ) }
					</Button>
					{ lic.state !== 'inactive' && (
						<Button size="sm" variant="ghost" onClick={ () => act( 'deactivate' ) } busy={ busy === 'deactivate' } disabled={ !! busy }>
							{ __( 'Deactivate on this site', 'nsol-security-monitor' ) }
						</Button>
					) }
					{ a.account_url && (
						<a href={ a.account_url } target="_blank" rel="noopener noreferrer">
							{ __( 'Manage licence', 'nsol-security-monitor' ) }
						</a>
					) }
				</div>
			) }
			{ toast && <Toast message={ toast.m } tone={ toast.t } onDone={ () => setToast( null ) } /> }
		</div>
	);
}

export function AddonsCard() {
	const { data, error, reload } = useApi( api.addons );
	if ( error ) {
		return null;
	}
	return (
		<Card title={ __( 'Edition and add-ons', 'nsol-security-monitor' ) } subtitle={ data ? sprintf( /* translators: 1: edition, 2: API version */ __( 'Edition: %1$s · Extension API %2$d', 'nsol-security-monitor' ), data.edition.name, data.api_version ) : undefined }>
			{ data && data.addons.length === 0 && (
				<p className="nsolsm-muted">
					{ __( 'No add-ons are installed. Every feature on these screens is part of the free plugin and works without a licence.', 'nsol-security-monitor' ) }
				</p>
			) }
			{ data && data.addons.map( ( a ) => <Addon key={ a.id } addon={ a } onChange={ reload } /> ) }
			{ data && data.addons.some( ( a ) => a.license ) && (
				<Notice tone="info">{ __( 'Licence keys are passed to the add-on and are never shown again or written to the activity log. Protection never stops because of a licence: an add-on may stop updates or support when its licence ends.', 'nsol-security-monitor' ) }</Notice>
			) }
		</Card>
	);
}
