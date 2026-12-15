import { useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { getConfig } from '../lib/config';
import { Card, ErrorState, Notice, PageHeader } from '../components/ui';

const SECTIONS: [ string, string ][] = [
	[ 'health', __( 'Security health checks', 'nsol-security-monitor' ) ],
	[ 'malware', __( 'Malware scanning', 'nsol-security-monitor' ) ],
	[ 'vulnerabilities', __( 'Vulnerabilities and updates', 'nsol-security-monitor' ) ],
	[ 'integrity', __( 'File integrity', 'nsol-security-monitor' ) ],
	[ 'logins', __( 'Logins and accounts', 'nsol-security-monitor' ) ],
	[ 'quarantine', __( 'Quarantine and recovery', 'nsol-security-monitor' ) ],
	[ 'hardening', __( 'Hardening checklist', 'nsol-security-monitor' ) ],
	[ 'events', __( 'Security activity (high and critical events)', 'nsol-security-monitor' ) ],
];

const STORE = 'nsolsmReportForm';

interface FormState {
	days: string;
	from: string;
	to: string;
	prepared_for: string;
	prepared_by: string;
	notes: string;
	sections: string[];
}

function initial(): FormState {
	const base: FormState = { days: '30', from: '', to: '', prepared_for: '', prepared_by: '', notes: '', sections: SECTIONS.map( ( s ) => s[ 0 ] ) };
	try {
		// Only author and section choices are remembered, in this browser only.
		const saved = JSON.parse( window.localStorage.getItem( STORE ) ?? '{}' ) as Partial< FormState >;
		return { ...base, prepared_by: saved.prepared_by ?? '', sections: Array.isArray( saved.sections ) && saved.sections.length ? saved.sections : base.sections };
	} catch {
		return base;
	}
}

export function Reports() {
	const cfg = getConfig().reports;
	const [ form, setForm ] = useState< FormState >( initial );
	if ( ! cfg ) {
		return <ErrorState message={ __( 'You are not allowed to create security reports.', 'nsol-security-monitor' ) } />;
	}
	const set = ( key: keyof FormState, value: string | string[] ) => setForm( { ...form, [ key ]: value } );
	const remember = () => {
		try {
			window.localStorage.setItem( STORE, JSON.stringify( { prepared_by: form.prepared_by, sections: form.sections } ) );
		} catch {
			// Storage unavailable: nothing to remember.
		}
	};
	const toggle = ( id: string ) => set( 'sections', form.sections.includes( id ) ? form.sections.filter( ( s ) => s !== id ) : [ ...form.sections, id ] );
	const custom = form.days === 'custom';
	const invalid = form.sections.length === 0 || ( custom && ( ! form.from || ( !! form.to && form.to < form.from ) ) );

	return (
		<>
			<PageHeader
				title={ __( 'Security reports', 'nsol-security-monitor' ) }
				description={ __( 'A client-friendly summary of what the monitoring recorded in a period. Open it in a new tab and use your browser\'s Print > Save as PDF, or download it as an HTML file.', 'nsol-security-monitor' ) }
			/>
			<form className="nsolsm-report-form" method="post" action={ cfg.url } target="_blank" onSubmit={ remember }>
				<input type="hidden" name="action" value={ cfg.action } />
				<input type="hidden" name="_wpnonce" value={ cfg.nonce } />
				{ ! custom && <input type="hidden" name="days" value={ form.days } /> }
				{ form.sections.map( ( s ) => (
					<input key={ s } type="hidden" name="sections[]" value={ s } />
				) ) }
				<div className="nsolsm-split">
					<Card title={ __( 'Period and recipient', 'nsol-security-monitor' ) }>
						<div className="nsolsm-form-grid">
							<label className="nsolsm-field">
								<span className="nsolsm-field__label">{ __( 'Period', 'nsol-security-monitor' ) }</span>
								<select className="nsolsm-select" value={ form.days } onChange={ ( e ) => set( 'days', e.target.value ) }>
									<option value="7">{ __( 'Last 7 days', 'nsol-security-monitor' ) }</option>
									<option value="30">{ __( 'Last 30 days', 'nsol-security-monitor' ) }</option>
									<option value="90">{ __( 'Last 90 days', 'nsol-security-monitor' ) }</option>
									<option value="custom">{ __( 'Custom dates', 'nsol-security-monitor' ) }</option>
								</select>
							</label>
							{ custom && (
								<div className="nsolsm-form-row">
									<label className="nsolsm-field">
										<span className="nsolsm-field__label">{ __( 'From', 'nsol-security-monitor' ) }</span>
										<input type="date" className="nsolsm-input" name="from" value={ form.from } onChange={ ( e ) => set( 'from', e.target.value ) } required />
									</label>
									<label className="nsolsm-field">
										<span className="nsolsm-field__label">{ __( 'To', 'nsol-security-monitor' ) }</span>
										<input type="date" className="nsolsm-input" name="to" value={ form.to } min={ form.from } onChange={ ( e ) => set( 'to', e.target.value ) } />
									</label>
								</div>
							) }
							<label className="nsolsm-field">
								<span className="nsolsm-field__label">{ __( 'Prepared for (optional)', 'nsol-security-monitor' ) }</span>
								<input type="text" className="nsolsm-input" name="prepared_for" maxLength={ 120 } value={ form.prepared_for } onChange={ ( e ) => set( 'prepared_for', e.target.value ) } />
							</label>
							<label className="nsolsm-field">
								<span className="nsolsm-field__label">{ __( 'Prepared by (optional)', 'nsol-security-monitor' ) }</span>
								<input type="text" className="nsolsm-input" name="prepared_by" maxLength={ 120 } value={ form.prepared_by } onChange={ ( e ) => set( 'prepared_by', e.target.value ) } />
							</label>
							<label className="nsolsm-field">
								<span className="nsolsm-field__label">{ __( 'Notes for the reader (optional)', 'nsol-security-monitor' ) }</span>
								<textarea className="nsolsm-input" name="notes" rows={ 4 } maxLength={ 2000 } value={ form.notes } onChange={ ( e ) => set( 'notes', e.target.value ) } />
							</label>
						</div>
					</Card>
					<Card title={ __( 'Sections', 'nsol-security-monitor' ) }>
						<ul className="nsolsm-plainlist nsolsm-report-sections">
							{ SECTIONS.map( ( [ id, label ] ) => (
								<li key={ id }>
									<label>
										<input type="checkbox" checked={ form.sections.includes( id ) } onChange={ () => toggle( id ) } /> { label }
									</label>
								</li>
							) ) }
						</ul>
						{ form.sections.includes( 'events' ) && (
							<p className="nsolsm-muted">{ __( 'Event details can contain user names. Remove this section before sharing the report outside your organization if that matters.', 'nsol-security-monitor' ) }</p>
						) }
					</Card>
				</div>
				<Notice tone="info">
					{ __( 'Reports contain only data NSOL Security Monitor recorded on this site. Period counts come from the activity log and are limited by its retention setting. A report is not a guarantee that the site is secure, and it says so.', 'nsol-security-monitor' ) }
				</Notice>
				<div className="nsolsm-report-actions">
					<button type="submit" className="nsolsm-btn nsolsm-btn--primary" disabled={ invalid }>
						{ __( 'Open report', 'nsol-security-monitor' ) }
					</button>
					<button type="submit" className="nsolsm-btn nsolsm-btn--secondary" name="download" value="1" disabled={ invalid }>
						{ __( 'Download HTML', 'nsol-security-monitor' ) }
					</button>
				</div>
			</form>
		</>
	);
}
