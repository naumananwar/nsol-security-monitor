import { useEffect, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { api, type ApiError, type FieldSchema, type SettingsSection } from '../lib/api';
import { useApi } from '../lib/useApi';
import { Button, Card, ConfirmDialog, ErrorState, LoadingState, Notice, PageHeader, Toast } from '../components/ui';

type Values = Record< string, unknown >;

export function Settings() {
	const { data, error, loading, reload } = useApi( api.settings );
	const ready = !! data;

	// Deep links such as #nsolsm-login-xmlrpc (from the Hardening screen) scroll to the field once the form exists.
	useEffect( () => {
		const hash = window.location.hash.slice( 1 );
		if ( ! ready || ! /^nsolsm-[a-z0-9_-]+$/.test( hash ) ) {
			return;
		}
		const el = document.getElementById( hash );
		if ( el ) {
			el.scrollIntoView( { block: 'center' } );
			if ( el instanceof HTMLInputElement || el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement ) {
				el.focus( { preventScroll: true } );
			}
		}
	}, [ ready ] );

	if ( loading && ! data ) {
		return <LoadingState label={ __( 'Loading settings…', 'nsol-security-monitor' ) } />;
	}
	if ( error || ! data ) {
		return <ErrorState message={ error ?? '' } onRetry={ reload } />;
	}

	return (
		<>
			<PageHeader title={ __( 'Settings', 'nsol-security-monitor' ) } description={ __( 'Every change is validated on the server and recorded in the activity log.', 'nsol-security-monitor' ) } />
			{ Object.entries( data.schema ).map( ( [ id, section ] ) => (
				<div key={ id } id={ `nsolsm-section-${ id }` } className="nsolsm-anchor">
					<SectionForm id={ id } section={ section } initial={ data.values[ id ] ?? {} } />
				</div>
			) ) }
		</>
	);
}

function SectionForm( props: { id: string; section: SettingsSection; initial: Values } ) {
	const [ saved, setSaved ] = useState< Values >( props.initial );
	const [ values, setValues ] = useState< Values >( props.initial );
	const [ busy, setBusy ] = useState( false );
	const [ fieldErrors, setFieldErrors ] = useState< Record< string, string > >( {} );
	const [ formError, setFormError ] = useState< string | null >( null );
	const [ toast, setToast ] = useState< string | null >( null );
	const [ confirming, setConfirming ] = useState( false );

	useEffect( () => {
		setSaved( props.initial );
		setValues( props.initial );
	}, [ props.initial ] );

	const dirty = JSON.stringify( values ) !== JSON.stringify( saved );
	// Turning on data deletion is destructive later; ask for explicit confirmation.
	const needsConfirm = props.id === 'advanced' && values.delete_data_on_uninstall === true && saved.delete_data_on_uninstall !== true;

	const save = () => {
		setBusy( true );
		setFieldErrors( {} );
		setFormError( null );
		api.saveSettings( props.id, values )
			.then( ( res ) => {
				setSaved( res.values );
				setValues( res.values );
				setToast( res.changed.length ? __( 'Settings saved.', 'nsol-security-monitor' ) : __( 'No changes to save.', 'nsol-security-monitor' ) );
			} )
			.catch( ( err: ApiError ) => {
				if ( err?.data?.fields ) {
					setFieldErrors( err.data.fields );
				}
				setFormError( err?.message ?? __( 'Could not save settings.', 'nsol-security-monitor' ) );
			} )
			.finally( () => {
				setBusy( false );
				setConfirming( false );
			} );
	};

	return (
		<Card title={ props.section.label } subtitle={ props.section.description }>
			<form
				className="nsolsm-form"
				onSubmit={ ( e ) => {
					e.preventDefault();
					if ( needsConfirm ) {
						setConfirming( true );
					} else {
						save();
					}
				} }
			>
				{ formError && (
					<Notice tone="danger" onDismiss={ () => setFormError( null ) }>
						{ formError }
					</Notice>
				) }
				{ Object.entries( props.section.fields ).map( ( [ key, field ] ) => (
					<Field
						key={ key }
						id={ `nsolsm-${ props.id }-${ key }` }
						field={ field }
						value={ values[ key ] }
						error={ fieldErrors[ key ] }
						onChange={ ( v ) => setValues( ( prev ) => ( { ...prev, [ key ]: v } ) ) }
					/>
				) ) }
				<div className="nsolsm-form__actions">
					<Button type="submit" variant="primary" disabled={ ! dirty } busy={ busy }>
						{ __( 'Save changes', 'nsol-security-monitor' ) }
					</Button>
					{ dirty && (
						<Button variant="ghost" onClick={ () => setValues( saved ) }>
							{ __( 'Discard', 'nsol-security-monitor' ) }
						</Button>
					) }
				</div>
			</form>
			{ confirming && (
				<ConfirmDialog
					title={ __( 'Delete data on uninstall?', 'nsol-security-monitor' ) }
					confirmLabel={ __( 'Enable data deletion', 'nsol-security-monitor' ) }
					danger
					busy={ busy }
					onCancel={ () => setConfirming( false ) }
					onConfirm={ save }
				>
					<p>
						{ __(
							'When the plugin is deleted, all NSOL Security Monitor tables, settings and security logs will be removed permanently. This cannot be undone. Quarantined files are never deleted automatically.',
							'nsol-security-monitor'
						) }
					</p>
				</ConfirmDialog>
			) }
			{ toast && <Toast message={ toast } onDone={ () => setToast( null ) } /> }
		</Card>
	);
}

function Field( props: { id: string; field: FieldSchema; value: unknown; error?: string; onChange: ( v: unknown ) => void } ) {
	const { field, id } = props;
	const describedBy = field.help || props.error ? `${ id }-help` : undefined;

	let control;
	switch ( field.type ) {
		case 'bool':
			control = (
				<label className="nsolsm-toggle">
					<input id={ id } type="checkbox" checked={ props.value === true } onChange={ ( e ) => props.onChange( e.target.checked ) } aria-describedby={ describedBy } />
					<span className="nsolsm-toggle__track" aria-hidden="true" />
					<span className="nsolsm-toggle__label">{ field.label }</span>
				</label>
			);
			break;
		case 'enum':
			control = (
				<select id={ id } className="nsolsm-select" value={ String( props.value ?? '' ) } onChange={ ( e ) => props.onChange( e.target.value ) } aria-describedby={ describedBy }>
					{ Object.entries( field.options ?? {} ).map( ( [ v, label ] ) => (
						<option key={ v } value={ v }>
							{ label }
						</option>
					) ) }
				</select>
			);
			break;
		case 'multi_enum': {
			const selected = Array.isArray( props.value ) ? ( props.value as string[] ) : [];
			control = (
				<fieldset id={ id } className="nsolsm-checklist" aria-describedby={ describedBy }>
					<legend className="screen-reader-text">{ field.label }</legend>
					{ Object.entries( field.options ?? {} ).map( ( [ v, label ] ) => (
						<label key={ v } className="nsolsm-checklist__item">
							<input
								type="checkbox"
								checked={ selected.includes( v ) }
								onChange={ ( e ) => props.onChange( e.target.checked ? [ ...selected, v ] : selected.filter( ( x ) => x !== v ) ) }
							/>
							{ label }
						</label>
					) ) }
				</fieldset>
			);
			break;
		}
		case 'int':
			control = (
				<input
					id={ id }
					className="nsolsm-input nsolsm-input--narrow"
					type="number"
					min={ field.min }
					max={ field.max }
					value={ String( props.value ?? '' ) }
					onChange={ ( e ) => props.onChange( e.target.value === '' ? '' : Number( e.target.value ) ) }
					aria-describedby={ describedBy }
				/>
			);
			break;
		case 'ip_list':
		case 'email_list':
		case 'token_list':
		case 'path_list':
		case 'pattern_list':
			control = (
				<textarea
					id={ id }
					className="nsolsm-input nsolsm-textarea"
					rows={ 4 }
					value={ Array.isArray( props.value ) ? ( props.value as string[] ).join( '\n' ) : String( props.value ?? '' ) }
					onChange={ ( e ) => props.onChange( e.target.value.split( /\n/ ) ) }
					spellCheck={ false }
					aria-describedby={ describedBy }
				/>
			);
			break;
		default:
			control = <input id={ id } className="nsolsm-input" type="text" value={ String( props.value ?? '' ) } onChange={ ( e ) => props.onChange( e.target.value ) } aria-describedby={ describedBy } />;
	}

	return (
		<div className={ `nsolsm-field${ props.error ? ' has-error' : '' }` }>
			{ field.type === 'multi_enum' && <div className="nsolsm-field__label">{ field.label }</div> }
			{ field.type !== 'bool' && field.type !== 'multi_enum' && (
				<label className="nsolsm-field__label" htmlFor={ id }>
					{ field.label }
				</label>
			) }
			{ control }
			{ ( props.error || field.help ) && (
				<p id={ `${ id }-help` } className={ props.error ? 'nsolsm-field__error' : 'nsolsm-field__help' }>
					{ props.error ?? field.help }
				</p>
			) }
		</div>
	);
}
