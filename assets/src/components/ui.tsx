/**
 * NSOL Security Monitor design system primitives.
 */
import { Modal } from '@wordpress/components';
import { useEffect, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import type { ReactNode } from 'react';
import type { Severity } from '../lib/api';

type Tone = 'neutral' | 'good' | 'warning' | 'danger' | 'info' | 'accent';

function cx( ...parts: ( string | false | null | undefined )[] ): string {
	return parts.filter( Boolean ).join( ' ' );
}

/* ---------- Layout ---------- */

export function Card( props: {
	title?: ReactNode;
	subtitle?: ReactNode;
	actions?: ReactNode;
	children: ReactNode;
	className?: string;
	flush?: boolean;
} ) {
	return (
		<section className={ cx( 'nsolsm-card', props.flush && 'nsolsm-card--flush', props.className ) }>
			{ ( props.title || props.actions ) && (
				<header className="nsolsm-card__header">
					<div>
						{ props.title && <h2 className="nsolsm-card__title">{ props.title }</h2> }
						{ props.subtitle && <p className="nsolsm-card__subtitle">{ props.subtitle }</p> }
					</div>
					{ props.actions && <div className="nsolsm-card__actions">{ props.actions }</div> }
				</header>
			) }
			<div className="nsolsm-card__body">{ props.children }</div>
		</section>
	);
}

export function Grid( props: { cols?: 2 | 3 | 4; children: ReactNode } ) {
	return <div className={ `nsolsm-grid nsolsm-grid--${ props.cols ?? 4 }` }>{ props.children }</div>;
}

export function PageHeader( props: { title: string; description?: string; actions?: ReactNode } ) {
	return (
		<div className="nsolsm-page-header">
			<div>
				<h2 className="nsolsm-page-header__title">{ props.title }</h2>
				{ props.description && <p className="nsolsm-page-header__desc">{ props.description }</p> }
			</div>
			{ props.actions && <div className="nsolsm-page-header__actions">{ props.actions }</div> }
		</div>
	);
}

/* ---------- KPI ---------- */

export function KpiCard( props: {
	label: string;
	value: ReactNode;
	tone?: Tone;
	hint?: ReactNode;
	icon?: ReactNode;
} ) {
	return (
		<div className={ cx( 'nsolsm-kpi', `nsolsm-kpi--${ props.tone ?? 'neutral' }` ) }>
			<div className="nsolsm-kpi__top">
				<span className="nsolsm-kpi__label">{ props.label }</span>
				{ props.icon && <span className="nsolsm-kpi__icon" aria-hidden="true">{ props.icon }</span> }
			</div>
			<div className="nsolsm-kpi__value">{ props.value }</div>
			{ props.hint && <div className="nsolsm-kpi__hint">{ props.hint }</div> }
		</div>
	);
}

/* ---------- Badges ---------- */

export function Badge( props: { tone?: Tone; children: ReactNode; dot?: boolean } ) {
	return (
		<span className={ cx( 'nsolsm-badge', `nsolsm-badge--${ props.tone ?? 'neutral' }` ) }>
			{ props.dot && <span className="nsolsm-badge__dot" aria-hidden="true" /> }
			{ props.children }
		</span>
	);
}

const SEVERITY_TONE: Record< Severity, Tone > = {
	info: 'info',
	warning: 'warning',
	high: 'danger',
	critical: 'danger',
};

export function severityLabel( s: Severity ): string {
	switch ( s ) {
		case 'critical':
			return __( 'Critical', 'nsol-security-monitor' );
		case 'high':
			return __( 'High', 'nsol-security-monitor' );
		case 'warning':
			return __( 'Warning', 'nsol-security-monitor' );
		default:
			return __( 'Info', 'nsol-security-monitor' );
	}
}

export function SeverityBadge( props: { severity: Severity } ) {
	return (
		<span className={ cx( 'nsolsm-badge', `nsolsm-badge--${ SEVERITY_TONE[ props.severity ] }`, props.severity === 'critical' && 'nsolsm-badge--solid' ) }>
			<span className="nsolsm-badge__dot" aria-hidden="true" />
			{ severityLabel( props.severity ) }
		</span>
	);
}

export function StatusDot( props: { status: 'good' | 'warning' | 'bad' | 'unknown'; label?: string } ) {
	const tone = { good: 'good', warning: 'warning', bad: 'danger', unknown: 'neutral' }[ props.status ];
	return <span className={ `nsolsm-status-dot nsolsm-status-dot--${ tone }` } role="img" aria-label={ props.label ?? props.status } />;
}

/* ---------- Buttons ---------- */

export function Button( props: {
	children: ReactNode;
	onClick?: () => void;
	variant?: 'primary' | 'secondary' | 'ghost' | 'danger';
	size?: 'sm' | 'md';
	disabled?: boolean;
	busy?: boolean;
	type?: 'button' | 'submit';
	href?: string;
} ) {
	const className = cx( 'nsolsm-btn', `nsolsm-btn--${ props.variant ?? 'secondary' }`, props.size === 'sm' && 'nsolsm-btn--sm', props.busy && 'is-busy' );
	if ( props.href ) {
		return (
			<a className={ className } href={ props.href }>
				{ props.children }
			</a>
		);
	}
	return (
		<button type={ props.type ?? 'button' } className={ className } onClick={ props.onClick } disabled={ props.disabled || props.busy } aria-busy={ props.busy || undefined }>
			{ props.busy && <Spinner size="sm" /> }
			{ props.children }
		</button>
	);
}

/* ---------- Feedback ---------- */

export function Spinner( props: { size?: 'sm' | 'md'; label?: string } ) {
	return (
		<span className={ cx( 'nsolsm-spinner', props.size === 'sm' && 'nsolsm-spinner--sm' ) } role="status">
			<span className="screen-reader-text">{ props.label ?? __( 'Loading', 'nsol-security-monitor' ) }</span>
		</span>
	);
}

export function Skeleton( props: { lines?: number; height?: number } ) {
	return (
		<div className="nsolsm-skeleton" aria-hidden="true">
			{ Array.from( { length: props.lines ?? 3 } ).map( ( _, i ) => (
				<span key={ i } className="nsolsm-skeleton__line" style={ { height: props.height ?? 12 } } />
			) ) }
		</div>
	);
}

export function LoadingState( props: { label?: string } ) {
	return (
		<div className="nsolsm-state nsolsm-state--loading">
			<Spinner />
			<span>{ props.label ?? __( 'Loading…', 'nsol-security-monitor' ) }</span>
		</div>
	);
}

export function EmptyState( props: { title: string; description?: ReactNode; action?: ReactNode; icon?: ReactNode } ) {
	return (
		<div className="nsolsm-state nsolsm-state--empty">
			<div className="nsolsm-state__icon" aria-hidden="true">{ props.icon ?? <ShieldIcon /> }</div>
			<h3 className="nsolsm-state__title">{ props.title }</h3>
			{ props.description && <p className="nsolsm-state__desc">{ props.description }</p> }
			{ props.action }
		</div>
	);
}

export function ErrorState( props: { message: string; onRetry?: () => void } ) {
	return (
		<div className="nsolsm-state nsolsm-state--error" role="alert">
			<div className="nsolsm-state__icon" aria-hidden="true"><AlertIcon /></div>
			<h3 className="nsolsm-state__title">{ __( 'Something went wrong', 'nsol-security-monitor' ) }</h3>
			<p className="nsolsm-state__desc">{ props.message }</p>
			{ props.onRetry && (
				<Button onClick={ props.onRetry }>{ __( 'Try again', 'nsol-security-monitor' ) }</Button>
			) }
		</div>
	);
}

export function Notice( props: { tone?: Tone; title?: string; children: ReactNode; onDismiss?: () => void } ) {
	return (
		<div className={ cx( 'nsolsm-notice', `nsolsm-notice--${ props.tone ?? 'info' }` ) } role={ props.tone === 'danger' ? 'alert' : 'status' }>
			<div className="nsolsm-notice__body">
				{ props.title && <strong className="nsolsm-notice__title">{ props.title }</strong> }
				<div>{ props.children }</div>
			</div>
			{ props.onDismiss && (
				<button type="button" className="nsolsm-notice__close" onClick={ props.onDismiss } aria-label={ __( 'Dismiss', 'nsol-security-monitor' ) }>
					×
				</button>
			) }
		</div>
	);
}

/** Auto-dismissing toast. */
export function Toast( props: { message: string; tone?: Tone; onDone: () => void } ) {
	useEffect( () => {
		const t = window.setTimeout( props.onDone, 4000 );
		return () => window.clearTimeout( t );
	}, [ props.onDone ] );
	return (
		<div className={ cx( 'nsolsm-toast', `nsolsm-toast--${ props.tone ?? 'good' }` ) } role="status" aria-live="polite">
			{ props.message }
		</div>
	);
}

export function ProgressBar( props: { value: number; max?: number; label?: string; tone?: Tone } ) {
	const max = props.max ?? 100;
	const pct = max > 0 ? Math.min( 100, Math.max( 0, ( props.value / max ) * 100 ) ) : 0;
	return (
		<div className="nsolsm-progress">
			{ props.label && (
				<div className="nsolsm-progress__label">
					<span>{ props.label }</span>
					<span>{ Math.round( pct ) }%</span>
				</div>
			) }
			<div className="nsolsm-progress__track" role="progressbar" aria-valuemin={ 0 } aria-valuemax={ max } aria-valuenow={ props.value }>
				<div className={ cx( 'nsolsm-progress__fill', `nsolsm-progress__fill--${ props.tone ?? 'accent' }` ) } style={ { width: `${ pct }%` } } />
			</div>
		</div>
	);
}

export function Tooltip( props: { text: string; children: ReactNode } ) {
	return (
		<span className="nsolsm-tooltip" tabIndex={ 0 } aria-label={ props.text }>
			{ props.children }
			<span className="nsolsm-tooltip__bubble" role="tooltip">{ props.text }</span>
		</span>
	);
}

export function InfoTip( props: { text: string } ) {
	return (
		<Tooltip text={ props.text }>
			<span className="nsolsm-infotip" aria-hidden="true">i</span>
		</Tooltip>
	);
}

/* ---------- Dialog ---------- */

export function ConfirmDialog( props: {
	title: string;
	children: ReactNode;
	confirmLabel: string;
	danger?: boolean;
	/** Require the user to type this phrase before confirming (for irreversible actions). */
	confirmPhrase?: string;
	busy?: boolean;
	onConfirm: () => void;
	onCancel: () => void;
} ) {
	const [ typed, setTyped ] = useState( '' );
	const blocked = !! props.confirmPhrase && typed.trim() !== props.confirmPhrase;
	return (
		<Modal title={ props.title } onRequestClose={ props.onCancel } className="nsolsm-modal">
			<div className="nsolsm-modal__body">{ props.children }</div>
			{ props.confirmPhrase && (
				<label className="nsolsm-field">
					<span className="nsolsm-field__label">
						{ __( 'Type the following to confirm:', 'nsol-security-monitor' ) } <code>{ props.confirmPhrase }</code>
					</span>
					<input className="nsolsm-input" value={ typed } onChange={ ( e ) => setTyped( e.target.value ) } autoComplete="off" />
				</label>
			) }
			<div className="nsolsm-modal__actions">
				<Button variant="ghost" onClick={ props.onCancel }>
					{ __( 'Cancel', 'nsol-security-monitor' ) }
				</Button>
				<Button variant={ props.danger ? 'danger' : 'primary' } onClick={ props.onConfirm } disabled={ blocked } busy={ props.busy }>
					{ props.confirmLabel }
				</Button>
			</div>
		</Modal>
	);
}

/* ---------- Filters ---------- */

export function FilterBar( props: { children: ReactNode; onReset?: () => void; active?: boolean } ) {
	return (
		<div className="nsolsm-filterbar">
			<div className="nsolsm-filterbar__controls">{ props.children }</div>
			{ props.onReset && props.active && (
				<Button variant="ghost" size="sm" onClick={ props.onReset }>
					{ __( 'Clear filters', 'nsol-security-monitor' ) }
				</Button>
			) }
		</div>
	);
}

export function Select( props: {
	label: string;
	value: string;
	options: { value: string; label: string }[];
	onChange: ( v: string ) => void;
} ) {
	return (
		<label className="nsolsm-control">
			<span className="nsolsm-control__label">{ props.label }</span>
			<select className="nsolsm-select" value={ props.value } onChange={ ( e ) => props.onChange( e.target.value ) }>
				{ props.options.map( ( o ) => (
					<option key={ o.value } value={ o.value }>
						{ o.label }
					</option>
				) ) }
			</select>
		</label>
	);
}

export function TextInput( props: {
	label: string;
	value: string;
	onChange: ( v: string ) => void;
	placeholder?: string;
	type?: string;
} ) {
	return (
		<label className="nsolsm-control">
			<span className="nsolsm-control__label">{ props.label }</span>
			<input className="nsolsm-input" type={ props.type ?? 'text' } value={ props.value } placeholder={ props.placeholder } onChange={ ( e ) => props.onChange( e.target.value ) } />
		</label>
	);
}

/* ---------- Charts ---------- */

/**
 * Accessible stacked bar chart for daily counts. Values are real counts;
 * the visually hidden table carries the same data for screen readers.
 */
export function DailyBars( props: { data: { date: string; total: number; elevated: number }[] } ) {
	const max = Math.max( 1, ...props.data.map( ( d ) => d.total ) );
	return (
		<div className="nsolsm-bars">
			<div className="nsolsm-bars__plot" aria-hidden="true">
				{ props.data.map( ( d ) => {
					const normal = d.total - d.elevated;
					return (
						<div key={ d.date } className="nsolsm-bars__col" title={ `${ d.date }: ${ d.total } (${ d.elevated } elevated)` }>
							<div className="nsolsm-bars__stack" style={ { height: `${ ( d.total / max ) * 100 }%` } }>
								{ d.elevated > 0 && <span className="nsolsm-bars__seg nsolsm-bars__seg--elevated" style={ { flexGrow: d.elevated } } /> }
								{ normal > 0 && <span className="nsolsm-bars__seg" style={ { flexGrow: normal } } /> }
							</div>
							<span className="nsolsm-bars__tick">{ d.date.slice( 8 ) }</span>
						</div>
					);
				} ) }
			</div>
			<div className="nsolsm-bars__legend">
				<span><i className="nsolsm-bars__key" />{ __( 'Events', 'nsol-security-monitor' ) }</span>
				<span><i className="nsolsm-bars__key nsolsm-bars__key--elevated" />{ __( 'Warning or higher', 'nsol-security-monitor' ) }</span>
			</div>
			<table className="screen-reader-text">
				<caption>{ __( 'Security events per day', 'nsol-security-monitor' ) }</caption>
				<thead>
					<tr>
						<th>{ __( 'Date', 'nsol-security-monitor' ) }</th>
						<th>{ __( 'Events', 'nsol-security-monitor' ) }</th>
						<th>{ __( 'Warning or higher', 'nsol-security-monitor' ) }</th>
					</tr>
				</thead>
				<tbody>
					{ props.data.map( ( d ) => (
						<tr key={ d.date }>
							<td>{ d.date }</td>
							<td>{ d.total }</td>
							<td>{ d.elevated }</td>
						</tr>
					) ) }
				</tbody>
			</table>
		</div>
	);
}

/* ---------- Icons ---------- */

export function ShieldIcon() {
	return (
		<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
			<path d="M12 2.5 4.5 5.5v6c0 4.6 3.1 8.6 7.5 9.9 4.4-1.3 7.5-5.3 7.5-9.9v-6L12 2.5Z" />
			<path d="m9 12 2 2 4-4" />
		</svg>
	);
}

export function AlertIcon() {
	return (
		<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
			<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" />
			<path d="M12 9v4M12 17h.01" />
		</svg>
	);
}

export function UserIcon() {
	return (
		<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
			<circle cx="12" cy="8" r="4" />
			<path d="M4 21c0-4 3.6-7 8-7s8 3 8 7" />
		</svg>
	);
}

export function ActivityIcon() {
	return (
		<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
			<path d="M3 12h4l3 8 4-16 3 8h4" />
		</svg>
	);
}

export function LockIcon() {
	return (
		<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
			<rect x="4" y="11" width="16" height="10" rx="2" />
			<path d="M8 11V7a4 4 0 0 1 8 0v4" />
		</svg>
	);
}
