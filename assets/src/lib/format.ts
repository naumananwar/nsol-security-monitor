import { __, sprintf, _n } from '@wordpress/i18n';
import { getConfig } from './config';

function zone(): string | undefined {
	const tz = getConfig().timezone;
	// WordPress may return offsets like "+05:00"; Intl only accepts IANA names.
	return /^[A-Za-z_]+\/[A-Za-z_\/-]+$|^UTC$/.test( tz ) ? tz : undefined;
}

function locale(): string {
	return getConfig().locale.replace( '_', '-' );
}

export function formatDateTime( iso: string ): string {
	if ( ! iso ) {
		return '-';
	}
	const d = new Date( iso );
	if ( Number.isNaN( d.getTime() ) ) {
		return '-';
	}
	try {
		return new Intl.DateTimeFormat( locale(), { dateStyle: 'medium', timeStyle: 'short', timeZone: zone() } ).format( d );
	} catch {
		return d.toLocaleString();
	}
}

export function formatRelative( iso: string | number | null ): string {
	if ( iso === null || iso === '' ) {
		return __( 'never', 'nsol-security-monitor' );
	}
	const ts = typeof iso === 'number' ? iso * 1000 : new Date( iso ).getTime();
	if ( Number.isNaN( ts ) ) {
		return '-';
	}
	const diff = Math.round( ( Date.now() - ts ) / 1000 );
	if ( diff < 0 ) {
		return formatDateTime( new Date( ts ).toISOString() );
	}
	if ( diff < 60 ) {
		return __( 'just now', 'nsol-security-monitor' );
	}
	const mins = Math.floor( diff / 60 );
	if ( mins < 60 ) {
		/* translators: %d: minutes */
		return sprintf( _n( '%d minute ago', '%d minutes ago', mins, 'nsol-security-monitor' ), mins );
	}
	const hours = Math.floor( mins / 60 );
	if ( hours < 24 ) {
		/* translators: %d: hours */
		return sprintf( _n( '%d hour ago', '%d hours ago', hours, 'nsol-security-monitor' ), hours );
	}
	const days = Math.floor( hours / 24 );
	/* translators: %d: days */
	return sprintf( _n( '%d day ago', '%d days ago', days, 'nsol-security-monitor' ), days );
}

export function formatNumber( n: number ): string {
	try {
		return new Intl.NumberFormat( locale() ).format( n );
	} catch {
		return String( n );
	}
}
