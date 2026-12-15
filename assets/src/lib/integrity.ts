import { __ } from '@wordpress/i18n';
import type { ChangeStatus, ChangeType } from './api';

type Tone = 'neutral' | 'good' | 'warning' | 'danger' | 'info' | 'accent';

export function areaLabel( area: string ): string {
	return (
		{
			core: __( 'WordPress core', 'nsol-security-monitor' ),
			root: __( 'WordPress folder', 'nsol-security-monitor' ),
			config: __( 'Configuration', 'nsol-security-monitor' ),
			plugin: __( 'Plugin', 'nsol-security-monitor' ),
			'mu-plugin': __( 'Must-use plugin', 'nsol-security-monitor' ),
			theme: __( 'Theme', 'nsol-security-monitor' ),
			dropin: __( 'Drop-in', 'nsol-security-monitor' ),
			content: __( 'wp-content', 'nsol-security-monitor' ),
			upload: __( 'Uploads', 'nsol-security-monitor' ),
			custom: __( 'Custom folder', 'nsol-security-monitor' ),
		}[ area ] ?? area
	);
}

export const AREAS = [ 'core', 'root', 'config', 'plugin', 'mu-plugin', 'theme', 'dropin', 'content', 'upload', 'custom' ];

export function changeTypeLabel( t: ChangeType ): string {
	return {
		added: __( 'New file', 'nsol-security-monitor' ),
		modified: __( 'Modified', 'nsol-security-monitor' ),
		deleted: __( 'Deleted', 'nsol-security-monitor' ),
		perms: __( 'Permissions', 'nsol-security-monitor' ),
	}[ t ];
}

export function changeTypeTone( t: ChangeType ): Tone {
	return ( { added: 'accent', modified: 'warning', deleted: 'neutral', perms: 'info' } as const )[ t ];
}

export function changeStatusLabel( s: ChangeStatus ): string {
	return {
		open: __( 'Needs review', 'nsol-security-monitor' ),
		investigating: __( 'Investigating', 'nsol-security-monitor' ),
		trusted: __( 'Trusted', 'nsol-security-monitor' ),
		reverted: __( 'Reverted', 'nsol-security-monitor' ),
		superseded: __( 'Changed again', 'nsol-security-monitor' ),
	}[ s ];
}

export function changeStatusTone( s: ChangeStatus ): Tone {
	return ( { open: 'warning', investigating: 'accent', trusted: 'good', reverted: 'neutral', superseded: 'neutral' } as const )[ s ];
}

/** Why a change was closed automatically. */
export function noteLabel( note: string ): string {
	switch ( note ) {
		case 'verified_official':
			return __( 'Verified: identical to the official WordPress.org release', 'nsol-security-monitor' );
		case 'removed_in_official_release':
			return __( 'Verified: not part of the official release of the installed version', 'nsol-security-monitor' );
		case 'deleted_via_wordpress':
			return __( 'Deleted through WordPress (plugin or theme deletion)', 'nsol-security-monitor' );
		case 'accepted_update':
			return __( 'Accepted automatically: made during an update (setting "Accept automatically")', 'nsol-security-monitor' );
		case 'baseline_rebuilt':
			return __( 'Closed when the baseline was rebuilt', 'nsol-security-monitor' );
		case 'back_to_baseline':
			return __( 'The file returned to its baseline content', 'nsol-security-monitor' );
		case 'removed_again':
			return __( 'The new file was removed again', 'nsol-security-monitor' );
		case 'changed_again':
			return __( 'The file changed again; see the newer change', 'nsol-security-monitor' );
		case 'deleted':
			return __( 'The file was deleted afterwards', 'nsol-security-monitor' );
		case 'no_longer_monitored':
			return __( 'The file is no longer monitored (exclusion or settings change)', 'nsol-security-monitor' );
		case 'trusted':
			return '';
		default:
			return note;
	}
}

export function referenceLabel( ref: string, area: string ): string {
	const plugin = area === 'plugin';
	switch ( ref ) {
		case 'match':
			return __( 'Identical to the official WordPress.org version', 'nsol-security-monitor' );
		case 'mismatch':
			return plugin
				? __( 'Differs from (or is missing from) the official WordPress.org plugin release', 'nsol-security-monitor' )
				: __( 'Differs from (or is missing from) the official WordPress release', 'nsol-security-monitor' );
		case 'unlisted':
			return __( 'Not part of the official release', 'nsol-security-monitor' );
		case 'unavailable':
			return __( 'Official checksums could not be loaded', 'nsol-security-monitor' );
		case 'large':
			return __( 'Too large to hash; compared by size and time only', 'nsol-security-monitor' );
		default:
			return __( 'No public original: compared with the local baseline only', 'nsol-security-monitor' );
	}
}

export function formatBytes( n: number | null ): string {
	if ( n === null || n === undefined ) {
		return '-';
	}
	if ( n < 1024 ) {
		return `${ n } B`;
	}
	if ( n < 1048576 ) {
		return `${ ( n / 1024 ).toFixed( 1 ) } KB`;
	}
	return `${ ( n / 1048576 ).toFixed( 1 ) } MB`;
}

export function sizeDelta( oldSize: number | null, newSize: number | null ): string {
	if ( oldSize === null || newSize === null ) {
		return '';
	}
	const d = newSize - oldSize;
	if ( d === 0 ) {
		return '±0 B';
	}
	return ( d > 0 ? '+' : '−' ) + formatBytes( Math.abs( d ) );
}

export function shortHash( h: string ): string {
	return h ? `${ h.slice( 0, 12 ) }…` : '-';
}

export function scheduleLabel( f: string ): string {
	return (
		{
			off: __( 'Off', 'nsol-security-monitor' ),
			hourly: __( 'Hourly', 'nsol-security-monitor' ),
			twicedaily: __( 'Twice daily', 'nsol-security-monitor' ),
			daily: __( 'Daily', 'nsol-security-monitor' ),
		}[ f ] ?? f
	);
}
