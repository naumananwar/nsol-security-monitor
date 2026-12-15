import { __ } from '@wordpress/i18n';
import type { Classification, FindingSeverity, FindingStatus } from './api';

type Tone = 'neutral' | 'good' | 'warning' | 'danger' | 'info' | 'accent';

export function classificationLabel( c: Classification ): string {
	switch ( c ) {
		case 'known_malware':
			return __( 'Known malware', 'nsol-security-monitor' );
		case 'suspicious_strong':
			return __( 'Highly suspicious', 'nsol-security-monitor' );
		case 'suspicious_weak':
			return __( 'Possibly suspicious', 'nsol-security-monitor' );
		case 'integrity_mismatch':
			return __( 'Modified core file', 'nsol-security-monitor' );
		case 'unknown_file':
			return __( 'Unexpected file', 'nsol-security-monitor' );
		default:
			return __( 'Informational', 'nsol-security-monitor' );
	}
}

export function classificationHelp( c: Classification ): string {
	switch ( c ) {
		case 'known_malware':
			return __( 'Matched a high-confidence signature of known malicious code.', 'nsol-security-monitor' );
		case 'suspicious_strong':
			return __( 'Several strong indicators of malicious code. Review promptly; not confirmed malware.', 'nsol-security-monitor' );
		case 'suspicious_weak':
			return __( 'Patterns sometimes used by malware but also by legitimate code. Worth a look.', 'nsol-security-monitor' );
		case 'integrity_mismatch':
			return __( 'Differs from the official WordPress release.', 'nsol-security-monitor' );
		case 'unknown_file':
			return __( 'A file in a place where files like it are not normally found.', 'nsol-security-monitor' );
		default:
			return '';
	}
}

export function classificationTone( c: Classification ): Tone {
	if ( c === 'known_malware' || c === 'suspicious_strong' ) {
		return 'danger';
	}
	if ( c === 'integrity_mismatch' || c === 'suspicious_weak' || c === 'unknown_file' ) {
		return 'warning';
	}
	return 'info';
}

export function findingSeverityLabel( s: FindingSeverity ): string {
	return {
		info: __( 'Info', 'nsol-security-monitor' ),
		low: __( 'Low', 'nsol-security-monitor' ),
		medium: __( 'Medium', 'nsol-security-monitor' ),
		high: __( 'High', 'nsol-security-monitor' ),
		critical: __( 'Critical', 'nsol-security-monitor' ),
	}[ s ];
}

export function findingSeverityTone( s: FindingSeverity ): Tone {
	return { info: 'info', low: 'neutral', medium: 'warning', high: 'danger', critical: 'danger' }[ s ] as Tone;
}

export function statusLabel( s: FindingStatus ): string {
	return {
		open: __( 'Open', 'nsol-security-monitor' ),
		ignored: __( 'Ignored', 'nsol-security-monitor' ),
		false_positive: __( 'False positive', 'nsol-security-monitor' ),
		resolved: __( 'Resolved', 'nsol-security-monitor' ),
		quarantined: __( 'Quarantined', 'nsol-security-monitor' ),
	}[ s ];
}

export function skipReasonLabel( r: string ): string {
	switch ( r ) {
		case 'too_large':
			return __( 'Larger than the size limit', 'nsol-security-monitor' );
		case 'unreadable':
			return __( 'Not readable by PHP (permissions)', 'nsol-security-monitor' );
		case 'gone':
			return __( 'Deleted during the scan', 'nsol-security-monitor' );
		case 'crashed':
			return __( 'Analysis stopped twice on this file', 'nsol-security-monitor' );
		case 'symlink_outside':
			return __( 'Symbolic link pointing outside the site', 'nsol-security-monitor' );
		case 'read_failed':
			return __( 'Could not be read', 'nsol-security-monitor' );
		case 'low_memory':
			return __( 'Not fully inspected: not enough free PHP memory. Raise memory_limit and scan again', 'nsol-security-monitor' );
		default:
			return r;
	}
}

export function scanTypeHelp( type: string ): string {
	switch ( type ) {
		case 'quick':
			return __( 'Core files, plus plugin and theme files changed recently, plus PHP files in uploads.', 'nsol-security-monitor' );
		case 'full':
			return __( 'Every file under the WordPress folder, including images in uploads.', 'nsol-security-monitor' );
		case 'core':
			return __( 'WordPress core files against the official checksums.', 'nsol-security-monitor' );
		case 'plugins':
			return __( 'All plugins, including must-use plugins.', 'nsol-security-monitor' );
		case 'themes':
			return __( 'All installed themes.', 'nsol-security-monitor' );
		case 'uploads':
			return __( 'The media uploads folder, including images.', 'nsol-security-monitor' );
		case 'custom':
			return __( 'Folders you choose.', 'nsol-security-monitor' );
		case 'targeted':
			return __( 'Specific files you choose.', 'nsol-security-monitor' );
		default:
			return '';
	}
}
