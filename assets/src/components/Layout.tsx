import { __ } from '@wordpress/i18n';
import type { ReactNode } from 'react';
import { getConfig } from '../lib/config';
import { ShieldIcon } from './ui';

export function Layout( props: { route: string; children: ReactNode } ) {
	const config = getConfig();
	// The personal two-factor screen is for every user; it does not show the security sections.
	const showNav = props.route !== 'account' && Object.keys( config.routes ).length > 0;
	return (
		<div className="nsolsm-app">
			<header className="nsolsm-topbar">
				<div className="nsolsm-brand">
					<span className="nsolsm-brand__mark" aria-hidden="true">
						<ShieldIcon />
					</span>
					<div>
						<div className="nsolsm-brand__name">{ config.branding.name }</div>
						<div className="nsolsm-brand__tagline">{ config.branding.tagline }</div>
					</div>
				</div>
				{ showNav && (
				<nav className="nsolsm-nav" aria-label={ __( 'NSOL Security Monitor sections', 'nsol-security-monitor' ) }>
					{ Object.entries( config.routes ).map( ( [ key, def ] ) => (
						<a key={ key } href={ def.url } className={ `nsolsm-nav__link${ key === props.route ? ' is-active' : '' }` } aria-current={ key === props.route ? 'page' : undefined }>
							{ def.title }
						</a>
					) ) }
				</nav>
				) }
			</header>
			<main className="nsolsm-main">{ props.children }</main>
			<footer className="nsolsm-footer">
				<span>
					{ config.branding.name } v{ config.version }
					{ config.network && ` · ${ __( 'Network mode', 'nsol-security-monitor' ) }` }
				</span>
				<span>{ __( 'Application-level security monitoring. It does not replace server-level firewalls or backups.', 'nsol-security-monitor' ) }</span>
			</footer>
		</div>
	);
}
