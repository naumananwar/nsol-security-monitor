import { createRoot } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { Layout } from './components/Layout';
import * as ui from './components/ui';
import { ErrorState } from './components/ui';
import { api } from './lib/api';
import { Account } from './pages/Account';
import { Activity } from './pages/Activity';
import { Dashboard } from './pages/Dashboard';
import { Findings } from './pages/Findings';
import { Integrity } from './pages/Integrity';
import { Login } from './pages/Login';
import { Scans } from './pages/Scans';
import { Settings } from './pages/Settings';
import { System } from './pages/System';
import { Vulnerabilities } from './pages/Vulnerabilities';
import { Quarantine } from './pages/Quarantine';
import { Notifications } from './pages/Notifications';
import { Hardening } from './pages/Hardening';
import { Reports } from './pages/Reports';
import './styles/index.css';

const PAGES: Record< string, () => JSX.Element > = {
	dashboard: Dashboard,
	scans: Scans,
	findings: Findings,
	integrity: Integrity,
	login: Login,
	vulnerabilities: Vulnerabilities,
	quarantine: Quarantine,
	account: Account,
	activity: Activity,
	notifications: Notifications,
	hardening: Hardening,
	reports: Reports,
	settings: Settings,
	system: System,
};

type PageComponent = () => JSX.Element;

/**
 * Extension point for add-ons: an add-on script (enqueued on the
 * `nsolsm_admin_enqueue` action with "nsolsm-admin" as a dependency)
 * calls window.nsolsm.registerPage( route, Component ) for a route it added
 * with the `nsolsm_admin_routes` filter. Shared UI components are exposed
 * so add-on screens look consistent.
 */
const extensionPages: Record< string, PageComponent > = {};
declare global {
	interface Window {
		nsolsm?: { registerPage: ( route: string, page: PageComponent ) => void; ui: typeof ui; api: typeof api };
	}
}
window.nsolsm = {
	registerPage: ( route, page ) => {
		if ( /^[a-z0-9_-]{1,40}$/.test( route ) && ! PAGES[ route ] ) {
			extensionPages[ route ] = page;
		}
	},
	ui,
	api,
};

function App( props: { route: string } ) {
	const Page = PAGES[ props.route ] ?? extensionPages[ props.route ];
	return (
		<Layout route={ props.route }>
			{ Page ? <Page /> : <ErrorState message={ __( 'This screen is not available.', 'nsol-security-monitor' ) } /> }
		</Layout>
	);
}

// Render after other scripts in the footer had a chance to register pages.
const start = () => {
	const el = document.getElementById( 'nsolsm-root' );
	if ( el ) {
		createRoot( el ).render( <App route={ el.dataset.route ?? 'dashboard' } /> );
	}
};
if ( document.readyState === 'loading' ) {
	document.addEventListener( 'DOMContentLoaded', start );
} else {
	window.setTimeout( start, 0 );
}
