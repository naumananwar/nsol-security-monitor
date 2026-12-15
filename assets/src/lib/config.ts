export interface RouteDef {
	title: string;
	url: string;
}

export interface NsolsmConfig {
	restNamespace: string;
	version: string;
	branding: {
		name: string;
		short_name: string;
		tagline: string;
		menu_slug: string;
		support_url: string;
		docs_url: string;
	};
	routes: Record< string, RouteDef >;
	network: boolean;
	caps: { view: boolean; manage: boolean; quarantine: boolean; export: boolean };
	user: { id: number; name: string };
	timezone: string;
	reports: { url: string; action: string; nonce: string } | null;
	locale: string;
}

declare global {
	interface Window {
		nsolsmConfig?: NsolsmConfig;
	}
}

export function getConfig(): NsolsmConfig {
	if ( ! window.nsolsmConfig ) {
		throw new Error( 'NSOL Security Monitor configuration missing.' );
	}
	return window.nsolsmConfig;
}
