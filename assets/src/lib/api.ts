import apiFetch from '@wordpress/api-fetch';
import { addQueryArgs } from '@wordpress/url';
import { getConfig } from './config';

export type Severity = 'info' | 'warning' | 'high' | 'critical';

export interface EventUser {
	id: number;
	login: string;
	name: string;
}

export interface SecurityEvent {
	id: number;
	blog_id: number;
	type: string;
	label: string;
	category: string;
	severity: Severity;
	user_id: number;
	user: EventUser | null;
	ip: string;
	user_agent: string;
	object_type: string;
	object_id: string;
	message: string;
	result: 'success' | 'failure' | 'blocked' | 'info';
	meta: Record< string, unknown >;
	created_at: string;
}

export interface EventsPage {
	items: SecurityEvent[];
	has_more: boolean;
	next_cursor: number | null;
}

export interface EventFacets {
	types: { value: string; label: string; category: string }[];
	categories: { value: string; label: string }[];
	severities: Severity[];
	can_export: boolean;
	export: { url: string; action: string; nonce: string; max_rows: number } | null;
	retention: { days: number; important_days: number; total: number; oldest: string | null; last_maintenance: string | null };
	privacy: { ip_storage: 'full' | 'anonymized' | 'none'; user_agent: boolean; probes: boolean };
}

export interface EventSummary {
	total: number;
	elevated: number;
	failed: number;
	ips: number;
	users: number;
	first: string | null;
	last: string | null;
	by_severity: Record< Severity, number >;
	by_result: Record< SecurityEvent[ 'result' ], number >;
	top_types: { type: string; label: string; count: number }[];
	top_ips: { ip: string; count: number; failed: number }[];
	top_users: { user_id: number; count: number; user: EventUser | null }[];
	daily: { date: string; total: number; elevated: number }[];
}

export interface DashboardSummary {
	generated_at: string;
	events_24h: Record< Severity, number >;
	logins_24h: { success: number; failed: number };
	daily: { date: string; total: number; elevated: number }[];
	recent: Pick< SecurityEvent, 'id' | 'type' | 'label' | 'severity' | 'message' | 'created_at' >[];
	modules: { id: string; label: string; status: string; detail: string }[];
	maintenance: { scheduled: boolean; last_run: number | null };
	scanner: {
		findings: FindingSummary;
		last_scan: { id: number; type: string; type_label: string; finished_at: string; files: number; skipped: number } | null;
		core: { status: 'verified' | 'unavailable' | 'not_checked'; version: string; finished_at: string } | null;
		active: { id: number; status: string; type: string } | null;
		schedule: string;
	};
	integrity: {
		baseline: 'none' | 'building' | 'ready';
		unresolved: { total: number; by_risk: Record< string, number > };
		last_check: string | null;
		schedule: string;
	};
	vulnerabilities: {
		counts: VulnCounts;
		plugin_database: boolean;
		freshness: { updated: number; stale: boolean; never: boolean };
		closed: number;
		abandoned: number;
		updates: number;
	};
	quarantine: {
		counts: QuarantineCounts;
		auto: boolean;
		available: boolean;
	};
	notifications: { critical: number; high: number; warning: number };
	hardening: { checked_at: string | null; counts: Record< CheckStatus, number > };
	health: HealthSummary;
	intelligence: {
		signatures: { valid: boolean; version: string; created_at: string; count: number };
		vulnerabilities: { updated: number; never: boolean; stale: boolean };
	};
	monitored_files: number;
	setup: SetupState;
}

export type HealthLevel = 'critical' | 'attention' | 'incomplete' | 'good';
export type RuleSeverity = 'critical' | 'high' | 'medium' | 'low';
export interface HealthRule {
	id: string;
	label: string;
	severity: RuleSeverity;
	status: 'pass' | 'fail' | 'unknown';
	detail: string;
	action: { label: string; route: string; hash: string } | null;
}
export interface HealthSummary {
	level: HealthLevel;
	passed: number;
	evaluated: number;
	rules: HealthRule[];
	actions: HealthRule[];
}
export interface SetupState {
	completed_at: number;
	dismissed: boolean;
	/** Whether scheduled checks may run (setup completed or settings saved). */
	automatic?: boolean;
}

export interface SetupProtection {
	login: boolean;
	integrity: 'off' | 'hourly' | 'twicedaily' | 'daily';
	scanner: 'off' | 'daily' | 'weekly';
	vulnerabilities: boolean;
	email_alerts: boolean;
	email_recipients: string;
}
export interface SetupOverview {
	state: SetupState;
	environment: {
		wordpress: string;
		php: string;
		php_note: string;
		php_ok: boolean;
		plugins: { total: number; active: number };
		themes: number;
		theme: string;
		multisite: boolean;
		checks: DiagnosticItem[];
	};
	protection: SetupProtection & { auto_quarantine: boolean };
	baseline: { status: 'ready' | 'building' | 'none'; built_at: number };
}
export interface LicenseState {
	state: 'valid' | 'expired' | 'invalid' | 'inactive' | 'unknown';
	plan: string;
	expires_at: number | null;
	sites_used: number | null;
	sites_max: number | null;
	key_hint: string;
	message: string;
	checked_at: number;
}
export interface AddonInfo {
	id: string;
	name: string;
	version: string;
	edition: string;
	requires_api: number;
	features: string[];
	status: 'active' | 'incompatible' | 'invalid' | 'failed';
	error: string;
	has_license: boolean;
	license: LicenseState | null;
	account_url?: string;
}
export interface AddonsOverview {
	edition: { slug: string; name: string };
	api_version: number;
	features: string[];
	addons: AddonInfo[];
}

export interface FieldSchema {
	type: 'bool' | 'int' | 'enum' | 'multi_enum' | 'string' | 'ip_list' | 'email_list' | 'token_list' | 'path_list' | 'pattern_list';
	default: unknown;
	label: string;
	help?: string;
	min?: number;
	max?: number;
	options?: Record< string, string >;
}

export interface SettingsSection {
	label: string;
	description: string;
	fields: Record< string, FieldSchema >;
}

export interface SettingsResponse {
	schema: Record< string, SettingsSection >;
	values: Record< string, Record< string, unknown > >;
}

export interface DiagnosticItem {
	id: string;
	label: string;
	value: string;
	status: 'good' | 'warning' | 'bad' | 'unknown';
	help?: string;
}

export interface DiagnosticGroup {
	group: string;
	items: DiagnosticItem[];
}

export type FindingSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type Classification = 'known_malware' | 'suspicious_strong' | 'suspicious_weak' | 'integrity_mismatch' | 'unknown_file' | 'informational';
export type FindingStatus = 'open' | 'ignored' | 'false_positive' | 'resolved' | 'quarantined';

export interface ScanInfo {
	id: number;
	type: string;
	type_label: string;
	status: 'queued' | 'running' | 'cancelling' | 'completed' | 'cancelled' | 'failed';
	phase: string;
	percent: number | null;
	discovered: number;
	files_total: number;
	files_scanned: number;
	files_skipped: number;
	findings_count: number;
	options: { paths?: string[] };
	stats: {
		signatures?: { version: string; count: number; disabled?: Record< string, string >; rejected?: string[] };
		core?: { status: 'verified' | 'unavailable' | 'not_checked'; version?: string; files?: number; missing?: number; error?: string };
		results?: { new?: number; reopened?: number; existing?: number; suppressed?: number; new_by_class?: Partial< Record< Classification, number > > };
		skipped?: { reasons: Record< string, number >; sample: { path: string; note: string }[] };
		unreadable?: string[];
		resolved?: number;
		quick_cutoff?: string;
	};
	triggered_by: string;
	user_name: string;
	error: string;
	stalled: boolean;
	created_at: string | null;
	started_at: string | null;
	finished_at: string | null;
}

export interface ScansOverview {
	active: ScanInfo | null;
	history: ScanInfo[];
	types: Record< string, string >;
	signatures: { valid: boolean; error: string | null; version: string; created_at: string; count: number };
	schedule: { frequency: string; type: string; next: string | null };
}

export interface FindingRow {
	id: number;
	path: string;
	rule_id: string;
	method: string;
	classification: Classification;
	severity: FindingSeverity;
	confidence: number;
	title: string;
	status: FindingStatus;
	first_seen: string;
	last_seen: string;
}

export interface EvidenceItem {
	type: string;
	id?: string;
	label?: string;
	weight?: number;
	line?: number;
	excerpt?: string;
	matched?: string;
	detail?: string;
	expected?: string;
	actual?: string;
	score?: number;
	version?: string | number;
}

export interface FindingDetail extends FindingRow {
	description: string;
	recommendation: string;
	evidence: EvidenceItem[];
	file: { exists: boolean; size: number | null; modified: string | null; sha256: string; detected_hash: string; changed: boolean; detected_mtime: string | null };
	status_changed_by: string;
	status_changed_at: string | null;
}

export interface FindingSummary {
	by_classification: Record< Classification, number >;
	by_severity: Record< FindingSeverity, number >;
	total: number;
}

export interface FindingsPage {
	items: FindingRow[];
	has_more: boolean;
	summary: FindingSummary;
}

export type ChangeStatus = 'open' | 'investigating' | 'trusted' | 'reverted' | 'superseded';
export type ChangeType = 'added' | 'modified' | 'deleted' | 'perms';

export interface IntegrityStats {
	mode?: 'baseline' | 'check';
	full?: boolean;
	files?: number;
	hashed?: number;
	added?: number;
	modified?: number;
	deleted?: number;
	perms?: number;
	reverted?: number;
	unresolved?: number;
	trusted?: number;
	large?: number;
	indexed?: number;
	by_risk?: Partial< Record< FindingSeverity, number > >;
	skipped?: { symlink?: number; unreadable?: number };
	core?: { status: 'verified' | 'unavailable'; version?: string; error?: string };
	wporg?: { plugins: number; enabled: boolean };
	checksums?: Record< string, string >;
	ref_mismatches?: { count: number; sample: string[] };
	copies?: { count: number; bytes: number; limit: number };
	unreadable?: string[];
	areas?: string[];
}

export type IntegrityJob = Omit< ScanInfo, 'stats' > & { stats: IntegrityStats };

export interface IntegrityOverview {
	baseline: { status: 'none' | 'building' | 'ready'; built_at: string | null; built_by: string; files: number; by_area: Record< string, number > };
	last: IntegrityJob | null;
	active: IntegrityJob | null;
	busy: ScanInfo | null;
	summary: { total: number; by_risk: Record< FindingSeverity, number > };
	by_event: { event_id: string; event_label: string; count: number; max_risk: number }[];
	hotspots: { path: string; changes: number; last: string | null }[];
	events: { id: string; label: string; kind: string; time: string }[];
	schedule: { frequency: string; next: string | null; after_updates: boolean };
	last_full: string | null;
	copies: { enabled: boolean; count: number; bytes: number; limit: number };
}

export interface ChangeRow {
	id: number;
	path: string;
	area: string;
	source: string;
	source_version: string;
	change_type: ChangeType;
	old_sha256: string;
	new_sha256: string;
	old_size: number | null;
	new_size: number | null;
	old_perms: string | null;
	new_perms: string | null;
	old_mtime: string | null;
	new_mtime: string | null;
	reference: string;
	event_id: string;
	event_label: string;
	risk: FindingSeverity;
	reason_codes: string[];
	status: ChangeStatus;
	auto: boolean;
	note: string;
	detected_at: string;
	last_seen_at: string;
	status_by: string;
	status_at: string | null;
}

export interface ChangeDetail extends ChangeRow {
	reasons: { code: string; text: string }[];
	file: { exists: boolean; size: number | null; perms: string | null; modified: string | null; sha256: string; same_as_detected: boolean };
	history: { id: number; change_type: ChangeType; status: ChangeStatus; risk: FindingSeverity; detected_at: string; event_label: string }[];
	baseline: { sha256: string; baseline_at: string | null; changes: number; state: string } | null;
	can_compare: boolean;
}

export interface ChangesPage {
	items: ChangeRow[];
	has_more: boolean;
	summary: { total: number; by_risk: Record< FindingSeverity, number > };
}

export interface DiffLine {
	t: ' ' | '+' | '-';
	s: string;
}

export interface CompareResult {
	left: { label: string; source: string } | null;
	right: { label: string; source: string } | null;
	diff: { too_different: boolean; added: number; removed: number; hunks: { old_start: number; new_start: number; lines: DiffLine[] }[] } | null;
	lines: DiffLine[] | null;
	redacted: boolean;
	notes: string[];
	too_different: boolean;
}

export interface LoginCheck {
	id: string;
	severity: 'info' | 'low' | 'medium' | 'high';
	title: string;
	detail: string;
	users: string[];
}

export interface LoginOverview {
	safe_mode: boolean;
	policy: {
		enabled: boolean;
		max_attempts: number;
		window: number;
		lockout: number;
		long_lockout: number;
		user_threshold: number;
		allowlist: number;
		xmlrpc: string;
		app_passwords: string;
		twofa_roles: string[];
		alert_new: string;
	};
	you: { ip: string; allowlisted: boolean; locked: boolean };
	last_24h: { failures: number; addresses: number; usernames: number; lockouts: number; blocked: number; failed_events: number };
	active: number;
	admins: { total: number; no_2fa: number; with_2fa: number };
	targeted: { user_id: number; login: string; failures: number; addresses: number; last: string }[];
	checks: LoginCheck[];
}

export interface LockoutRow {
	id: number;
	ip: string;
	level: number;
	reason: 'brute_force' | 'manual';
	attempts: number;
	usernames: number;
	blocked: number;
	note: string;
	status: 'active' | 'expired' | 'released';
	created_at: string;
	expires_at: string;
	released_at: string | null;
	created_by: string;
	released_by: string;
}

export interface AttemptRow {
	ip: string;
	failures: number;
	usernames: number;
	known_users: string[];
	kinds: string[];
	first: string;
	last: string;
	locked: boolean;
	allowlisted: boolean;
}

export interface LoginUserRow {
	id: number;
	login: string;
	name: string;
	roles: string[];
	privileged: boolean;
	twofa: boolean;
	backup_left: number;
	required: boolean;
	overdue: boolean;
	deadline: string | null;
	last_login: string | null;
	sessions: number;
	edit_url: string;
}

export interface TwoFactorStatus {
	enabled: boolean;
	enabled_at: string | null;
	key_changed: boolean;
	backup_left: number;
	backup_created: string | null;
	required: boolean;
	deadline: string | null;
	overdue: boolean;
	safe_mode: boolean;
	user: { login: string; name: string };
}

export interface TwoFactorSetup {
	secret: string;
	uri: string;
	account: string;
	issuer: string;
}

export type VulnSeverity = 'critical' | 'high' | 'medium' | 'low' | 'unrated';

export interface VulnProvider {
	id: string;
	label: string;
	configured: boolean;
	needs_key: boolean;
	key_unreadable: boolean;
	covers: 'core' | 'all';
	attribution: { text: string; url: string };
	last_attempt: number;
	last_success: number;
	last_error: string;
	error_since: number;
	records: number;
}

export interface VulnHealth {
	checked: number;
	in_directory: boolean;
	closed: boolean;
	closed_date: string;
	closed_reason: string;
	security_closure: boolean;
	last_updated: number;
	abandoned: boolean;
}

export interface VulnInventoryItem {
	key: string;
	type: 'core' | 'plugin' | 'theme';
	slug: string;
	name: string;
	version: string;
	active: boolean;
	wporg: boolean;
	update: string;
	parent: string;
	lookup: boolean;
	health: VulnHealth;
	open: number;
	max_severity: VulnSeverity;
}

export interface VulnCounts {
	open: number;
	ignored: number;
	resolved: number;
	by_severity: Record< VulnSeverity, number >;
	unknown_version: number;
}

export interface VulnJob {
	started: number;
	trigger: string;
	refresh: boolean;
	phase: 'providers' | 'directory' | 'match';
	step: string;
	provider: string;
}

export interface VulnOverview {
	enabled: boolean;
	plugin_database: boolean;
	providers: VulnProvider[];
	freshness: { updated: number; stale: boolean; never: boolean };
	last_check: number;
	directory_at: number;
	last_result: { trigger: string; refresh: boolean; new: number; resolved: number; open: number; notes: string[] } | null;
	next_check: number;
	counts: VulnCounts;
	health: { closed: string[]; abandoned: string[]; updates: number };
	job: VulnJob | null;
	inventory: VulnInventoryItem[];
	abandoned_years: number;
	links: { plugins: string; themes: string; core: string; can_update: boolean };
}

export interface VulnCopyright {
	holder: string;
	notice: string;
	license: string;
	license_url: string;
}

export interface VulnFinding {
	id: number;
	status: 'open' | 'ignored' | 'resolved';
	software_type: 'core' | 'plugin' | 'theme';
	slug: string;
	software_name: string;
	installed_version: string;
	match_type: 'affected' | 'unknown';
	first_seen: number;
	last_seen: number;
	resolved_at: number;
	resolved_reason: string;
	resolved_label: string;
	resolved_version: string;
	ignored_at: number;
	ignore_note: string;
	source: string;
	source_id: string;
	title: string;
	description: string;
	affected: string[];
	patched: boolean;
	fixed_in: string;
	remediation: string;
	severity: VulnSeverity;
	cvss_score: number | null;
	cvss_vector: string;
	cve: string;
	cve_url: string;
	cwe: string;
	reference_url: string;
	refs: string[];
	informational: boolean;
	published: number;
	updated: number;
	withdrawn: boolean;
	copyrights: VulnCopyright[];
}

export interface ApiError {
	code: string;
	message: string;
	data?: { status?: number; fields?: Record< string, string > };
}

function path( route: string, query?: Record< string, unknown > ): string {
	const base = `/${ getConfig().restNamespace }${ route }`;
	if ( ! query ) {
		return base;
	}
	const clean: Record< string, unknown > = {};
	Object.entries( query ).forEach( ( [ k, v ] ) => {
		if ( v !== '' && v !== undefined && v !== null ) {
			clean[ k ] = v;
		}
	} );
	return addQueryArgs( base, clean );
}

export const api = {
	dashboard: () => apiFetch< DashboardSummary >( { path: path( '/dashboard' ) } ),
	events: ( query: Record< string, unknown > ) => apiFetch< EventsPage >( { path: path( '/events', query ) } ),
	eventFacets: () => apiFetch< EventFacets >( { path: path( '/events/facets' ) } ),
	eventSummary: ( query: Record< string, unknown > ) => apiFetch< EventSummary >( { path: path( '/events/summary', query ) } ),
	settings: () => apiFetch< SettingsResponse >( { path: path( '/settings' ) } ),
	saveSettings: ( section: string, values: Record< string, unknown > ) =>
		apiFetch< { values: Record< string, unknown >; changed: string[] } >( {
			path: path( `/settings/${ encodeURIComponent( section ) }` ),
			method: 'POST',
			data: { values },
		} ),
	system: () => apiFetch< { groups: DiagnosticGroup[] } >( { path: path( '/system' ) } ),
	scans: () => apiFetch< ScansOverview >( { path: path( '/scans' ) } ),
	startScan: ( type: string, paths: string[] = [], origin: 'manual' | 'setup' = 'manual' ) => apiFetch< ScanInfo >( { path: path( '/scans' ), method: 'POST', data: { type, paths, origin } } ),
	scan: ( id: number ) => apiFetch< ScanInfo >( { path: path( `/scans/${ id }` ) } ),
	tickScan: ( id: number ) => apiFetch< ScanInfo >( { path: path( `/scans/${ id }/tick` ), method: 'POST' } ),
	cancelScan: ( id: number ) => apiFetch< ScanInfo >( { path: path( `/scans/${ id }/cancel` ), method: 'POST' } ),
	findings: ( query: Record< string, unknown > ) => apiFetch< FindingsPage >( { path: path( '/findings', query ) } ),
	finding: ( id: number ) => apiFetch< FindingDetail >( { path: path( `/findings/${ id }` ) } ),
	setFindingStatus: ( id: number, status: 'open' | 'ignored' | 'false_positive' ) =>
		apiFetch< FindingDetail >( { path: path( `/findings/${ id }/status` ), method: 'POST', data: { status } } ),
	integrity: () => apiFetch< IntegrityOverview >( { path: path( '/integrity' ) } ),
	integrityChecks: () => apiFetch< IntegrityJob[] >( { path: path( '/integrity/checks' ) } ),
	startIntegrity: ( mode: 'check' | 'full' | 'baseline', confirm = false ) =>
		apiFetch< IntegrityJob >( { path: path( '/integrity/checks' ), method: 'POST', data: { mode, confirm } } ),
	changes: ( query: Record< string, unknown > ) => apiFetch< ChangesPage >( { path: path( '/integrity/changes', query ) } ),
	change: ( id: number ) => apiFetch< ChangeDetail >( { path: path( `/integrity/changes/${ id }` ) } ),
	setChangeStatus: ( id: number, status: 'trusted' | 'investigating' | 'open', note = '' ) =>
		apiFetch< ChangeDetail >( { path: path( `/integrity/changes/${ id }/status` ), method: 'POST', data: { status, note } } ),
	bulkChangeStatus: ( status: 'trusted' | 'investigating' | 'open', ids: number[], eventId = '' ) =>
		apiFetch< { updated: number; skipped: number } >( { path: path( '/integrity/changes/bulk' ), method: 'POST', data: { status, ids, event_id: eventId } } ),
	compareChange: ( id: number ) => apiFetch< CompareResult >( { path: path( `/integrity/changes/${ id }/compare` ) } ),
	login: () => apiFetch< LoginOverview >( { path: path( '/login' ) } ),
	lockouts: () => apiFetch< { active: LockoutRow[]; history: LockoutRow[] } >( { path: path( '/login/lockouts' ) } ),
	blockIp: ( ip: string, minutes: number, note: string ) =>
		apiFetch< LockoutRow >( { path: path( '/login/lockouts' ), method: 'POST', data: { ip, minutes, note } } ),
	releaseLockout: ( id: number ) => apiFetch< { released: boolean } >( { path: path( `/login/lockouts/${ id }/release` ), method: 'POST' } ),
	loginAttempts: ( hours: number ) => apiFetch< { items: AttemptRow[] } >( { path: path( '/login/attempts', { hours } ) } ),
	loginUsers: ( search: string, page: number ) => apiFetch< { items: LoginUserRow[]; total: number } >( { path: path( '/login/users', { search, page } ) } ),
	loginUserAction: ( id: number, action: 'reset-2fa' | 'logout-everywhere' ) =>
		apiFetch< LoginUserRow >( { path: path( `/login/users/${ id }/${ action }` ), method: 'POST' } ),
	vulnerabilities: () => apiFetch< VulnOverview >( { path: path( '/vulnerabilities' ) } ),
	vulnFindings: ( status: string, severity: string, software = '' ) =>
		apiFetch< { items: VulnFinding[] } >( { path: path( '/vulnerabilities/findings', { status, severity, software } ) } ),
	vulnCheck: ( refresh: boolean ) =>
		apiFetch< { job: VulnJob | null; started: string; overview: VulnOverview | null } >( { path: path( '/vulnerabilities/check' ), method: 'POST', data: { refresh } } ),
	vulnTick: () => apiFetch< { job: VulnJob | null } >( { path: path( '/vulnerabilities/tick' ), method: 'POST' } ),
	vulnSetStatus: ( id: number, status: 'open' | 'ignored', note = '' ) =>
		apiFetch< { ok: boolean } >( { path: path( `/vulnerabilities/findings/${ id }/status` ), method: 'POST', data: { status, note } } ),
	vulnSetWordfenceKey: ( key: string ) => apiFetch< { ok: boolean } >( { path: path( '/vulnerabilities/providers/wordfence' ), method: 'POST', data: { key } } ),
	vulnRemoveWordfenceKey: () => apiFetch< { ok: boolean } >( { path: path( '/vulnerabilities/providers/wordfence' ), method: 'DELETE' } ),
	quarantineList: ( status: string, search = '', beforeId = 0 ) =>
		apiFetch< { items: QuarantineRecord[]; has_more: boolean; overview: QuarantineOverview } >( { path: path( '/quarantine', { status, search, before_id: beforeId || undefined } ) } ),
	quarantineItem: ( id: number ) => apiFetch< QuarantineDetail >( { path: path( `/quarantine/${ id }` ) } ),
	quarantineHistory: ( beforeId = 0 ) => apiFetch< { items: RecoveryRow[]; has_more: boolean } >( { path: path( '/quarantine/history', { before_id: beforeId || undefined } ) } ),
	quarantinePreflight: ( target: QuarantineTarget ) => apiFetch< QuarantinePreflight >( { path: path( '/quarantine/preflight' ), method: 'POST', data: target } ),
	quarantineFile: ( target: QuarantineTarget, confirm: string[], note: string ) =>
		apiFetch< QuarantineResult >( { path: path( '/quarantine' ), method: 'POST', data: { ...target, confirm, note } } ),
	quarantineRestore: ( id: number, confirm: string[], falsePositive: boolean ) =>
		apiFetch< QuarantineResult >( { path: path( `/quarantine/${ id }/restore` ), method: 'POST', data: { confirm, false_positive: falsePositive } } ),
	quarantineDelete: ( id: number ) => apiFetch< { record: QuarantineRecord } >( { path: path( `/quarantine/${ id }/delete` ), method: 'POST', data: { confirm: true } } ),
	quarantineVerify: ( id: number ) => apiFetch< { ok: boolean; message: string } >( { path: path( `/quarantine/${ id }/verify` ), method: 'POST' } ),
	quarantineCompare: ( id: number, against: 'current' | 'official' ) => apiFetch< CompareResult >( { path: path( `/quarantine/${ id }/compare`, { against } ) } ),
	quarantineSelfTest: () => apiFetch< { result: string; status: number; time: number } >( { path: path( '/quarantine/self-test' ), method: 'POST' } ),
	quarantineReindex: () => apiFetch< { added: number; unreadable: number } >( { path: path( '/quarantine/reindex' ), method: 'POST' } ),
	excludeFinding: ( id: number ) => apiFetch< { excluded: string; message: string } >( { path: path( `/findings/${ id }/exclude` ), method: 'POST' } ),
	notifications: ( query: Record< string, unknown > ) => apiFetch< NotificationsPage >( { path: path( '/notifications', query ) } ),
	notificationStatus: ( ids: number[], status: NotificationItem[ 'status' ], all = false ) =>
		apiFetch< { changed: number } >( { path: path( '/notifications/status' ), method: 'POST', data: { ids, status, all } } ),
	notificationRetry: ( id: number ) => apiFetch< { channels: Record< string, unknown > } >( { path: path( `/notifications/${ id }/retry` ), method: 'POST' } ),
	notificationTest: ( channel: ChannelName ) => apiFetch< { sent: boolean; message: string } >( { path: path( '/notifications/test' ), method: 'POST', data: { channel } } ),
	setChannel: ( channel: 'slack' | 'webhook', url: string, newSecret = false ) =>
		apiFetch< { channels: NotificationsPage[ 'config' ][ 'channels' ]; secret: string } >( {
			path: path( `/notifications/channels/${ channel }` ),
			method: 'POST',
			data: { url, new_secret: newSecret },
		} ),
	removeChannel: ( channel: 'slack' | 'webhook' ) =>
		apiFetch< { channels: NotificationsPage[ 'config' ][ 'channels' ] } >( { path: path( `/notifications/channels/${ channel }` ), method: 'DELETE' } ),
	setup: () => apiFetch< SetupOverview >( { path: path( '/setup' ) } ),
	setupProtection: ( values: SetupProtection ) => apiFetch< SetupOverview >( { path: path( '/setup/protection' ), method: 'POST', data: values } ),
	setupState: ( action: 'complete' | 'dismiss' | 'restart' ) => apiFetch< { state: SetupState } >( { path: path( `/setup/${ action }` ), method: 'POST' } ),
	addons: () => apiFetch< AddonsOverview >( { path: path( '/addons' ) } ),
	addonLicense: ( addon: string, action: 'activate' | 'deactivate' | 'refresh', key = '' ) =>
		apiFetch< { license: LicenseState } >( { path: path( `/addons/${ addon }/license` ), method: 'POST', data: { action, key } } ),
	hardening: () => apiFetch< HardeningOverview >( { path: path( '/hardening' ) } ),
	hardeningCheck: () => apiFetch< HardeningOverview >( { path: path( '/hardening/check' ), method: 'POST' } ),
	hardeningPolicy: ( policy: string, enabled: boolean ) => apiFetch< HardeningOverview >( { path: path( '/hardening/policies' ), method: 'POST', data: { policy, enabled } } ),
	hardeningRule: ( rule: string, action: 'apply' | 'revert' ) => apiFetch< HardeningOverview >( { path: path( `/hardening/rules/${ rule }` ), method: 'POST', data: { action } } ),
	twofa: () => apiFetch< TwoFactorStatus >( { path: path( '/account/2fa' ) } ),
	twofaSetup: ( password: string ) => apiFetch< TwoFactorSetup >( { path: path( '/account/2fa/setup' ), method: 'POST', data: { password } } ),
	twofaConfirm: ( code: string ) => apiFetch< { backup_codes: string[] } >( { path: path( '/account/2fa/confirm' ), method: 'POST', data: { code } } ),
	twofaNewCodes: ( password: string ) =>
		apiFetch< { backup_codes: string[] } >( { path: path( '/account/2fa/backup-codes' ), method: 'POST', data: { password } } ),
	twofaDisable: ( password: string ) => apiFetch< TwoFactorStatus >( { path: path( '/account/2fa/disable' ), method: 'POST', data: { password } } ),
};

export interface QuarantineIssue {
	code: string;
	message: string;
	confirm?: boolean;
}

export interface QuarantinePreflight {
	allowed: boolean;
	path: string;
	size: number;
	sha256: string;
	blockers: QuarantineIssue[];
	warnings: QuarantineIssue[];
	official: { label: string; kind: 'core' | 'plugin'; matches: boolean } | null;
	classification: string;
}

export interface QuarantineCounts {
	quarantined: number;
	restored: number;
	deleted: number;
	bytes: number;
	last: number;
}

export interface QuarantineRecord {
	id: number;
	code: string;
	path: string;
	sha256: string;
	size: number;
	perms: string;
	modified: string | null;
	status: 'quarantined' | 'restored' | 'deleted';
	raw_status: string;
	reason: 'manual' | 'auto' | 'replaced' | string;
	classification: string;
	rule_id: string;
	severity: string;
	finding_id: number;
	evidence: { title?: string; rule_id?: string; method?: string; classification?: string; confidence?: number; detected?: string; excerpt?: string };
	note: string;
	created_at: string;
	created_by: string;
	restored_at: string | null;
	restored_by: string;
	deleted_at: string | null;
	deleted_by: string;
	has_copy: boolean;
}

export interface RecoveryRow {
	id: number;
	quarantine_id: number;
	action: string;
	result: 'success' | 'failed' | 'blocked' | string;
	path: string;
	message: string;
	details: Record< string, unknown >;
	user: string;
	via: string;
	created_at: string;
}

export interface RestorePreflight {
	allowed: boolean;
	blockers: QuarantineIssue[];
	warnings: QuarantineIssue[];
	conflict: { size: number; modified: string | null; sha256: string; newer: boolean } | null;
	identical: boolean;
	verified: boolean;
}

export interface QuarantineDetail extends QuarantineRecord {
	history: RecoveryRow[];
	restore: RestorePreflight | null;
	download_url: string;
	current_exists: boolean;
}

export interface QuarantineOverview {
	counts: QuarantineCounts;
	vault: { exists: boolean; location: string; outside_webroot: boolean; writable: boolean; key_ok: boolean; files: number; bytes: number; constant: boolean };
	self_test: { result: 'blocked' | 'exposed' | 'outside' | 'unknown'; status: number; time: number } | null;
	auto: boolean;
	available: boolean;
	emergency: boolean;
}

export interface QuarantineResult {
	record: QuarantineRecord | null;
	rolled_back?: boolean;
	health?: { before: { result: string }; after: { result: string } } | null;
	message: string;
}

export type QuarantineTarget = { finding_id: number } | { path: string };

export type ChannelName = 'email' | 'slack' | 'webhook';
export type Threshold = 'off' | 'info' | 'warning' | 'high' | 'critical';

export interface ChannelDelivery {
	channel: ChannelName;
	status: 'pending' | 'retry' | 'sent' | 'failed' | 'skipped';
	attempts: number;
	last_error: string;
	sent_at: string | null;
	retry_at: string | null;
}

export interface NotificationItem {
	id: number;
	type: string;
	type_label: string;
	severity: Severity;
	title: string;
	body: string;
	link: string;
	repeats: number;
	status: 'unread' | 'read' | 'dismissed';
	on_dashboard: boolean;
	channels: ChannelDelivery[];
	created_at: string;
	last_seen_at: string;
}

export interface ChannelState {
	configured: boolean;
	unreadable: boolean;
	hint: string;
}

export interface NotificationsPage {
	items: NotificationItem[];
	total: number;
	page: number;
	per_page: number;
	unread: Record< Severity, number >;
	types: Record< string, string >;
	config: {
		dashboard: Threshold;
		email: Threshold;
		slack: Threshold;
		webhook: Threshold;
		external: 'summary' | 'details';
		suppress: number;
		disabled: string[];
		recipients: string[];
		channels: { slack: ChannelState; webhook: ChannelState };
	};
	can_manage: boolean;
	retention_days: number;
}

export type CheckStatus = 'pass' | 'warning' | 'fail' | 'info' | 'unknown';

export type HardeningAction =
	| { kind: 'policy'; policy: string; enabled: boolean }
	| { kind: 'setting'; section: string; key: string; label: string }
	| { kind: 'link'; url: string; label: string }
	| { kind: 'server_rule'; rule: 'uploads_php' | 'directory_listing'; applied: boolean; supported: boolean; nginx: string };

export interface HardeningCheck {
	id: string;
	group: string;
	title: string;
	status: CheckStatus;
	severity: number;
	summary: string;
	issue: string;
	risk: string;
	fix: string;
	reversible: string;
	compatibility: string;
	action: HardeningAction | null;
	details: Record< string, unknown > | { path: string; mode: string; status: string }[];
}

export interface HardeningOverview {
	checked_at: string | null;
	results: HardeningCheck[];
	regressions: string[];
	counts: Record< CheckStatus, number >;
	groups: Record< string, string >;
	policies: Record< string, { label: string; enabled: boolean } >;
	server: { htaccess: boolean; software: string };
	message?: string;
	ok?: boolean;
}

export function errorMessage( err: unknown ): string {
	if ( err && typeof err === 'object' && 'message' in err && typeof ( err as ApiError ).message === 'string' ) {
		return ( err as ApiError ).message;
	}
	return 'Unexpected error.';
}
