# Extending NSOL Security Monitor

NSOL Security Monitor exposes WordPress actions and filters, an add-on registry and a small
JavaScript API for admin pages. Anything not listed here is internal and may
change without notice.

The extension API version is `NsolSecurityMonitor\Extensions\AddonRegistry::API_VERSION`
(currently `1`). It increases when a documented hook or interface changes
incompatibly.

## Add-ons

Commercial or third-party add-ons are separate plugins. They register on
`nsolsm_register_addons`, which fires during NSOL Security Monitor's boot (on
`init`, priority 0), before `nsolsm_loaded`. Add-ons can add this hook
any time before then, for example when their main file loads:

```php
add_action( 'nsolsm_register_addons', function ( \NsolSecurityMonitor\Extensions\AddonRegistry $registry ) {
	$registry->add( array(
		'id'           => 'acme-nsolsm-reports',   // a-z, 0-9, _ and -; unique.
		'name'         => 'Acme Reports for NSOL Security Monitor',
		'version'      => '1.0.0',
		'edition'      => 'pro',                     // free, pro or agency.
		'requires_api' => 1,
		'features'     => array( 'reports.white_label' ),
		'license'      => new Acme_License_Provider(), // optional, see licensing.md.
		'boot'         => function ( \NsolSecurityMonitor\Core\Container $container ) {
			// Register hooks here.
		},
	) );
} );
```

- An add-on that needs a newer API is listed as **incompatible** and not booted.
- An invalid definition (bad id, licence object of the wrong type) is listed as
  **invalid** with the reason.
- A `boot` callback that throws is caught; the add-on is listed as **failed**
  and provides no features.
- Registered add-ons are shown on the Diagnostics screen and returned by
  `GET /nsolsm/v1/addons`.

`NsolSecurityMonitor\Core\Edition` reports the highest edition among active add-ons
(`free` when there are none). Security features never check the edition.

## Actions

| Action | Arguments | When |
| --- | --- | --- |
| `nsolsm_register_addons` | `AddonRegistry $registry` | during boot, to register add-ons |
| `nsolsm_loaded` | `Container $container` | after NSOL Security Monitor and its add-ons have booted |
| `nsolsm_admin_enqueue` | `string $route` | after NSOL Security Monitor's admin assets are enqueued on its pages |
| `nsolsm_event_logged` | `string $type, array $row` | after an event is queued for the activity log |
| `nsolsm_scan_completed` | `int $scan_id, string $scan_type` | after a malware scan finishes |
| `nsolsm_settings_updated` | `string $section, array $changed` | after settings are saved |

## Filters

| Filter | Value | Use |
| --- | --- | --- |
| `nsolsm_features` | `list<string>` | feature flags reported by `Edition::features()` |
| `nsolsm_edition_name` | `string` | edition label shown in the admin |
| `nsolsm_branding` | `array{name, short_name, tagline, menu_slug, support_url, docs_url}` | product name and links in the admin |
| `nsolsm_report_branding` | `array{name, logo_url, accent, footer}` | report header; `logo_url` must be HTTPS or a PNG data URI, `accent` a hex colour |
| `nsolsm_report_data` | `array $data, array $options` | add or change report data |
| `nsolsm_report_sections_html` | `string $html, array $data` | extra report sections (passed through `wp_kses_post`) |
| `nsolsm_admin_routes` | `array $routes` | add admin pages (see below) |
| `nsolsm_rest_controllers` | `array $controllers, Container $c` | add REST controllers extending `NsolSecurityMonitor\Api\Controller` |
| `nsolsm_capability_map` | `string $base, string $cap` | map a NSOL Security Monitor capability to another WordPress capability |
| `nsolsm_settings_schema` | `array $sections` | add settings sections |
| `nsolsm_event_labels` | `array $labels` | labels for custom event types |
| `nsolsm_log_event` | `array $row, string $type` | change or drop (return non-array) an event before it is stored |
| `nsolsm_menu_badge` | `int` | number shown on the admin menu |
| `nsolsm_scan_exclusions` | `list<string>` | paths the malware scanner skips |
| `nsolsm_integrity_exclusions` | `list<string>` | path prefixes integrity monitoring skips |
| `nsolsm_vulnerability_providers` | `array` | add vulnerability data providers |
| `nsolsm_quarantine_health_check` | `bool` | turn off the site check after a quarantine (default `true`) |
| `nsolsm_use_loopback` | `bool` | turn off loopback requests for background jobs (default `true`) |

Filters that remove protection (exclusions, `nsolsm_log_event`) are powerful.
Add-ons should not use them to hide activity from site owners.

## Admin pages from add-ons

Register the route in PHP and the page component in JavaScript.

```php
add_filter( 'nsolsm_admin_routes', function ( array $routes ) {
	$routes['acme-reports'] = array(
		'title'      => __( 'Scheduled reports', 'acme' ),
		'capability' => 'nsolsm_export',
	);
	return $routes;
} );

add_action( 'nsolsm_admin_enqueue', function ( string $route ) {
	if ( 'acme-reports' === $route ) {
		wp_enqueue_script( 'acme-reports', plugins_url( 'build/page.js', __FILE__ ), array( 'nsolsm-admin', 'wp-element', 'wp-i18n' ), '1.0.0', true );
	}
} );
```

```js
// build/page.js
const { createElement: h } = wp.element;
window.nsolsm.registerPage( 'acme-reports', function AcmePage() {
	const { Card, PageHeader } = window.nsolsm.ui;
	return h( 'div', null, h( PageHeader, { title: 'Scheduled reports' } ), h( Card, null, '…' ) );
} );
```

`window.nsolsm` exposes `registerPage( route, Component )`, `ui` (the
shared components: `Button`, `Card`, `Badge`, `Notice`, `PageHeader`, …) and
`api` (the REST client). NSOL Security Monitor renders after `DOMContentLoaded`, so pages
registered by scripts in the footer are found.

## Capabilities

| Capability | Default mapping | Grants |
| --- | --- | --- |
| `nsolsm_view` | `manage_options` (`manage_network_options` on multisite) | read dashboards, findings, logs |
| `nsolsm_manage` | same | change settings, run scans, manage licences |
| `nsolsm_quarantine` | same | quarantine, restore, delete quarantined files |
| `nsolsm_export` | same | export logs, create reports |

Use `nsolsm_capability_map` to delegate, for example, read-only access to
an editor role.
