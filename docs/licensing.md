# Licensing architecture

The free plugin contains **no licence checks, no locked features and no trial
timers** (WordPress.org guideline 5). It works fully without a licence and
never contacts a licensing server. There is no NSOL Security Monitor licensing server: the
free plugin only defines the contract a separately distributed commercial
add-on implements.

## Rules the code enforces

- Security code never depends on licensing. A unit test
  (`test_security_code_does_not_depend_on_licensing`) fails if any file
  outside `src/Licensing/`, `src/Extensions/`, `AddonsController` and
  `Plugin.php` references `NsolSecurityMonitor\Licensing`.
- A licence key never reaches the browser, logs or events. The REST API only
  returns `LicenseStatus::to_array()`, which keeps at most a four-character
  hint (`…ABCD`) and drops anything longer.
- Licence actions are logged as `nsolsm.license_changed` with the add-on,
  the action and the resulting state, never the key.
- Licence actions need the `nsolsm_manage` capability and are rate limited
  (10 per 5 minutes).
- An add-on whose code throws is isolated: it is marked "failed" and the
  security features keep running.

## The provider interface

An add-on passes an object implementing `NsolSecurityMonitor\Licensing\LicenseProvider`
to the add-on registry:

```php
interface LicenseProvider {
	public function status(): LicenseStatus;          // Cached state; must not make HTTP requests.
	public function activate( string $key );          // LicenseStatus or WP_Error.
	public function deactivate();                     // LicenseStatus or WP_Error.
	public function refresh();                        // LicenseStatus or WP_Error.
	public function account_url(): string;            // HTTPS URL of the customer account page, or ''.
}
```

Obligations for implementers (also in the interface docblock):

1. Store keys encrypted (for example with sodium and a key derived from the
   site's salts) and never log them.
2. Make no remote requests on ordinary page loads; `status()` returns cached
   data. Refresh in the background (cron) or when the user asks.
3. When a licence expires or is invalid, stop premium updates and support
   features only. Never switch off protection the site already relies on.
4. Tell the user what data is sent to the licence server (site URL, key) in
   the add-on's readme and privacy policy.

## LicenseStatus

`NsolSecurityMonitor\Licensing\LicenseStatus` is a read-only value object:

| Field | Meaning |
| --- | --- |
| `state` | `valid`, `expired`, `invalid`, `inactive` or `unknown` (anything else becomes `unknown`) |
| `plan` | plan name shown to the user (plain text) |
| `expires_at` | Unix time, `0` for none |
| `sites_used`, `sites_max` | activation counts, `0` if not applicable |
| `key_hint` | `LicenseStatus::hint( $key )`: `…` plus the last four characters |
| `message` | a short message from the provider |
| `checked_at` | Unix time of the last check |

## REST

- `GET /nsolsm/v1/addons`: edition, extension API version, active features,
  registered add-ons with their licence state.
- `POST /nsolsm/v1/addons/{id}/license` with `action` = `activate` (and
  `key`), `deactivate` or `refresh`.

The Diagnostics screen shows an "Add-ons" card when at least one add-on is
registered.
