# REST API reference

Namespace: `nsolsm/v1`. Every route needs an authenticated user with the
listed capability: a logged-in browser session with the `X-WP-Nonce` header,
or an [application password](https://make.wordpress.org/core/2020/11/05/application-passwords-integration-guide/)
over HTTPS. Anonymous requests get `401`. Some routes are rate limited per user
and return `429` when the limit is reached.

Capabilities: **view** = `nsolsm_view`, **manage** = `nsolsm_manage`,
**quarantine** = `nsolsm_quarantine` (see [extending.md](extending.md)).

The API serves NSOL Security Monitor's own admin screens. Routes outside the "Stable for
integrations" group may change between minor versions.

## Stable for integrations

| Method | Route | Capability | Returns |
| --- | --- | --- | --- |
| GET | `/status` | view | compact status snapshot (see [agency.md](agency.md)); 60 per minute |
| GET | `/dashboard` | view | dashboard summary, including `health` rules and `intelligence` freshness |
| GET | `/addons` | manage | edition, API version, features, add-ons |

## Dashboard, setup and add-ons

| Method | Route | Capability |
| --- | --- | --- |
| GET | `/setup` | manage |
| POST | `/setup/protection` | manage |
| POST | `/setup/complete`, `/setup/dismiss`, `/setup/restart` | manage |
| POST | `/addons/{id}/license` | manage |

## Malware scanner

| Method | Route | Capability |
| --- | --- | --- |
| GET / POST | `/scans` | view / manage |
| GET | `/scans/{id}` | view |
| POST | `/scans/{id}/cancel`, `/scans/{id}/tick` | manage |
| GET | `/findings`, `/findings/{id}` | view |
| POST | `/findings/{id}/status` | manage |
| POST | `/findings/{id}/exclude` | manage |

## File integrity

| Method | Route | Capability |
| --- | --- | --- |
| GET | `/integrity`, `/integrity/changes`, `/integrity/changes/{id}` | view |
| GET / POST | `/integrity/checks` | view / manage |
| POST | `/integrity/changes/{id}/status`, `/integrity/changes/bulk` | manage |
| GET | `/integrity/changes/{id}/compare` | manage |

## Login security and two-factor

| Method | Route | Capability |
| --- | --- | --- |
| GET | `/login`, `/login/attempts`, `/login/users` | view |
| GET / POST | `/login/lockouts` | view / manage |
| POST | `/login/lockouts/{id}/release` | manage |
| POST | `/login/users/{id}/reset-2fa`, `/login/users/{id}/logout-everywhere` | manage |
| GET | `/account/2fa` | the current user (own account only) |
| POST | `/account/2fa/setup`, `/confirm`, `/backup-codes`, `/disable` | the current user |

## Vulnerabilities

| Method | Route | Capability |
| --- | --- | --- |
| GET | `/vulnerabilities`, `/vulnerabilities/findings` | view |
| POST | `/vulnerabilities/check`, `/vulnerabilities/tick` | manage |
| POST | `/vulnerabilities/findings/{id}/status` | manage |
| POST / DELETE | `/vulnerabilities/providers/wordfence` | manage |

## Quarantine

| Method | Route | Capability |
| --- | --- | --- |
| GET | `/quarantine`, `/quarantine/history`, `/quarantine/{id}` | view |
| POST | `/quarantine`, `/quarantine/preflight`, `/quarantine/official` | quarantine |
| POST | `/quarantine/{id}/restore`, `/delete`, `/verify` | quarantine |
| GET | `/quarantine/{id}/compare` | quarantine |
| POST | `/quarantine/self-test`, `/quarantine/reindex` | quarantine |

## Activity log, notifications, hardening, settings

| Method | Route | Capability |
| --- | --- | --- |
| GET | `/events`, `/events/summary`, `/events/facets` | view |
| GET | `/notifications` | view |
| POST | `/notifications/status` | view |
| POST | `/notifications/{id}/retry`, `/notifications/test` | manage |
| PUT / DELETE | `/notifications/channels/slack`, `/notifications/channels/webhook` | manage |
| GET | `/hardening` | view |
| POST | `/hardening/check`, `/hardening/policies`, `/hardening/rules/{rule}` | manage |
| GET | `/settings` | manage |
| PUT | `/settings/{section}` | manage |
| GET | `/system` | manage |

CSV/JSON log exports and HTML reports are served by `admin-post.php`
(capability `nsolsm_export`), not the REST API, so they can be downloaded
directly.
