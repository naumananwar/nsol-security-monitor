# NSOL Security Monitor documentation

These documents are for site owners, agencies and developers. The plugin's
`readme.txt` is the WordPress.org listing; this folder holds the detail that
does not fit there. The folder is not included in the release ZIP.

| Document | For |
| --- | --- |
| [user-guide.md](user-guide.md) | Site owners: first setup, daily use, what each screen does |
| [health-rules.md](health-rules.md) | Exactly how the dashboard's security health status is worked out |
| [rest-api.md](rest-api.md) | The `nsolsm/v1` REST routes and their permissions |
| [cli.md](cli.md) | Every `wp nsolsm` command |
| [agency.md](agency.md) | Monitoring many sites: the status endpoint, reports, multisite |
| [extending.md](extending.md) | Hooks, filters, the add-on registry and admin pages for add-ons |
| [licensing.md](licensing.md) | The licence-provider contract that commercial add-ons implement |

## What NSOL Security Monitor does not do

NSOL Security Monitor reduces risk and tells you what it found. It does not make a site
immune to attack, it is not a firewall, and it does not replace backups or
updates. Every limitation is listed in the FAQ of `readme.txt`.
