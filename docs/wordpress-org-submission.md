# Submitting NSOL Security Monitor to WordPress.org

## What is ready

| Item | Where |
| --- | --- |
| Release ZIP (1.0.0, 227 files) | `dist/nsol-security-monitor-1.0.0.zip` (rebuild with `bash bin/build-zip.sh`) |
| Plugin icon | `.wordpress-org/icon.svg`, `icon-128x128.png`, `icon-256x256.png` |
| Banners | `.wordpress-org/banner-772x250.png`, `banner-1544x500.png` (source: `banner.svg`) |
| Screenshots | `.wordpress-org/screenshot-1.png` … `screenshot-10.png`, captioned in `readme.txt` under `== Screenshots ==` |

The `.wordpress-org` folder is not part of the ZIP. It goes into the SVN `assets/` folder after approval (see below).

Checks run on the ZIP: Plugin Check (no issues apart from the text-domain warnings caused by checking a renamed copy), the WordPress.org readme parser, PHPCS, PHPStan, 217 PHPUnit tests and TypeScript. The ZIP includes the TypeScript source (`assets/src`), `package.json` and `tsconfig.json`, so reviewers can rebuild the compiled scripts with `npm install && npm run build`.

## Before you submit

1. **WordPress.org account.** Use the account that will own the plugin. WordPress.org requires two-factor authentication on accounts that can commit to plugins. Turn it on under your profile's *Account & Security* tab.
2. **Contributors and author.** `readme.txt` has `Contributors: naumananwar`, and `nsol-security-monitor.php` has `Author: Nauman Anwar` with the WordPress.org profile as Author URI. The contributor must match the account that uploads the plugin.
3. **Email.** Review messages come from `plugins@wordpress.org` to the account's email address. Make sure it is monitored, and add that address to your contacts so replies don't land in spam.
4. **Signing key.** Back up `~/.config/nsolsm/signing.key`. It signs `data/signatures.json` and is needed for every future signature update. Never commit it or put it in the ZIP.

## Submit

1. Sign in and open <https://wordpress.org/plugins/developers/add/>.
2. Upload `dist/nsol-security-monitor-1.0.0.zip` and accept the guidelines.
3. Check the slug shown after upload: it should be `nsol-security-monitor`, which comes from the plugin name. The slug cannot be changed after approval.
4. Wait for the review. The queue usually takes a few weeks. Reply to review emails by email, and upload corrected versions where the email says to.

### Questions reviewers often ask, and the answers

- **External requests:** every request is listed in `readme.txt` under *External services*. There is no tracking and no telemetry, and the plugin never phones home.
- **Remote code or data:** malware signatures ship inside the plugin (`data/signatures.json`, Ed25519-signed, verified with the bundled public key). Nothing executable is downloaded. Official WordPress.org files are downloaded only to compare or replace a file the user selects, and only when they match the official checksum.
- **Compiled JavaScript:** the source is in `assets/src` (TypeScript and React). It is built with `@wordpress/scripts` from `package.json`.
- **Requests to the site itself:** `admin-ajax.php` loopback requests keep scans running in the background. They are authenticated with a random secret, and the `nsolsm_use_loopback` filter turns them off.
- **Trialware or locked features:** none. Add-on and licence interfaces exist, but no feature in the free plugin is locked and there is no licence server.

## After approval: SVN

The approval email gives the repository address `https://plugins.svn.wordpress.org/nsol-security-monitor`. SVN uses a separate SVN password, which you create under your WordPress.org profile's *Account & Security*.

```bash
svn checkout https://plugins.svn.wordpress.org/nsol-security-monitor nsolsm-svn
```

```bash
cd nsolsm-svn && rsync -a --delete ../path/to/dist/nsol-security-monitor/ trunk/ && cp ../path/to/nsol-security-monitor/.wordpress-org/*.png ../path/to/nsol-security-monitor/.wordpress-org/icon.svg assets/
```

```bash
svn add --force trunk assets && svn cp trunk tags/1.0.0
```

```bash
svn propset svn:mime-type image/png assets/*.png && svn propset svn:mime-type image/svg+xml assets/icon.svg
```

```bash
svn commit -m "NSOL Security Monitor 1.0.0" --username YOUR_WPORG_USERNAME
```

- `Stable tag: 1.0.0` in `trunk/readme.txt` must match the `tags/1.0.0` folder.
- `banner.svg` is only the source of the banners. WordPress.org does not use SVG banners, so leave it out of `assets/`.
- Remove files deleted from the plugin with `svn rm` (`rsync --delete` removes them locally only).
- Assets and readme changes show on the plugin page within minutes. The ZIP for users is built from the stable tag.

## Later releases

1. Bump the version in `nsol-security-monitor.php` (header and `NSOLSM_VERSION`), `package.json`, `package-lock.json` and `tests/phpstan-bootstrap.php`; set `Stable tag` in `readme.txt`.
2. Add changelog and upgrade notice entries. The readme Description and FAQ are close to the 5,000-piece limit, so replace text instead of adding to it.
3. Run the checks (`vendor/bin/phpcs`, `vendor/bin/phpstan analyse`, `vendor/bin/phpunit`, `npx tsc --noEmit`) and `bash bin/build-zip.sh`. Run Plugin Check on the ZIP.
4. Sync `trunk/`, `svn cp trunk tags/X.Y.Z`, and commit.
5. New signatures: edit `signatures/source/*.json`, run `php bin/build-signatures.php` (needs the signing key), and release as a plugin update.

## Not tested

Only WordPress 7.1.5 with PHP 8.5 on nginx was run. PHP 8.1–8.4, WordPress 6.6–7.0, Apache (the optional `.htaccess` rules), multisite and persistent object caches were checked by code review and static analysis only. Testing on at least one Apache host and one multisite install before or soon after release is recommended.
