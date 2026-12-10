# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/).  No version is tagged or released from the `dev` branch.  The plugin version (this file, `VERSION`) is independent of the bundled core library
(`includes/lib/SOURCE`, [pow-shield-php](https://github.com/AfterPacket/pow-shield-php)).

## [3.0.0-main] - Unreleased (branch `dev`, build label `main` from core library)

### Tests with a real browser

- `BrowserWpTest` (2 tests): headless **Chrome driven through DevTools** (`tests/js/browser-steps.js`, no dependencies): the challenge page under its nonce CSP, the Web Worker solving a REAL 18-bit challenge, the `Link: rel=preload` beacon fetched with the pass cookie, the search interstitial (`action.js` autosubmit), and the login form with the plugin's own `action.js` vs a plain form.
  `AB_TEST_BROWSER=/path/to/chrome` (defaults: Chrome / Edge install locations); the tests skip without a browser or Node.

### Tests against nginx

- `NginxWpTest` (7 tests): the same WordPress behind a real **nginx + php-cgi (FastCGI)**: headers / status line / `Link` through FastCGI, forged cookies and the F7 URIs as nginx delivers them, replay and binding through `ngx_http_realip_module` (no plugin-level proxy settings),
  action PoW, decoys through `try_files` and the dotfile-deny case, beacon, and the `.htaccess`-is-ignored log directory (the README warning is demonstrated, and so is the deny rule that fixes it).
- `WpSite` can run a site behind nginx (`tw_site($constants, $fn, $options, ['kind' => 'nginx'])`); set `AB_TEST_NGINX` to the nginx binary, `php-cgi` must sit next to `php`.

### Fixed (found in review of this rewrite, before release)

- **W13** - application-password (HTTP Basic) REST clients received `403 pow-required`: the gate's early `is_user_logged_in()` is answered before `REST_REQUEST` exists, WordPress caches it, and application passwords only authenticate API requests.  `application_password_is_api_request` now returns true for requests classified as REST (`GateWpTest :: W13`, mutation-checked).

- **W8** - the pass cookie `Domain` accepts only a well-formed `host[:port]` Host header (user-info / bracket / space tricks never get a Domain attribute).
- Tests for W1, W2, W3, W8, W9, W10 added to `GateWpTest` (the findings table now points at tests that exist in this repository).

### Item 4 - Behavioural detection and revocation

#### Added
- Detection and revocation on WordPress: honeypot decoy paths (revoke the cookie, plain 404, block the address), asset-ratio beacon (`Link: rel=preload` + `/?pow_shield_beacon=` answered at `plugins_loaded`, before the gate), velocity, 404 ratio (recorded by a shutdown hook; WordPress's
  `status_header(404)` is what `http_response_code()` reports), default-tool / headless User-Agents (scored, only an empty UA is refused), one folded score per cookie id, revocation (`AB_REVOKE_*`).  All of it is the core library; `Pow_Shield_Detect` adds the robots.txt decoy (inside WordPress's `User-agent: *` group).
- Every signal has `off|monitor|enforce` (default monitor); monitor points are tracked separately and logged (`would-revoke`).
- Tests: `DetectWpTest` (15 tests on a real WordPress: decoy spellings, address block, logged-in exemption, hidden link, robots.txt, beacon, velocity, 404 ratio, User-Agents, folding, `block`, **a human session with every signal enforced is never revoked**, log privacy).
- Docs: `docs/DETECTION.md`.

### Item 3 - Per-request proof-of-work for sensitive actions

#### Added
- `Pow_Shield_Actions`: challenge endpoint `admin-ajax.php?action=pow_shield_action` (`pow_act`, `acct`), verification for login (`authenticate`@1; refusals remove the core credential filters and override later filters, so the password is never hashed),
  registration, password reset, comments (`preprocess_comment` **and** `rest_pre_insert_comment`), search (`parse_request`, before `WP_Query`; interstitial for browsers, 403 JSON for scripts; later pages of a paid search free; REST `?search=` through `rest_pre_dispatch`).
  API clients send `X-PoW-Token` / `X-PoW-Counter` headers.  Modes per action (`AB_ACTION_MODE_*`, default `monitor`), generic failure message, opt-in soft lock-out.
- `action.js` is wired through its own script tag (`data-endpoint`, `data-solver`, `data-action-param="pow_act"`, `data-forms`): no inline script, CSP friendly.  Filter `pow_shield_action_forms` adds other forms.
- Tests: `ActionWpTest` (13 tests on a real WordPress, incl. the real `action.js` in a DOM stub, a must-use spy plugin proving what did NOT run), `W12`.

#### Changed
- **Front-end pages are gated at `parse_request`** (before the main query and before `template_redirect` handlers); `template_redirect` is a fallback (W12).
- `request()` un-slashes `$_SERVER` / `$_COOKIE` only after `wp_magic_quotes()` has run (canary), fixing double-unslashing in `plugins_loaded` handlers (W11).
- Setting `AB_WP_LOGIN_CONTEXT` applies to login, registration and reset.

### Item 2 - Identity binding

#### Added
- Pass cookie and challenge tokens are bound to the User-Agent, the network prefix and (optionally) the TLS fingerprint (JA4 stable segments, JA3 soft fallback); mismatches re-challenge one tier higher, keep the cookie id, and a cookie that keeps moving is revoked (`rebind-flood`).
- Settings page: *Identity binding and trusted proxies* section; Cloudflare notice with a one-click, nonce- and capability-protected setup of the published Cloudflare ranges and `CF-Connecting-IP` (`includes/cloudflare-ranges.txt`).
- Tests: `IdentityWpTest` (9 tests on a real WordPress), `tests/site/echo.php` (what plugins see after `wp_magic_quotes()`).

### Item 1 - Foundation (findings F7 and W1-W9, see `docs/SECURITY-FINDINGS.md`)

#### Added
- Bundled core library `includes/lib` (pow-shield-php v3: HMAC-SHA-256 tokens/cookies with HKDF sub-keys, `typ`/`alg`, single-use `jti`, network binding, per-cookie rate limit, revocation, decision log).
  `scripts/sync-lib.php` vendors it (only transformation: a WordPress direct-access guard).
- Two-stage gate (`init` for login/XML-RPC/REST/admin-ajax/admin/non-GET, `template_redirect` for pages) with per-class modes `off|monitor|enforce`; exemptions by canonical path only; logged-in users, exact `wp-cron.php`,
  PoW Shield's own AJAX actions; XML-RPC exemption is opt-in; operator exclusions are whole-segment path prefixes.
- `Pow_Shield_Store`: atomic add/incr on a persistent object cache, APCu, or the `{prefix}pow_shield_state` table (`INSERT IGNORE`, `LAST_INSERT_ID` counters), bounded and garbage-collected.
- Verify endpoint `admin-ajax.php?action=pow_shield_verify` (replaces the REST route), challenge page from the core library (nonce CSP, Web Worker `assets/js/solver.js`, plugin version in the footer).
- Schema-driven settings page, every setting also an `AB_*` constant; weak `POW_SHIELD_SECRET` constants are ignored and flagged; secret rotation with one-rotation overlap; cookie domain only for the site's own host (www / non-www).
- Upgrade from 1.x: options converted, substring exclusions reported (not reinterpreted), new coverage starts in monitor.
- Test harness against a real WordPress + MariaDB (`tests/`), `scripts/set-version.php`.

#### Changed
- Pass cookie format `v3.<payload>.<mac>` (1.x `v2.` cookies are rejected once; visitors solve again).  Secret must be >= 256 bits.
- REST, admin-ajax, XML-RPC, wp-admin and every non-GET request are gated (they were blanket-exempt); feeds are exempt through `is_feed()`, not URL text.

#### Removed
- `class-pow-tier.php`, `class-pow-verify.php`, `class-pow-challenge.php` (replaced by the library); the `interim-login` bypass; REST route `/pow-shield/v1/verify`.

#### Fixed
- F7 (substring exemptions / interim-login / blanket exemptions), open redirect via `/\host`, UA-controlled difficulty discount, per-IP state shared by every visitor behind a CDN edge,
  trust keyed by IP, one secret for tokens and cookies, non-atomic unbounded transients, cookie domain from the Host header.
