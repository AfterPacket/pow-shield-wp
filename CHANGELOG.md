# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/).  No version is tagged or released from the `dev` branch.  The plugin version (this file, `VERSION`) is independent of the bundled core library
(`includes/lib/SOURCE`, [pow-shield-php](https://github.com/AfterPacket/pow-shield-php)).

## [2.0.0-dev] - Unreleased (branch `dev`)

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
