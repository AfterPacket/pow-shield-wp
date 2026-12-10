# Architecture

> PoW Shield for WordPress 3.0.0-main on pow-shield-php 3.0.0-main.

```
pow-shield.php            bootstrap: constants, activation (table, secret, migration, cron), upgrade check
includes/
  class-pow-settings.php  schema (one definition per AB_* setting), PowConfig resolver, secrets, sanitising, 1.x migration
  class-pow-store.php     PowStore on object cache | APCu | {prefix}pow_shield_state (atomic add/incr, TTL, GC, row cap)
  class-pow-core.php      the gate: classification, exemptions, two stages, verify endpoint, beacon endpoint
  class-pow-actions.php   per-request PoW for login / registration / reset / comments / search: challenge endpoint, WordPress hooks, interstitial
  class-pow-admin.php     Settings → PoW Shield (generated from the schema), secret rotation, enforce-all, Cloudflare helper
  lib/                    the pow-shield-php core library (vendored by scripts/sync-lib.php; do not edit)
assets/js/solver.js       Web Worker solver (same as the core library)
```

## Request flow

1. `plugins_loaded` (priority 1): `Pow_Shield_Core::init()` boots the library: `PowConfig::resolver()` (constants → settings → computed defaults), the version label, the state store.  The beacon image
   (`/?pow_shield_beacon=`) is answered here, before WordPress does anything else.
2. `init` (priority 0): `gate_early()` classifies the request on the **canonical path** (`PowPath`): `login`, `xmlrpc`, `ajax`, `admin`, `rest`, `cron`, `post`, `page`.  Everything except `page` is evaluated now.
3. `parse_request` (first priority): `gate_parse()` handles `page` requests **before the main query runs** and before anything hooked on `wp` / `template_redirect` (WooCommerce's wc-ajax handler, redirect plugins).  Conditional tags do not work yet, so
   robots.txt / favicon / embed / trackback / feed are recognised from the query variables WordPress itself parsed.  `template_redirect` (priority 1) is only a fallback for requests that skipped `parse_request`.
4. `run_gate()`: class mode `off|monitor|enforce` → skip logged-in users, `wp-cron.php`, own AJAX actions, the opt-in XML-RPC exemption → `DONOTCACHE*` → `PowGate::decide()` / `respond()` / `afterAllow()` (library).
5. The library verifies the pass cookie (HMAC, `typ=pass`, expiry, UA), revocation, network (and TLS) binding, per-cookie rate limit, behavioural signals; or renders the challenge.
6. Verification: the page posts to `admin-ajax.php?action=pow_shield_verify` → `PowVerify::handle()` (single-use token consumed atomically, binding, work check) → pass cookie.

## Why these choices

* **PHP-level gate, not server rules** — works identically on Apache and nginx; the cookie is verified (HMAC) on every request instead of its shape.
* **Canonical-path exemptions** — the 1.x substring matching on the full URI was the bypass (F7).  Nothing is exempted because of text in the query string.
* **admin-ajax for the verify endpoint** — independent of permalinks and of security plugins that disable the REST API; reachable without a pass only through an exact action name.
* **Own table instead of transients** — a transient per key is two `wp_options` rows, non-atomic, unbounded.  One table with a primary key gives atomic set-if-absent and exact counters in one SQL statement.
* **Unslashed request copies** — WordPress slashes `$_SERVER`, `$_COOKIE`, `$_GET` and `$_POST` (`wp_magic_quotes()`) *after* the plugins are loaded and *before* `setup_theme`.  `Pow_Shield_Core::request()` un-slashes only when the quotes have been applied,
  decided by a canary value planted in `$_SERVER` at plugin load (so a handler running at `plugins_loaded`, like the beacon, is not double-unslashed).
* **Gate before the query** — the 1.x plugin gated at `template_redirect`, after WordPress had already run the main query (and after handlers hooked at priority 0).  `parse_request` is the earliest hook that knows WordPress's own parsed query variables.
* **Fail safe on secrets** — a weak constant never takes the site down and never signs anything; the generated secret is used and the admin is told.

Token and cookie details, difficulty tiers, binding and detection are documented in the core library (`pow-shield-php/docs/ARCHITECTURE.md`).
