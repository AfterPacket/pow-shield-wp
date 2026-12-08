# ⚡ PoW Shield — WordPress plugin

[![Version](https://img.shields.io/badge/version-2.0.0--dev-orange.svg)](CHANGELOG.md)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPLv3-green.svg)](https://www.gnu.org/licenses/gpl-3.0.html)
[![WordPress 5.9+](https://img.shields.io/badge/wordpress-5.9+-blue.svg)](https://wordpress.org/)
[![PHP 8+](https://img.shields.io/badge/php-8.0+-blue.svg)](https://www.php.net/)

A **Proof-of-Work gateway** for WordPress: no CAPTCHA, no third-party services, no tracking.  Every visitor's browser silently solves a small SHA-256 puzzle once; the
plugin verifies the resulting signed cookie in PHP on **every** request, and sensitive actions (login, registration, password reset, comments, search) can require
fresh work per request.  It works at the PHP level with **Apache or nginx** (no server configuration needed).

**Version:** 2.0.0-dev (see [`VERSION`](VERSION) and [`CHANGELOG.md`](CHANGELOG.md)).  The security logic is the bundled
[pow-shield-php](https://github.com/AfterPacket/pow-shield-php) core library (`includes/lib`, token format `v3`); this plugin decides *which* requests are gated and connects
the library to WordPress.

> **Honest limits.** A PoW gate raises the *cost* of automation; it cannot prove a visitor is human.  An agent that drives a real browser (or anything that can compute
> SHA-256) can still pass — once per identity, at a price that grows with suspicion.  What 2.0 does: break the *cheap* paths (solve once and reuse everywhere, forged or shared
> cookies, REST/XML-RPC/POST bypasses), make machine behaviour visible, revoke it fast.  See [`docs/SECURITY-FINDINGS.md`](docs/SECURITY-FINDINGS.md).

---

## What's new in 2.0 (security rewrite)

- **Authoritative verification in PHP** on every gated request (HMAC-SHA-256 cookie `abp=v3.<payload>.<mac>`, HKDF sub-keys per purpose, `typ`/`alg` tags, no asymmetric crypto)
- **Single-use challenge tokens** bound to the visitor's network prefix and User-Agent; the pass carries a random 128-bit id → per-cookie rate limit and server-side revocation
- **Exemptions are decided on the canonical path** (decoded once, `//` collapsed, dot segments resolved, case-folded, whole-segment match) — never by a substring of the URL.
  The 1.x bypasses are gone: `/?x=/wp-json/`, `?interim-login=1`, blanket exemption of REST, admin-ajax, XML-RPC and every non-GET request.  **XML-RPC is opt-in.**
- **Atomic, bounded state**: persistent object cache, APCu, or a dedicated table with a primary key (`INSERT IGNORE` / `LAST_INSERT_ID` counters) — not one transient per key
- A weak `POW_SHIELD_SECRET` in `wp-config.php` is **ignored** (and flagged), never used and never an outage; secrets are always ≥ 256 bits
- Fixed: open redirect via `/\host`, UA-controlled difficulty discount, per-IP state behind Cloudflare, cookie domain taken from the Host header
- Schema-driven settings page; every setting is also an `AB_*` constant for `wp-config.php`
- Challenge page: nonce-based CSP (no `unsafe-inline`), Web Worker solver, version in the footer, `DONOTCACHE*` + CDN `no-store` headers

---

## Requirements

| | |
|---|---|
| WordPress | 5.9 or later (tested on 7.1) |
| PHP | 8.0 or later |
| Database | MySQL 5.7+ / MariaDB 10.3+ (for the state table; a persistent object cache or APCu is used instead when present) |
| Web server | Apache or nginx (any server that runs WordPress) |

## Installation

1. Copy this directory to `wp-content/plugins/pow-shield/` (or upload the zip) and activate **PoW Shield** under *Plugins*.
2. Activation creates a 256-bit secret, the state table and sensible defaults.  The gate is live immediately.
3. Optional but recommended: put the secret in `wp-config.php` (`openssl rand -base64 48`) — weak or placeholder values are ignored:
   ```php
   define( 'POW_SHIELD_SECRET', 'output-of-openssl-rand-base64-48' );
   ```
4. Behind Cloudflare or another proxy: see [Real client IP](#real-client-ip-cloudflare--proxies).

**Upgrading from 1.x?** Read [`docs/MIGRATION.md`](docs/MIGRATION.md).  The new coverage (POST, REST, admin-ajax, XML-RPC, wp-admin) starts in **monitor** mode on upgraded sites, so nothing breaks silently;
review the decision log, then press *Switch every gate class to enforce* in the settings.

---

## What is gated

| Class | Requests | Default | Notes |
|-------|----------|---------|-------|
| `pages` | front-end GET/HEAD (404s, search, archives) | enforce | feeds (`is_feed()`), `robots.txt`, favicon, embeds are exempt — decided by WordPress's own query parsing |
| `login` | `/wp-login.php` (GET and POST, registration, password reset) | enforce | no `interim-login` bypass |
| `post` | POST/PUT/DELETE to any other URL | enforce | form posts, comment posts, plugin endpoints |
| `rest` | the REST API, `?rest_route=` | enforce | exempt machine clients with *Excluded paths* (e.g. `/wp-json/jetpack`) |
| `ajax` | `admin-ajax.php`, `admin-post.php` | enforce | PoW Shield's own actions are always reachable |
| `xmlrpc` | `/xmlrpc.php` | enforce | **opt-in** exemption: *Allow XML-RPC* |
| `admin` | anonymous `wp-admin/` visits | enforce | |

Always exempt: **logged-in users**, `wp-cron.php` (exact path), WP-CLI, the operator's *Excluded paths* (whole-segment prefixes on the canonical path; the query string is never inspected).
Each class can be `off | monitor | enforce`.  `monitor` evaluates and logs the decision but never changes the response.

```
visitor (no pass) ──► init (priority 0): login / xmlrpc / REST / admin-ajax / admin / any non-GET ─┐
                  └─► parse_request (first): front-end pages, BEFORE the main query and any template_redirect handler ─┤
                                                                                                   ▼
                          PowGate (core library): HMAC-verified pass cookie → revocation → network/TLS binding → per-cookie rate limit
                                 ├─ ok  → WordPress continues
                                 └─ no  → challenge page (browser) / 403 {"error":"pow-required"} (REST, AJAX, scripts)
challenge page → Web Worker solves SHA-256(token.counter) → admin-ajax.php?action=pow_shield_verify → single-use token consumed → pass cookie
```

## Settings

*Settings → PoW Shield* (generated from one schema; every field is also an `AB_*` constant for `wp-config.php`, e.g. `define('AB_BITS_T0', 18);`, which locks the field).
Sections: **General** (what is gated, exclusions, XML-RPC opt-in), **Pass cookie and difficulty**, **Identity binding and trusted proxies**, **Sensitive actions**,
**Behavioural detection**, **Logging, store and display**.  Reference: [`docs/CONFIG.md`](docs/CONFIG.md).  Difficulty tiers: 18 / 20 / 22 / 24 leading zero bits (hard cap 24); a mobile or LibreWolf
User-Agent only lowers the difficulty at tiers 0–1 (the UA is attacker controlled).

### Real client IP (Cloudflare / proxies)

Without configuration the plugin sees `REMOTE_ADDR`.  Behind Cloudflare that is the **edge** address, shared by many visitors.  Set *Trusted proxies* (Cloudflare's published ranges) and
*Client-IP header* (`CF-Connecting-IP`): the header is believed **only** when the TCP peer is a trusted proxy, so it cannot be spoofed.  If your web server already restores the address
(Apache `mod_remoteip`, nginx `realip`) leave both empty.

### Identity binding (stolen or shared cookies)

A pass is bound to the visitor who solved the challenge, so a cookie lifted from a browser (or shared between a fleet of workers) is worth less than a fresh solve:

| Bound to | How | When it does not match | Default |
|----------|-----|------------------------|---------|
| User-Agent | SHA-256 of the UA (consistency check) | challenged again | on |
| Network prefix | keyed HMAC tag of the /24 (IPv4) or /56 (IPv6); the cookie never contains an address | re-challenge **one tier higher**, never a ban; the new pass keeps the cookie id | `enforce` (`AB_BIND_IP`) |
| TLS fingerprint | keyed tag of the stable JA4 segments (JA3 as a soft fallback); the raw fingerprint is never stored | re-challenge one tier higher; no fingerprint available = IP binding + a stricter per-cookie limit, never a failure | `monitor` (`AB_TLS_BIND`) |

* A cookie that keeps *moving* (`AB_MAX_REBINDS`, default 4) is a shared cookie jar: the cookie id is **revoked** (reason `rebind-flood`) and everything holding it is forced to the hardest challenge.
* **The TLS fingerprint needs a trusted source.** Behind Cloudflare enable *Add bot protection headers* (`cf-ja4`, `cf-ja3-hash`) and set *Trusted proxies*; plain nginx/Apache do not expose JA4 without a third-party module (see the core library's `docs/`).  Headers from any other peer are discarded, so a client cannot invent a fingerprint.
* Roaming visitors (Wi-Fi to mobile data) solve once more when their network prefix changes (about a second at tier 1).  Assistive technology and LibreWolf are unaffected: nothing here depends on a canvas, a font or an extension.
* **Cloudflare:** when the settings page is opened through Cloudflare without *Trusted proxies*, a notice offers one click to save Cloudflare's published ranges (bundled snapshot, `includes/cloudflare-ranges.txt`) and `CF-Connecting-IP`.  Compare the snapshot with <https://www.cloudflare.com/ips/>.  Also restrict your origin firewall to Cloudflare, otherwise a visitor can talk to the origin directly.

### Per-request proof-of-work for sensitive actions

The pass cookie says *"this client solved a puzzle once"*.  For the actions attackers repeat thousands of times, the plugin can also ask for **fresh work for every single request**, and checks it **before** it
touches a password, creates a user, stores a comment or runs a search query:

| Action | Where | Checked at | Counted as |
|--------|-------|------------|------------|
| `login` | `wp-login.php` (or every account form with *Login, registration and reset PoW apply to: all*) | `authenticate`, priority 1; on an enforced failure the core credential filters are **removed**, so the password is never hashed, and a last filter overrides whatever other plugins return | failed credentials, for existing **and unknown** accounts alike |
| `register` | `wp-login.php?action=register` | `registration_errors` | every attempt |
| `reset` | `wp-login.php?action=lostpassword` | `lostpassword_post` | every attempt |
| `comment` | comment form, **REST** (`rest_pre_insert_comment`, WordPress's REST API skips `preprocess_comment`), XML-RPC | `preprocess_comment` / `rest_pre_insert_comment` | every attempt |
| `search` | `/?s=`, pretty search URLs, a POSTed `s`, and REST `?search=` | `parse_request` - before `WP_Query` | not counted (a visitor may search a lot; the base price is paid for every probe) |

* **How it works for a human.** Nothing to see: when the form is submitted, `action.js` asks `admin-ajax.php?action=pow_shield_action` for a challenge *bound to the action, the network prefix, the pass-cookie id and
  an HMAC of the account name*, solves it in a Web Worker (a fraction of a second at the base difficulty of 18 bits) and sends the form.  Without JavaScript the form cannot be sent in `enforce`.
  A search someone opens by URL (bookmark, link) gets a tiny page that solves the work and continues by itself - and never loops: after a failed attempt it stops and says so.
* **Difficulty is not a lock-out.** 18 bits base; +1..+5 bits with failures per network address, per *hashed* account and globally (hard cap 24).  The price is **re-evaluated at verification**, so a cheap challenge fetched
  before a burst of failures is refused.  An unknown account escalates exactly like a real one: no user-enumeration oracle.  A soft account lock-out exists but is opt-in (`AB_ACTION_LOCKOUT`).
* **One generic message** for every failure ("Verification failed. Please reload the page and try again."), HTTP 403 where the transport allows it; reason codes (`missing`, `replay`, `insufficient`, `account-mismatch`, ...) are only in the decision log.
* **Rollout.** Every action starts in **`monitor`**: the work is checked and logged (`"ev":"action"`), nothing is rejected.  Read the log, then set e.g. `define('AB_ACTION_MODE_LOGIN', 'enforce');` or use the settings page.
* **API clients** (REST comments, REST `?search=`, opted-in XML-RPC) cannot run a browser script: `POST admin-ajax.php?action=pow_shield_action` with `pow_act=comment` returns `{token, bits}`; solve SHA-256(`token`.`counter`) to `bits` leading zero bits
  (the bundled `solver.js` shows the rule) and send `X-PoW-Token` / `X-PoW-Counter` headers with the request.
* **Other forms** (WooCommerce, membership plugins ...): add them with the filter - the form needs the account field's *name* (or `""` for none):
  ```php
  add_filter( 'pow_shield_action_forms', function ( array $forms, string $where ) {
      $forms[] = [ 'selector' => 'form.woocommerce-form-login', 'action' => 'login', 'account' => 'username' ];
      return $forms;
  }, 10, 2 );
  ```
  and select *all* under *Login, registration and reset PoW apply to*.  Test in `monitor` first.
* **Limits (honest).**  An agent that drives a real browser pays the price like anybody else - the aim is that **every guess, every probe and every sign-up costs CPU**, not that an automated client is impossible.  XML-RPC and REST logins can never carry the work (keep XML-RPC off).
  Multisite sign-up screens (`wp-signup.php`) are not covered.  Visitors without JavaScript cannot log in, register, comment or search in `enforce`.

### Secrets

`POW_SHIELD_SECRET` / `POW_SHIELD_SECRET_PREV` in `wp-config.php`, or *Rotate secret* in the settings (the previous secret stays valid for **one** rotation so passes keep working).
Tokens and cookies use HMAC-SHA-256 with HKDF sub-keys; nothing asymmetric is used anywhere.

### Decision log

JSON Lines in `wp-content/pow-shield-logs-<hash>/` (unguessable name, `.htaccess` deny): `ts`, `ev`, `why` (reason code), `ipp`/`cidh` (HMAC hashes with a **daily-rotating** key), canonical path.
No raw IPs, User-Agents, cookies, query strings or usernames; 7 days retention (`AB_LOG_RETENTION_DAYS`).  Reason codes: `no-cookie`, `cookie-sig|typ|alg|expired|legacy`, `ipb-mismatch`, `revoked`, `cid-rate`, …

## Caching plugins and CDNs

The challenge defines `DONOTCACHEPAGE`, `DONOTCACHEDB`, `DONOTMINIFY`, `DONOTCDN` and sends `Cache-Control: no-store`, `CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`, `Surrogate-Control`, `Vary: Cookie`.
Page caches that serve HTML **before WordPress loads** (advanced-cache.php, CDN "cache everything") hand cached pages to visitors without a pass; exclude pages for visitors without the `abp` cookie, or
accept that cached pages are public.  Clear page caches once after upgrading.

## Troubleshooting

- **Challenge keeps coming back** — cookies blocked; the site is served on a host name that differs from WordPress's `home` (www vs non-www is handled: the pass uses `.example.com` when the request host is the home host or its `www.` variant); a page cache stores the challenge.
- **403 `pow-required` on a REST/AJAX call that worked before** — it is gated now.  Visitors with a pass are fine; exempt machine clients with *Excluded paths* or put the class in monitor first.
- **Jetpack / WordPress mobile app / pingbacks** — tick *Allow XML-RPC* (exact `/xmlrpc.php` only) and exempt `/wp-json/jetpack`.
- **Everything is gated for logged-in admins?** — it is not: logged-in users are never gated.  If you see the challenge while logged in, the cookie did not arrive (SameSite/Secure on a mixed http/https site).
- **Weak secret warning** — the `POW_SHIELD_SECRET` constant is shorter than 256 bits or looks like a placeholder; it is ignored until you fix it.

## Tests

A **real WordPress** per scenario (WordPress core + MariaDB/MySQL + this plugin, served by `php -S`, loopback only; WordPress cannot reach the internet from the test site):

```bash
export AB_TEST_WP_DIR=/path/to/wordpress            # extracted wordpress.org/latest.zip
export AB_TEST_DB_HOST=127.0.0.1 AB_TEST_DB_PORT=3306 AB_TEST_DB_USER=root AB_TEST_DB_PASS=
php tests/run.php                                    # unit + integration
php tests/run.php --suite=unit                       # no WordPress needed
php tests/run.php --filter=F7                        # only tests whose name contains "F7"
php scripts/set-version.php --check                  # version consistency
```
See [`tests/README.md`](tests/README.md).  Missing pieces make the integration tests **skip**, never fail.

## Documentation

[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/CONFIG.md`](docs/CONFIG.md) · [`docs/MIGRATION.md`](docs/MIGRATION.md) · [`docs/SECURITY-FINDINGS.md`](docs/SECURITY-FINDINGS.md) ·
[`CHANGELOG.md`](CHANGELOG.md) · core library docs: [pow-shield-php](https://github.com/AfterPacket/pow-shield-php)

## License

GPL-3.0-or-later — see [LICENSE](https://www.gnu.org/licenses/gpl-3.0.html).

*PoW Shield — Created by [AfterPacket](https://github.com/AfterPacket)*
