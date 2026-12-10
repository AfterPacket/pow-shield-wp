# Security findings (audit of pow-shield-wp 1.0.3, branch `dev`)

> PoW Shield for WordPress 3.0.0-main, core library pow-shield-php 3.0.0-main.  Findings F1-F7 of the PHP project are in `pow-shield-php/docs/SECURITY-FINDINGS.md`; this file lists what applies
> to the plugin, **verified against the original code** (`main` @ `7d2d33d`) before fixing.

## Findings table

| ID | Severity | Where (original) | Verified? | Fix | Test | Status |
|----|----------|------------------|-----------|-----|------|--------|
| **F7** exemptions | High | `class-pow-core.php`: L187, L298 (`str_contains($uri, $path)` on the whole URI incl. query), L258/267/272/277-280 (login, cron, XML-RPC, REST by substring), L239 (`is_admin()` = admin-ajax), L288 (every non-GET), L170 (`interim-login`) | **Yes, reproduced** by running the original `should_skip()`: `/?x=/wp-json/`, `/?next=/xmlrpc.php`, `/?a=/wp-cron.php`, `/anything/wp-json/x`, `//wp-json/wp/v2/users`, every `POST` and `/xmlrpc.php` all returned *SKIPPED (no PoW)*; `maybe_challenge_login()` returned without a challenge for `?interim-login=1` | Exemptions are decided on the canonical path (decoded once, `//` collapsed, dot segments resolved, case-folded, whole segments; query string never inspected); REST, admin-ajax, XML-RPC, wp-admin and non-GET are gated (per-class modes); exact exceptions only (`wp-cron.php`, PoW Shield's own AJAX actions, logged-in users, opt-in `/xmlrpc.php`, operator prefixes); `interim-login` bypass removed; user exclusions migrated as prefixes | `GateWpTest :: F7 …` (3 tests, real WordPress) | **Fixed** |
| W1 edge address | High | `class-pow-tier.php::client_ip()` = `REMOTE_ADDR` | **Yes, reproduced:** behind Cloudflare `REMOTE_ADDR` is the edge; 3 failed verifications by ONE visitor gave *every* visitor behind that edge score 25 (tier 1); ONE successful solve set trust for the whole edge for 24 h (score 0) | Trusted-proxy handling (`AB_TRUSTED_PROXIES`, `AB_REALIP_HEADER`): the forwarded header is believed only from trusted peers; trust is keyed by pass-cookie id, never by address | `GateWpTest :: W1` (both configurations), `IdentityWpTest :: trusted proxies`, `Cloudflare` | **Fixed** (needs the proxy ranges to be configured: admin notice, docs) |
| W2 open redirect (PHP F8) | Medium | `class-pow-verify.php::safe_rel_url()` | **Yes:** `safe_rel_url('/\evil.example')` returned `/\evil.example` (browsers treat `\` as `/`) | `PowChallenge::safeRel()` | `GateWpTest :: W2` (7 hostile `next` values; the query string survives), core `PathTest` | **Fixed** |
| W3 UA-controlled difficulty (PHP F9) | Medium | `class-pow-challenge.php` `min($BITS, $BITS_MOBILE/PRIVACY)` at every tier | Yes (code) | discounts only at tier 0-1 | `GateWpTest :: W3` (mobile and LibreWolf, tiers 0/1/2), core `RiskTest` | **Fixed** |
| W4 no replay protection / binding (PHP F2) | High | challenge token `salt` never consumed; no IP binding; cookie = UA hash only, no id | Yes (code) | single-use `jti` consumed atomically; token and cookie bound to the network prefix; cookie id → per-cookie rate limit and revocation | `GateWpTest :: (b)`, `(c)`; `SettingsStoreTest :: DB store atomicity ACROSS PROCESSES` | **Fixed** |
| W5 state (PHP F5) | Medium | one transient per key (`pows_<md5>`), `state_bump()` = get-then-set | Yes (code): non-atomic; without an object cache every key is two `wp_options` rows and nothing bounds them under IP rotation | `Pow_Shield_Store` (object cache / APCu / table), single-statement atomics, TTL, GC, hard row cap | `SettingsStoreTest` | **Fixed** |
| W6 domain separation (PHP F4) | Medium | one secret signs tokens and cookies, no type tag | Yes (code) | HKDF sub-keys + `typ` | core `CryptoTest`, `GateWpTest :: (a)` | **Fixed** |
| W7 trust by IP (PHP F3, second half) | Medium | `mark_trusted($ip)`: -40 risk for 24 h | Yes (see W1) | trust keyed by cookie id, 1 h | core `RiskTest`; no address-keyed credit exists any more (`GateWpTest :: W1`) | **Fixed** |
| W8 cookie domain from `Host` | Low | `class-pow-core.php::rest_verify()` derives `Domain` from `$_SERVER['HTTP_HOST']` | Yes (code); the first version of the fix still split the header at the first `:`, so `www.example.com:8080@evil.net` was accepted - found by this finding's own test, now a strict `host[:port]` match | domain only when the request host is the site's home host or its `www.` variant | `GateWpTest :: W8` (9 host / home combinations incl. look-alikes) | **Fixed** |
| W9 verify endpoint unthrottled | Low | REST `permission_callback => __return_true`, no per-IP limit | Yes (code) | `AB_VERIFY_RATE` per IP | `GateWpTest :: W9` | **Fixed** |
| W10 reflected XSS in the challenge page (PHP F11) | - | `json_encode($target, JSON_UNESCAPED_SLASHES)` | **Not exploitable through a browser**: `$target` comes from the raw `REQUEST_URI`, so `<`/`>` stay percent-encoded (`%3C`); the PHP project's variant came from decoded query parameters | hardened anyway: `JSON_HEX_*` + nonce CSP | `GateWpTest :: W10` (raw `<` `>` `'` `"` `&` in the request target), core `RiskTest :: F11` | **Hardened** |
| W11 `wp_magic_quotes` | Low | superglobals are slashed by WordPress (after the plugins are loaded, before `setup_theme`) | **Yes, test:** a User-Agent with `'`, `"` or `\` is slashed when plugins see it; mutation-checked (without `wp_unslash` the bound UA hash is wrong) | the gate un-slashes only when the quotes have been applied (canary in `$_SERVER`), so a `plugins_loaded` handler (the beacon) is not double-unslashed | `IdentityWpTest :: W11` | **Fixed** |
| W13 gate broke application-password REST clients | Medium | **not in 1.0.3** - a regression of this rewrite (REST used to be blanket-exempt), found in review before release | **Yes, test + mutation:** the gate asks `is_user_logged_in()` at `init`, before WordPress defines `REST_REQUEST`; WordPress caches that answer and only attempts application-password (HTTP Basic) authentication for API requests, so a valid `Authorization: Basic` REST client received `403 pow-required` (even on excluded paths) | filter `application_password_is_api_request` is true for requests the plugin classifies as REST (canonical path / `?rest_route=`); authenticated API requests are not gated, wrong credentials and anonymous clients are | `GateWpTest :: W13` | **Fixed** |
| W12 gate ran after the query | Medium | `class-pow-core.php` (1.0.3): `add_action("template_redirect", [..., "maybe_challenge"], 1)`; login at `login_init`@0 | **Yes (code + test):** `template_redirect` fires after `WP::main()` has run the main query, and handlers hooked at priority 0 (WooCommerce's `wc-ajax`, redirect plugins) run before a priority-1 gate.  Mutation-checked: with the new hook removed the test sees `main-query` and `template_redirect-0` run for an unauthenticated visitor | pages are gated at `parse_request` (first priority), the earliest hook with WordPress's own parsed query variables; `template_redirect` stays as a fallback for requests that skip `parse_request` | `GateWpTest :: W12` | **Fixed** |

Reproduction (original code, stubbed WordPress functions):

```
GET   /                            gated
GET   /?x=/wp-json/                SKIPPED (no PoW)
GET   /?next=/xmlrpc.php           SKIPPED (no PoW)
GET   /?a=/wp-cron.php             SKIPPED (no PoW)
GET   /anything/wp-json/x          SKIPPED (no PoW)
GET   //wp-json/wp/v2/users        SKIPPED (no PoW)
POST  /                            SKIPPED (no PoW)
POST  /xmlrpc.php                  SKIPPED (no PoW)
--- interim-login (maybe_challenge_login): returned without challenge => BYPASS
```

## Item 2 - identity binding (new defence, not a finding)

Stealing a valid pass cookie used to be enough to impersonate a visitor from anywhere.  Now the pass is bound to the User-Agent, the network prefix and (optionally) the TLS fingerprint; a mismatch costs one tier more work, never a ban, and a cookie that keeps moving between networks is revoked.

| Claim | Test | Result |
|-------|------|--------|
| (c) another network prefix is re-challenged one tier higher | `GateWpTest :: (c)` | pass |
| (d) a different TLS fingerprint (headless browser -> curl/sqlmap/nuclei) is re-challenged, stable JA4 segments do not trigger it, the tool can still solve | `IdentityWpTest :: (d)` | pass |
| `monitor` logs only, `off` binds nothing | `IdentityWpTest :: TLS binding modes` | pass |
| no fingerprint = stricter limit, never a failure | `IdentityWpTest :: no fingerprint available` | pass |
| forged fingerprint headers (non-proxy peer, `AB_FP_TRUST=never`) never become a binding | `IdentityWpTest :: untrusted fingerprint sources` | pass |
| JA3 is soft unless `AB_TLS_JA3_ENFORCE=1` | `IdentityWpTest :: JA3 fallback` | pass |
| rebind escalation tier 1 -> 2 -> 3, shared cookie jar revoked (`rebind-flood`), the new pass inherits the cookie id, a revoked id is never inherited | `IdentityWpTest :: rebinding` | pass |
| client-IP headers (`CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP`, `Forwarded`) are believed only from a trusted peer | `IdentityWpTest :: trusted proxies` | pass |
| WordPress's `wp_magic_quotes()` slashes `$_SERVER` / `$_COOKIE`; the gate binds the real UA (mutation-checked: without `wp_unslash` the test fails) | `IdentityWpTest :: W11` | pass |
| Cloudflare helper: warning only when `CF-Connecting-IP` arrives without trusted proxies; nonce + capability protected; saves the published ranges, never `0.0.0.0/0` | `IdentityWpTest :: Cloudflare` | pass |

**Limits (honest).**  The TLS binding is only as good as its source: without Cloudflare's bot-protection headers (or a server module) there is nothing to compare and the plugin falls back to the network prefix.  Anything that can drive a real browser (or replay its
exact TLS stack) keeps its own identity and simply solves its own challenge; binding makes *sharing and stealing* expensive, it does not make a determined, per-identity agent impossible.  Roaming users pay one extra solve per network change.

## Item 3 - per-request proof-of-work for sensitive actions (new defence, not a finding)

Solving the gate once used to be enough for unlimited password guesses, sign-ups, comments and searches.  Now each of those requests brings its own work (action, network prefix, pass-cookie id and account bound; single use; difficulty re-evaluated at verification).

| Claim | Test | Result |
|-------|------|--------|
| the work is checked **before** the password: refused attempts (no work, replay, another account's work, another action's work, tampered token) never reach `check_password` (spied by a must-use plugin), the right password with no work does not log in | `ActionWpTest :: login (enforce)` | pass |
| the refusal message is the same for existing and unknown accounts; the log holds reason codes only, never the account name or password | same | pass |
| difficulty rises with failures per address and per hashed account, **identically** for a real and an unknown account; a stale cheap challenge is `insufficient`; a successful login resets the account's price | `ActionWpTest :: login: difficulty rises ...` | pass |
| opt-in soft lock-out pauses an account with the generic message and without checking the password | `ActionWpTest :: login: opt-in soft lock-out` | pass |
| monitor evaluates/logs and never rejects; off removes the script and the challenge | `ActionWpTest :: modes` | pass |
| challenge endpoint: POST only, no cross-site, unknown action refused, per-address rate limit, reachable without a pass, bound to the pass-cookie id when there is one, account only as an HMAC tag, `action` POST field is not the action | `ActionWpTest :: challenge endpoint` | pass |
| registration: no work = no user; every attempt raises the price; work fetched for another account refused | `ActionWpTest :: registration` | pass |
| password reset: no work = no reset key | `ActionWpTest :: password reset` | pass |
| comments: form and **REST** (WordPress's REST API inserts with `wp_insert_comment()` and skips `preprocess_comment`; found by this test) need work; replays refused; nothing stored without work | `ActionWpTest :: comments` | pass |
| search: refused before `WP_Query` runs (spied: no main search query), interstitial for browsers, 403 JSON for scripts, empty search gated, a failed attempt never loops, later pages of the *paid* search are free, another term is not, pretty URLs, REST `?search=` on posts/users/search, POSTed `s` | `ActionWpTest :: search ...` | pass |
| forms are wired through script-tag attributes only (no inline script: strict CSP), comment/search forms bind no account, logged-in users and disabled actions get nothing | `ActionWpTest :: the forms get action.js` | pass |
| the real `action.js` (node DOM stub) configured by the markup this plugin prints produces work WordPress accepts | `ActionWpTest :: action.js` | pass |
| a later `authenticate` filter that returns a user cannot override an enforced refusal | `ActionWpTest :: the login choke point` | pass |
| **a real browser** (headless Chrome, DevTools-driven): the search interstitial starts `action.js` by itself, the Web Worker solves 18 bits, WordPress runs `WP_Query` exactly once; a plain form post is refused and the password never hashed; the form with the plugin's own `action.js` logs in, the password checked once, after the work | `BrowserWpTest :: a REAL browser: action.js ...` | pass |

**Limits (honest).**
* An agent that drives a real browser pays the price like anybody else.  The goal is cost per guess / probe / sign-up, not impossibility; the ladder is capped at 24 bits, so a determined attacker with CPU keeps going.
* XML-RPC and REST *logins* (application passwords, `system.multicall`) cannot carry the work: keep XML-RPC off (default).  Multisite sign-up (`wp-signup.php`) and third-party forms are not covered unless added with the `pow_shield_action_forms` filter.
* Code that runs before `init` priority 0 (`plugins_loaded` handlers, must-use plugins) is not gated by the `init` stage; front-end pages are gated at `parse_request`.
* Counting every comment / registration / reset attempt means a *busy* network address (an office behind one NAT) can see up to +5 bits after about ten attempts per 15 minutes.  `AB_ACTION_BITS_MAX` lowers the ceiling.
* Visitors without JavaScript cannot use the protected forms in `enforce`.

## Item 4 - behavioural detection and revocation (new defence, not a finding)

Solving the puzzle once used to be a licence to scan.  Now a verified pass is scored on every gated request and revoked when its enforced signals add up.

| Claim | Test | Result |
|-------|------|--------|
| (g) a honeypot hit revokes the pass cookie (enforce): plain `404 Not Found.` (not WordPress's page), tier-3 challenge afterwards, a new cookie id after solving, the offender's network starts higher, other networks unaffected, logged with reason codes | `DetectWpTest :: (g) honeypot hit REVOKES` | pass |
| the address is blocked for the TTL (also cookie-less scanners); **ten spellings** (`/.ENV`, `//.env`, `/%2eenv`, `/.env/`, `/./.env`, `/x/../.env`, sub-paths) are decoys; look-alikes (`/environment`, `/.envx`, `/a/.env`, `/backup.sql.txt`, `/.gitignore`) are not | `DetectWpTest :: (g) honeypot: by default` | pass |
| monitor logs only (WordPress answers its own 404), off logs nothing | `DetectWpTest :: honeypot monitor` | pass |
| logged-in users are never gated, so an editor following a link to `/.env` is not revoked or blocked | `DetectWpTest :: logged-in users` | pass |
| hidden link (opt-in): `aria-hidden`, `tabindex=-1`, off-screen, only on navigations of pass holders; robots.txt decoy inside WordPress's own group, not when the site discourages crawlers | `DetectWpTest :: hidden honeypot link`, `robots.txt` | pass |
| (h) a zero-beacon client is flagged on the 3rd load and revoked, a client that fetches the `Link` beacon is not; beacon endpoint: 43-byte GIF, `no-store`, no cookie, identical token for every visitor, answered before the gate, no oracle for bad tokens | `DetectWpTest :: (h)`, `beacon endpoint`, `beacon in monitor` | pass |
| velocity, 404 ratio (WordPress 404 pages) | `DetectWpTest :: velocity`, `404 ratio` | pass |
| tool User-Agents are scored (tier up), never blocked; only an empty one is refused, only in enforce | `DetectWpTest :: default-tool User-Agents` | pass |
| signals fold: tool UA 30 + zero beacons 30 + burst 25 cross 80 on the 6th request although none does alone; `AB_REVOKE_ACTION=block` answers 403 | `DetectWpTest :: signals FOLD` | pass |
| **no lock-out of humans:** 16 page views with beacon fetches, two stray 404s and robots.txt fetches under EVERY signal in enforce -> never revoked | `DetectWpTest :: a normal human session` | pass |
| the log has reason codes and hashed ids only | `DetectWpTest :: privacy` | pass |

## Residual risks (what this plugin does not and cannot do)

1. **A real browser with a human pace is not detected.**  It solves the gate once per identity, the action PoW per request (cost: CPU), and trips no signal.  Everything here raises the *price*; nothing proves humanity.
2. **Identity is cheap to multiply.**  Every new cookie is one solve (a fraction of a second at tier 0, a few seconds at tier 3); network and TLS binding stop *sharing and stealing*, not a fleet that solves for itself.
3. **TLS binding needs a trusted source** (Cloudflare bot-protection headers or a server module); without one the plugin falls back to the network prefix and a stricter per-cookie limit.
4. **Code that runs before `init` priority 0** (`plugins_loaded` handlers, must-use plugins) is outside the `init` stage; pages are gated at `parse_request`.  Page caches that serve HTML before WordPress loads bypass the gate entirely.
5. **Only requests that load WordPress are gated.**  A PHP file that does not (a stray script, a legacy endpoint, an uploaded shell) is not seen by the plugin; for server-wide coverage use the pow-shield-php `auto_prepend_file` gate.  The same goes for static files (served by the web server) and for page caches that answer before PHP runs.
6. **Crawlers, monitors and webhooks cannot solve puzzles.**  Exempt paths explicitly, bypass verified crawlers at the CDN.  There is no User-Agent allow-list by design.
7. **XML-RPC and REST logins** (application passwords, `system.multicall`) cannot carry action work; XML-RPC is off by default.  Multisite sign-up (`wp-signup.php`) and third-party account forms are not covered unless added with `pow_shield_action_forms`.
8. **Visitors without JavaScript** cannot pass the gate, log in, register, comment or search in `enforce`.
9. **The shared-NAT price:** counting every comment/registration/reset attempt can add up to +5 bits for a busy address (`AB_ACTION_BITS_MAX` lowers the ceiling).
10. **The Cloudflare IP list is a snapshot** (`includes/cloudflare-ranges.txt`); a stale list only means forwarded headers are ignored (treated as a normal client), never a bypass.
11. **Application-password credentials are evaluated before the gate decides** (WordPress must know who is logged in to skip the gate), only for REST requests that carry an `Authorization: Basic` header and only on sites that have at least one application password.  The response is the same (`403 pow-required`) for right and wrong credentials, but the *time* is not (a hash check for users that have application passwords): an anonymous client can learn that a username has application passwords.  Public REST user lists reveal more.
12. **Apache was not run.**  nginx + php-cgi (FastCGI, the protocol php-fpm speaks) in front of the same WordPress is tested for real (`NginxWpTest`, 7 tests: headers and the status line through FastCGI, `//` and `%2e%2e` URIs as nginx delivers them, `ngx_http_realip_module`, decoys through `try_files`, the dotfile deny rule answering first, the `Link` beacon, `.htaccess` being ignored).  The gate is plain PHP inside WordPress and nothing in it is Apache-specific, but a real Apache (`mod_php` / PHP-FPM, `.htaccess` rewrites, `mod_remoteip`) has not been exercised here.  Nothing was run against a production host: all tests use loopback only.
13. **Browsers:** the real-browser tests use Chromium (Chrome).  Firefox / LibreWolf / Safari were not run here; the solver is plain JavaScript in a same-origin Web Worker with a main-thread fallback and no WebCrypto, and nothing depends on canvas, fonts or extensions, but that is reasoning, not a measurement.
14. Cookie-signing keys are symmetric (HMAC-SHA-256, HKDF sub-keys).  There is no post-quantum signature code; TLS (X25519MLKEM768) is the web server's business (see the core library's `docs/post-quantum-tls.md`).


