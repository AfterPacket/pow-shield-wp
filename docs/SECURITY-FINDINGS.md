# Security findings (audit of pow-shield-wp 1.0.3, branch `dev`)

> PoW Shield for WordPress 2.0.0-dev, core library pow-shield-php 3.0.0-dev.  Findings F1-F6 of the PHP project are in `pow-shield-php/docs/SECURITY-FINDINGS.md`; this file lists what applies
> to the plugin, **verified against the original code** (`main` @ `7d2d33d`) before fixing.

## Findings table

| ID | Severity | Where (original) | Verified? | Fix | Test | Status |
|----|----------|------------------|-----------|-----|------|--------|
| **F7** exemptions | High | `class-pow-core.php`: L187, L298 (`str_contains($uri, $path)` on the whole URI incl. query), L258/267/272/277-280 (login, cron, XML-RPC, REST by substring), L239 (`is_admin()` = admin-ajax), L288 (every non-GET), L170 (`interim-login`) | **Yes, reproduced** by running the original `should_skip()`: `/?x=/wp-json/`, `/?next=/xmlrpc.php`, `/?a=/wp-cron.php`, `/anything/wp-json/x`, `//wp-json/wp/v2/users`, every `POST` and `/xmlrpc.php` all returned *SKIPPED (no PoW)*; `maybe_challenge_login()` returned without a challenge for `?interim-login=1` | Exemptions are decided on the canonical path (decoded once, `//` collapsed, dot segments resolved, case-folded, whole segments; query string never inspected); REST, admin-ajax, XML-RPC, wp-admin and non-GET are gated (per-class modes); exact exceptions only (`wp-cron.php`, PoW Shield's own AJAX actions, logged-in users, opt-in `/xmlrpc.php`, operator prefixes); `interim-login` bypass removed; user exclusions migrated as prefixes | `GateWpTest :: F7 …` (3 tests, real WordPress) | **Fixed** |
| W1 edge address | High | `class-pow-tier.php::client_ip()` = `REMOTE_ADDR` | **Yes, reproduced:** behind Cloudflare `REMOTE_ADDR` is the edge; 3 failed verifications by ONE visitor gave *every* visitor behind that edge score 25 (tier 1); ONE successful solve set trust for the whole edge for 24 h (score 0) | Trusted-proxy handling (`AB_TRUSTED_PROXIES`, `AB_REALIP_HEADER`): the forwarded header is believed only from trusted peers; trust is keyed by pass-cookie id, never by address | core library tests (`Net`, `Risk`), `SettingsStoreTest` | **Fixed** (needs the proxy ranges to be configured: admin notice, docs) |
| W2 open redirect (PHP F8) | Medium | `class-pow-verify.php::safe_rel_url()` | **Yes:** `safe_rel_url('/\evil.example')` returned `/\evil.example` (browsers treat `\` as `/`) | `PowChallenge::safeRel()` | core `PathTest`, `GateWpTest` | **Fixed** |
| W3 UA-controlled difficulty (PHP F9) | Medium | `class-pow-challenge.php` `min($BITS, $BITS_MOBILE/PRIVACY)` at every tier | Yes (code) | discounts only at tier 0-1 | core `RiskTest` | **Fixed** |
| W4 no replay protection / binding (PHP F2) | High | challenge token `salt` never consumed; no IP binding; cookie = UA hash only, no id | Yes (code) | single-use `jti` consumed atomically; token and cookie bound to the network prefix; cookie id → per-cookie rate limit and revocation | `GateWpTest :: (b)`, `(c)`; `SettingsStoreTest :: DB store atomicity ACROSS PROCESSES` | **Fixed** |
| W5 state (PHP F5) | Medium | one transient per key (`pows_<md5>`), `state_bump()` = get-then-set | Yes (code): non-atomic; without an object cache every key is two `wp_options` rows and nothing bounds them under IP rotation | `Pow_Shield_Store` (object cache / APCu / table), single-statement atomics, TTL, GC, hard row cap | `SettingsStoreTest` | **Fixed** |
| W6 domain separation (PHP F4) | Medium | one secret signs tokens and cookies, no type tag | Yes (code) | HKDF sub-keys + `typ` | core `CryptoTest`, `GateWpTest :: (a)` | **Fixed** |
| W7 trust by IP (PHP F3, second half) | Medium | `mark_trusted($ip)`: -40 risk for 24 h | Yes (see W1) | trust keyed by cookie id, 1 h | core `RiskTest` | **Fixed** |
| W8 cookie domain from `Host` | Low | `class-pow-core.php::rest_verify()` derives `Domain` from `$_SERVER['HTTP_HOST']` | Yes (code) | domain only when the request host is the site's home host or its `www.` variant | `SettingsStoreTest`, `GateWpTest :: (i)` | **Fixed** |
| W9 verify endpoint unthrottled | Low | REST `permission_callback => __return_true`, no per-IP limit | Yes (code) | `AB_VERIFY_RATE` per IP | core `EmbedderTest` | **Fixed** |
| W10 reflected XSS in the challenge page (PHP F11) | - | `json_encode($target, JSON_UNESCAPED_SLASHES)` | **Not exploitable through a browser**: `$target` comes from the raw `REQUEST_URI`, so `<`/`>` stay percent-encoded (`%3C`); the PHP project's variant came from decoded query parameters | hardened anyway: `JSON_HEX_*` + nonce CSP | core `RiskTest :: F11` | **Hardened** |
| W11 `wp_magic_quotes` | Low | superglobals are slashed by WordPress (after the plugins are loaded, before `setup_theme`) | **Yes, test:** a User-Agent with `'`, `"` or `\` is slashed when plugins see it; mutation-checked (without `wp_unslash` the bound UA hash is wrong) | the gate un-slashes only when the quotes have been applied (canary in `$_SERVER`), so a `plugins_loaded` handler (the beacon) is not double-unslashed | `IdentityWpTest :: W11` | **Fixed** |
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

**Limits (honest).**
* An agent that drives a real browser pays the price like anybody else.  The goal is cost per guess / probe / sign-up, not impossibility; the ladder is capped at 24 bits, so a determined attacker with CPU keeps going.
* XML-RPC and REST *logins* (application passwords, `system.multicall`) cannot carry the work: keep XML-RPC off (default).  Multisite sign-up (`wp-signup.php`) and third-party forms are not covered unless added with the `pow_shield_action_forms` filter.
* Code that runs before `init` priority 0 (`plugins_loaded` handlers, must-use plugins) is not gated by the `init` stage; front-end pages are gated at `parse_request`.
* Counting every comment / registration / reset attempt means a *busy* network address (an office behind one NAT) can see up to +5 bits after about ten attempts per 15 minutes.  `AB_ACTION_BITS_MAX` lowers the ceiling.
* Visitors without JavaScript cannot use the protected forms in `enforce`.

Item 4 (behavioural detection) is a new defence; its notes and the residual risks are appended as it lands.
