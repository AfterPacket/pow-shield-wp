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
| W11 `wp_magic_quotes` | Low | superglobals are slashed by WordPress | new | the gate builds its request from un-slashed copies | `GateWpTest` | **Fixed** |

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

Items 3-4 (per-request PoW, behavioural detection) are new defences; their notes and the residual risks are appended as they land.
