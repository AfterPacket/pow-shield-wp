# Configuration reference

> PoW Shield for WordPress 3.0.0-main.  Every library setting is an `AB_*` name.

Where a value comes from (first match wins): the process environment / `$_SERVER` → a PHP constant of the same name in `wp-config.php` (the settings field is then **locked**) → *Settings → PoW Shield* (one option, `pow_shield_settings`;
only values that differ from the default are stored) → computed WordPress defaults (asset URLs, cookie domain, log directory, secure-cookie flag, CSP origins) → the library default.

Plugin-level: `POW_SHIELD_SECRET`, `POW_SHIELD_SECRET_PREV` (constants), *Enable PoW Shield* (`enabled`).  The full list below is generated from `Pow_Shield_Settings::schema()`; the settings page shows the same labels and help texts.

| Section | Setting | Default | Meaning |
|---------|---------|---------|---------|
| General | `AB_WP_MODE_PAGES` / `_LOGIN` / `_POST` / `_REST` / `_AJAX` / `_XMLRPC` / `_ADMIN` | enforce | per-class `off|monitor|enforce` (upgraded 1.x sites start `POST`, `REST`, `AJAX`, `XMLRPC`, `ADMIN` in monitor) |
| General | `AB_WP_ALLOW_XMLRPC` | 0 | exempt exactly `/xmlrpc.php` (opt-in) |
| General | `AB_WP_EXEMPT_FEEDS` | 1 | feeds are exempt (decided by `is_feed()`) |
| General | `AB_EXCLUDE_PATHS` | none | whole-segment path prefixes on the canonical path; `/` refused; query string never inspected |
| Difficulty | `AB_COOKIE_TTL` | 21600 | pass lifetime (300-86400 s) |
| Difficulty | `AB_BITS_T0..T3` | 18 20 22 24 | leading zero bits per tier (14-24, hard cap 24) |
| Difficulty | `AB_BITS_MOBILE` / `AB_BITS_PRIVACY` | 18 / 16 | caps for mobile / LibreWolf UAs, tier 0-1 only |
| Difficulty | `AB_CID_RATE` / `AB_VERIFY_RATE` | 240 / 20 | requests per minute per pass cookie / verification attempts per minute per IP |
| Logging | `AB_LOG_LEVEL`, `AB_LOG_RETENTION_DAYS`, `AB_SHOW_VERSION`, `AB_STORE` | decisions, 7, 1, auto | decision log level, retention, version on the challenge page, state store (`auto|cache|apcu|db`) |

Computed (no UI; override with constants): `AB_VERIFY_URL` (`admin-ajax.php?action=pow_shield_verify`), `AB_SOLVER_URL`, `AB_MEME_SRC`, `AB_FOOTER_GIF` (plugin assets), `AB_BEACON_URL`, `AB_COOKIE_DOMAIN`
(`.example.com` for the site's own host or its `www.` variant, else host-only), `AB_COOKIE_SECURE` (https detection incl. `X-Forwarded-Proto` / `CF-Visitor`), `AB_CSP_ORIGINS` (the home URL's origin), `AB_LOG_DIR`
(`wp-content/pow-shield-logs-<hash>`).

### Identity binding and trusted proxies

| Setting | Default | Meaning |
|---------|---------|---------|
| `AB_BIND_IP` | enforce | network-prefix binding (`off|monitor|enforce`); mismatch = one tier higher |
| `AB_BIND_V4_BITS` / `AB_BIND_V6_BITS` | 24 / 56 | prefix lengths |
| `AB_TLS_BIND` | monitor | TLS-fingerprint binding (JA4 stable segments, JA3 soft) |
| `AB_TLS_FP_HEADER_JA4` / `_JA3` | `CF-JA4` / `CF-JA3-Hash` | header names that carry the fingerprint (Cloudflare) |
| `AB_FP_TRUST` | proxy-list | `proxy-list` (only from trusted proxies), `always` (your server strips inbound copies and the origin is reachable only through the proxy), `never` |
| `AB_TLS_JA3_ENFORCE` | 0 | treat JA3 mismatches as hard |
| `AB_TRUSTED_PROXIES` | none | CIDR list; forwarded client-IP headers are believed **only** from these peers (Cloudflare button in the settings) |
| `AB_REALIP_HEADER` | none | e.g. `CF-Connecting-IP`; ignored unless the peer is trusted |
| `AB_MAX_REBINDS` | 4 | rebinds before the cookie id is revoked |
| `AB_STRICT_RATE_PCT` | 50 | per-cookie limit (percent) when a bound fingerprint cannot be checked |

### Sensitive actions

| Setting | Default | Meaning |
|---------|---------|---------|
| `AB_ACTION_MODE_LOGIN` / `_REGISTER` / `_RESET` / `_COMMENT` / `_SEARCH` | monitor | `off|monitor|enforce` per action (`AB_ACTION_MODE` sets all) |
| `AB_ACTION_BITS_BASE` (and `_<ACTION>`) | 18 | base difficulty; `AB_ACTION_BITS_MAX` (24) caps the escalation, `AB_BITS_MIN` is the floor |
| `AB_ACTION_TTL` | 120 | challenge lifetime (hard cap 120 s) |
| `AB_ACTION_FAIL_WINDOW` | 900 | seconds a counted attempt keeps the price raised |
| `AB_ACTION_LOCKOUT`, `AB_LOCKOUT_FAILS`, `AB_LOCKOUT_SECONDS` | off, 10, 300 | opt-in soft account lock-out (generic message) |
| `AB_ACTION_CHALLENGE_RATE` | 60 | challenges per minute per client address |
| `AB_WP_LOGIN_CONTEXT` | wp-login | `wp-login`: only the wp-login.php screen; `all`: every form post that reaches `wp_signon()` / `register_new_user()` / `retrieve_password()` (those forms must load action.js: filter `pow_shield_action_forms`) |

Behavioural detection settings are documented with their features (sections *Identity binding*, *Sensitive actions*, *Behavioural detection* of the settings page and of the core
library's `docs/CONFIG.md`).
