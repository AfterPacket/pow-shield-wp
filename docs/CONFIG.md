# Configuration reference

> PoW Shield for WordPress 2.0.0-dev.  Every library setting is an `AB_*` name.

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

Identity binding, sensitive actions and behavioural detection settings are documented with their features (sections *Identity binding*, *Sensitive actions*, *Behavioural detection* of the settings page and of the core
library's `docs/CONFIG.md`).
