=== PoW Shield ===
Contributors: afterpacket
Tags: security, bot protection, proof of work, anti-bot, login protection
Requires at least: 5.9
Tested up to: 7.1
Requires PHP: 8.0
Stable tag: 3.0.0-main
License: GPLv3 or later
License URI: https://www.gnu.org/licenses/gpl-3.0.html

Proof-of-Work bot shield for WordPress. No CAPTCHA, no third-party services, no tracking.

== Description ==

PoW Shield makes automation pay for access instead of asking visitors to prove they are human. Every visitor's browser solves a small SHA-256 puzzle once; a signed cookie is then verified in PHP on every request. Sensitive actions (login, registration, password reset, comments, search) can require fresh work per request.

**What 3.0 changes (security rewrite completed):**

* Authoritative PHP verification of an HMAC-SHA-256 pass cookie (HKDF sub-keys, type/alg tags, no asymmetric crypto)
* Single-use challenge tokens bound to the visitor's network prefix and User-Agent; per-cookie rate limit and revocation
* Exemptions are decided on the canonical path, never by a substring of the URL. The 1.x bypasses are gone (`/?x=/wp-json/`, `interim-login`, blanket REST / admin-ajax / XML-RPC / POST exemptions). XML-RPC is opt-in.
* Atomic, bounded state (object cache, APCu or a dedicated table)
* A weak POW_SHIELD_SECRET in wp-config.php is ignored, never an outage
* Per-request proof-of-work for login, registration, password reset, comments and search: the work is verified before the password is checked, a user is created, a comment is stored or a search query runs (starts in monitor mode)
* Behavioural detection: honeypot decoy paths (also in robots.txt), a same-origin asset beacon, request velocity, 404 ratio, default-tool User-Agents; signals fold into one score and a cookie that reaches it is revoked (starts in monitor mode)
* Front-end pages are gated before WordPress runs its main query
* Behind Cloudflare: trusted-proxy handling so the real client address is used
* Privacy: the decision log stores only reason codes and daily-rotating hashed IPs

Honest limit: a proof-of-work gate raises the cost of automation, it cannot stop an agent that drives a real browser.

== Installation ==

1. Upload the `pow-shield` folder to `/wp-content/plugins/` and activate it.
2. Open **Settings > PoW Shield**. Upgrading from 1.x? The new coverage starts in monitor mode; review the log, then switch to enforce.
3. For production put a 256-bit secret in `wp-config.php`: `define( 'POW_SHIELD_SECRET', 'output of: openssl rand -base64 48' );`
4. Behind Cloudflare set the trusted proxies and the client-IP header in the settings.

== Frequently Asked Questions ==

= Will this break my RSS feed readers? =
No - feeds are exempt by default (decided by WordPress itself).

= Will logged-in users be challenged? =
No - logged-in users are never gated.

= Will search engines index my site? =
Not while every page is gated: crawlers cannot solve a puzzle. Bypass the gate for verified crawlers at your CDN (e.g. Cloudflare verified bots), or exempt specific paths with "Excluded paths". User-Agent allow-lists are not offered because they are trivially spoofed.

= Do I need to change my web server configuration? =
No. The plugin works at the PHP level on Apache and nginx.

= Can I exempt specific URLs? =
Yes - "Excluded paths": one path prefix per line (whole segments, canonical path, query string ignored).

== Changelog ==

= 3.0.0-main =
* Final audit fixes F1-F7 for the pow-shield-php v3.0.0-main core (honeypot rate limiting, remedies for empty UA, trusted-proxy fixes, bypass prevention, logging gaps).
* See CHANGELOG.md in the plugin directory for details.

= 2.0.0-dev =
* Security rewrite on the pow-shield-php v3 core: authoritative cookie verification, single-use tokens, network binding, bounded atomic state, path-based exemptions, opt-in XML-RPC.

= 1.0.3 =
* wp-login.php gated by default; failed logins feed the risk engine.

== Upgrade Notice ==

= 3.0.0-main =
Minor fixes from final audit of v3.0.0. See CHANGELOG.md and docs/SECURITY-FINDINGS.md.

= 2.0.0-dev =
Security rewrite. Visitors solve one new challenge (the cookie format changed). On upgraded sites the new coverage (POST, REST, admin-ajax, XML-RPC, wp-admin) starts in monitor mode: read the decision log, then switch to enforce. "Excluded paths" entries that were URL substrings are dropped and listed in the settings - re-add real path prefixes. See docs/MIGRATION.md.
