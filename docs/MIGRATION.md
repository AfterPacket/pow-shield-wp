# Upgrading from PoW Shield 1.x to 2.0

> PoW Shield 3.0.0-main.

## What happens on the first request after the update

1. The plugin creates the state table, makes sure a **>= 256-bit secret** exists (a stronger one is generated if the stored one was weak), and converts the 1.x options (`pow_shield_options`) into the new settings.
2. **1.x passes (`v2.` cookies) are rejected once**: each visitor solves one new challenge (a fraction of a second at tier 0) and receives a `v3.` pass.
3. **New coverage starts in `monitor`** on upgraded sites: POST requests, the REST API, admin-ajax, XML-RPC and wp-admin are evaluated and logged (`"ev":"gate"`, `"mode":"monitor"`, `"dec":"challenge"`) but **not blocked**.
   The protection that already existed in 1.x (front-end pages, wp-login.php) stays enforced.  New installs enforce everything.
4. A notice in the admin explains this; *Settings → PoW Shield → Switch every gate class to enforce* flips all classes once you have reviewed the log.

## What changed that you must check

| 1.x | 2.0 | Action |
|-----|-----|--------|
| *Excluded paths* matched **any substring** of the URL (query string included) | whole-segment path **prefixes** on the canonical path; the query string is never inspected | entries that do not start with `/` are **dropped and listed** in the settings; re-add real prefixes (`/webhooks/stripe`) |
| REST, admin-ajax, XML-RPC, cron, every non-GET request were always skipped | gated; exact exceptions only (`wp-cron.php`, PoW Shield's own AJAX actions, logged-in users) | exempt machine clients with *Excluded paths* (`/wp-json/jetpack`), tick *Allow XML-RPC* for Jetpack / the mobile app |
| `?interim-login=1` skipped the login gate | no bypass | the re-auth iframe carries the visitor's pass cookie, so it works without a bypass |
| verify endpoint `/wp-json/pow-shield/v1/verify` | `admin-ajax.php?action=pow_shield_verify` | none (cached challenge pages from 1.x simply re-render) |
| REST clients with application passwords (HTTP Basic) were never gated (REST was exempt) | authenticated API requests are **not** gated; wrong credentials and anonymous calls are | none - they keep working; other machine clients (webhooks, uptime monitors) need *Excluded paths* |
| `POW_SHIELD_SECRET` of any length | must be >= 256 bits; weak values are **ignored** and flagged | `openssl rand -base64 48` |
| state in transients / APCu | object cache → APCu → `{prefix}pow_shield_state` | none; the table is created on activation/upgrade |
| cookie `Domain` taken from the Host header | `.example.com` only when the request host is the home host or its `www.` | none |
| real address = `REMOTE_ADDR` | trusted proxies + client-IP header | behind Cloudflare set *Trusted proxies* and `CF-Connecting-IP` |

## Rollback

* **Soft:** set the classes to `monitor` or untick *Enable PoW Shield* (the gate is off; settings and the table stay).
* **Back to 1.x:** deactivate, replace the plugin directory with 1.0.3, activate.  Options of 1.x are still in the database (`pow_shield_options`; 2.0 does not delete them while the plugin is installed).  v3 cookies are not understood by 1.x, so visitors solve once more.
* **Uninstall (delete the plugin from the Plugins screen)** removes the settings, the secret, the state table and the decision-log directory.

## Rollout checklist

1. Update, open the settings, read the notice.  2. Browse the site and use your forms; read the log for `"dec":"challenge"` entries under `monitor`.  3. Add exclusions / the XML-RPC opt-in where needed.
4. Switch to enforce.  5. Set the trusted proxies if you use Cloudflare.  6. Turn on identity binding and the per-action PoW in `monitor`, then `enforce` (Items 2-3).
