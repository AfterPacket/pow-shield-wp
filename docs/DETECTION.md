# Behavioural detection and revocation (PoW Shield for WordPress 3.0.0-main)

The algorithms are the core library's (`includes/lib/Detect.php`, `Revoke.php`, `Risk.php`; reference: pow-shield-php `docs/DETECTION.md`).  This page lists what is different or specific on WordPress.

## Where the signals run

| Signal | Hook | Notes |
|--------|------|-------|
| honeypot decoy, IP block, empty User-Agent | the gate: `init` (non-page requests) and `parse_request` (pages) - **before** the cookie check, so cookie-less scanners are caught too | `PowHoneypot::isDecoy()` never treats a real file as a decoy; logged-in users are never gated |
| velocity, beacon ratio, 404 ratio, User-Agent class | the gate, for every request of a **verified pass** (`PowDetect::assess`) | only PHP-handled requests are seen; static assets are served by the web server |
| beacon credit | `plugins_loaded` (priority 1), before WordPress does anything else: `/?pow_shield_beacon=TOKEN` | the token proves nothing about the visitor; the pass cookie that comes with the image request gets the credit |
| 404 ratio bookkeeping | a shutdown function registered when the request is let through | WordPress's `status_header(404)` sends a status line; `http_response_code()` reports it |
| robots.txt decoy | `robots_txt` filter (`Pow_Shield_Detect`) | lines are added to WordPress's own `User-agent: *` group; not when the site discourages crawlers (`blog_public=0`) |
| hidden honeypot link | output buffer started by the gate for verified navigations (`AB_HONEYPOT_INJECT=1`) | not for logged-in users, XHR / REST, or the challenge page; **page caches may store the injected link** and serve it to everybody (still invisible and unreachable) |

## Settings (all `off | monitor | enforce`, default `monitor`)

| Setting | Default | Meaning |
|---------|---------|---------|
| `AB_HONEYPOT_MODE`, `AB_HONEYPOT_PATHS`, `AB_HONEYPOT_BLOCK_IP`, `AB_HONEYPOT_BLOCK_TTL`, `AB_HONEYPOT_INJECT`, `AB_HONEYPOT_LINK` | monitor, `/.env,/.env.local,/.env.production,/.env.bak,/.git,/.aws,/.ssh,/backup.sql,/dump.sql,/internal-backup`, on, 3600, off, `/internal-backup/` | decoys must **not** exist on the site |
| `AB_BEACON_MODE`, `AB_BEACON_MIN_LOADS`, `AB_BEACON_POINTS` / `AB_BEACON_LOW_POINTS` | monitor, 8, 30 / 15 | |
| `AB_VELOCITY_MODE`, `AB_VELOCITY_MAX`, `AB_VELOCITY_WINDOW`, `AB_VELOCITY_POINTS` | monitor, 30, 10 s, 25 | **gated** requests only, i.e. pages, form posts, REST and AJAX calls of a pass holder |
| `AB_RATIO404_MODE`, `AB_RATIO404_MIN`, `AB_RATIO404_PCT`, `AB_RATIO404_POINTS` | monitor, 15, 50, 35 | |
| `AB_UA_MODE`, `AB_UA_TOOLS`, `AB_UA_HEADLESS`, `AB_UA_TOOL_POINTS`, `AB_UA_HEADLESS_POINTS`, `AB_UA_EMPTY_POINTS` | monitor, (list), (list), 30, 20, 40 | only an **empty** User-Agent is ever refused (enforce) |
| `AB_REVOKE_SCORE`, `AB_REVOKE_ACTION` (`tier3|block`), `AB_REVOKE_TTL`, `AB_DETECT_WINDOW` | 80, tier3, 21600, 1800 | a pass is revoked when its **enforced** points reach the score |

## Rollout

1. Leave everything in `monitor` for a week.  Read the decision log: `"ev":"monitor"` lines show which signal fired, `"why":"would-revoke"` shows when the combined points would have crossed the threshold.  Reason codes only; ids are daily-rotating hashes.
2. Enforce the signals with **no false positives in your log** first: usually the honeypot and the User-Agent signal.  Keep the beacon in monitor if pages are cached per URL by a CDN.
3. Busy sites with many AJAX calls per page view: raise `AB_VELOCITY_MAX` before enforcing velocity (every gated AJAX/REST call of an anonymous visitor counts).
4. Revocation costs a visitor one harder solve.  The honeypot block (address, `AB_HONEYPOT_BLOCK_TTL`) is the only ban; it is triggered only by a request for a path that does not exist on your site.

## Limits

* Nothing here detects an agent that behaves like a human: browser User-Agent, human pace, loads the beacon, never touches a decoy.  It pays the PoW price like anybody else - the signals are for the scanners and scrapers that do not.
* The beacon needs browsers that honour `Link: rel=preload` headers (current Chrome, Edge, Safari, Firefox do); an extension that blocks it makes that visitor look like a zero-beacon client, which is why it starts in monitor and revokes only through the combined score.
* Decoys only fire if the request reaches WordPress.  A web-server rule that denies dotfiles or `*.sql` answers first.
