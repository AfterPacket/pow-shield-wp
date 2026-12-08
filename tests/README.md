# Tests

Plain PHP CLI, no Composer.  The integration suite builds a **real WordPress** for every scenario: WordPress core (a shared copy), a database cloned from a once-installed template, the plugin from this repository, served by
`php -S 127.0.0.1:<port>`.  Everything is loopback only: `tests/lib/Loopback.php` refuses any other host, and the test site has `WP_HTTP_BLOCK_EXTERNAL` on (WordPress cannot reach the internet).

```bash
export AB_TEST_WP_DIR=/path/to/wordpress               # extracted wordpress.org/latest.zip
export AB_TEST_DB_HOST=127.0.0.1 AB_TEST_DB_PORT=3306 AB_TEST_DB_USER=root AB_TEST_DB_PASS=    # a MariaDB/MySQL on loopback
php tests/run.php                                       # everything
php tests/run.php --suite=unit                          # no WordPress needed
php tests/run.php --suite=integration --filter=F7
```

nginx: set `AB_TEST_NGINX=/path/to/nginx` (and keep `php-cgi` next to `php`) to run `NginxWpTest`: the same WordPress behind nginx + php-cgi (FastCGI) instead of PHP's built-in server.  Without them those tests **skip**.

Requirements: PHP 8.0+ with `mysqli` (and `curl`, `mbstring`, `openssl` for WordPress), optionally `node` (runs the real `assets/js/solver.js`).  Missing pieces make the affected tests **skip**.
MariaDB on a throw-away data directory works well: `mariadb-install-db --datadir=...; mariadbd --datadir=... --port=33061 --bind-address=127.0.0.1`.

| Area | Tests |
|------|-------|
| (a) forged cookie rejected | `GateWpTest :: (a)` |
| (b) token replay rejected | `GateWpTest :: (b)`, `SettingsStoreTest :: DB store atomicity ACROSS PROCESSES` |
| (c) other IP prefix re-challenged | `GateWpTest :: (c)` |
| (c)/(d) other network / other TLS fingerprint re-challenged | `GateWpTest :: (c)`, `IdentityWpTest :: (d)`, `rebinding`, `JA3 fallback`, `untrusted fingerprint sources` |
| trusted proxies, UA binding under `wp_magic_quotes`, Cloudflare helper | `IdentityWpTest :: trusted proxies`, `W11`, `Cloudflare` |
| per-request PoW: login / register / reset / comment (form + REST) / search (form, URL, REST) | `ActionWpTest` |
| the gate runs before the main query (W12) | `GateWpTest :: W12` |
| (g) honeypot, (h) beacon, velocity, 404 ratio, User-Agents, revocation, no lock-out of humans, log privacy | `DetectWpTest` (15) |
| a real browser: challenge at 18 bits in a Web Worker, nonce CSP, Link-preload beacon, search interstitial, login with `action.js` | `BrowserWpTest` (2) |
| nginx + FastCGI: headers, status line, F7 URIs, realip, action PoW, decoys, beacon, log directory | `NginxWpTest` (7) |
| (e) exemption bypass attempts stay gated | `GateWpTest :: F7 …` (3), exclusions test |
| (i) human flow within the target time | `GateWpTest :: (i)` |
| (j) solve time per tier | `JsSolverTest :: (j)` |
| settings, secrets, migration, store, uninstall | `SettingsStoreTest`, `AdminTest` |
