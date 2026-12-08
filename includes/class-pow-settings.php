<?php
declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Settings, secrets and the bridge to the pow-shield core library.
 *
 * Every library setting is an `AB_*` name (docs/CONFIG.md in pow-shield-php).  In WordPress they come from, in this order:
 *   1. the process environment / $_SERVER                       (PowConfig, first)
 *   2. a PHP constant of the same name in wp-config.php          e.g.  define('AB_BITS_T0', 18);   (locks the field in the UI)
 *   3. the settings page, stored in ONE option `pow_shield_settings` as { "AB_BITS_T0": "18", ... }
 *   4. computed WordPress defaults (asset URLs, cookie domain, log directory, ...)
 *   5. the library default
 * Only values that differ from the schema default are stored, so library defaults keep applying.
 */
final class Pow_Shield_Settings
{
    public const OPTION = 'pow_shield_settings';
    public const LEGACY_OPTION = 'pow_shield_options';
    public const SECRET_OPTION = 'pow_shield_secret';
    public const SECRET_PREV_OPTION = 'pow_shield_secret_prev';
    public const DB_VERSION_OPTION = 'pow_shield_db_version';
    public const DB_VERSION = '2';

    /** @var array<string,string>|null */
    private static ?array $saved = null;
    private static string $gateMode = 'enforce';
    private static bool $booted = false;

    /* ------------------------------------------------------------------ schema */

    /**
     * name => [section, type, default, label, help, extra]
     * type: bool | int | mode | select | text | list ; extra: [min,max] for int, options for select
     *
     * @return array<string,array{0:string,1:string,2:string,3:string,4:string,5?:array}>
     */
    public static function schema(): array
    {
        static $s = null;
        if ($s !== null) {
            return $s;
        }
        $m = ['off', 'monitor', 'enforce'];
        $s = [
            // ---- General ----
            'AB_WP_MODE_PAGES'   => ['general', 'mode', 'enforce', 'Front-end pages (GET/HEAD)', 'Pages, 404s, search and archive requests from visitors without a pass cookie get the challenge.  off = not gated, monitor = log only.'],
            'AB_WP_MODE_LOGIN'   => ['general', 'mode', 'enforce', 'wp-login.php', 'The login/registration/password-reset screen (GET and POST).  Visitors without a pass cookie never reach WordPress\'s credential check.'],
            'AB_WP_MODE_POST'    => ['general', 'mode', 'enforce', 'POST/PUT/DELETE to other URLs', 'Form posts, comment posts, plugin endpoints.  The old plugin let every non-GET request through.'],
            'AB_WP_MODE_REST'    => ['general', 'mode', 'enforce', 'REST API', 'Anonymous REST requests (user enumeration, scraping, brute force) need a pass cookie.  Logged-in users are never gated.  Exempt machine clients with "Excluded paths".'],
            'AB_WP_MODE_AJAX'    => ['general', 'mode', 'enforce', 'admin-ajax.php / admin-post.php', 'Public AJAX handlers (wp_ajax_nopriv_*).  PoW Shield\'s own actions are always reachable.'],
            'AB_WP_MODE_XMLRPC'  => ['general', 'mode', 'enforce', 'xmlrpc.php', 'Gated like everything else unless you tick "Allow XML-RPC" below (opt-in).'],
            'AB_WP_MODE_ADMIN'   => ['general', 'mode', 'enforce', 'wp-admin/ pages', 'Anonymous visits to wp-admin (they would be redirected to the login anyway).'],
            'AB_WP_ALLOW_XMLRPC' => ['general', 'bool', '0', 'Allow XML-RPC (opt-in)', 'Exempts exactly /xmlrpc.php from the gate (Jetpack, the WordPress mobile app, pingbacks).  Off by default: xmlrpc.php system.multicall is a classic password brute-force path.'],
            'AB_WP_EXEMPT_FEEDS' => ['general', 'bool', '1', 'Exempt RSS/Atom feeds', 'Feed readers cannot solve a challenge.  Decided by WordPress itself (is_feed()), not by the URL text.  Untick to gate feeds too (they expose your posts and comments to scrapers).'],
            'AB_EXCLUDE_PATHS'   => ['general', 'list', '', 'Excluded paths', 'One path PREFIX per line (e.g. /wp-json/jetpack, /webhooks/stripe).  Matched on whole path segments of the canonical path (decoded once, // collapsed, dot segments resolved, case-folded); the query string is never inspected.  "/" is refused.'],
            // ---- Pass cookie and difficulty ----
            'AB_COOKIE_TTL'      => ['difficulty', 'int', '21600', 'Pass cookie lifetime (seconds)', '300 - 86400.  Keep it at most as long as your secret rotation interval.', [300, 86400]],
            'AB_BITS_T0'         => ['difficulty', 'int', '18', 'Difficulty, tier 0 (normal)', 'Leading zero bits; every bit doubles the work.', [14, 24]],
            'AB_BITS_T1'         => ['difficulty', 'int', '20', 'Difficulty, tier 1', '', [14, 24]],
            'AB_BITS_T2'         => ['difficulty', 'int', '22', 'Difficulty, tier 2', '', [14, 24]],
            'AB_BITS_T3'         => ['difficulty', 'int', '24', 'Difficulty, tier 3 (revoked / hostile)', 'Hard cap 24.', [14, 24]],
            'AB_BITS_MOBILE'     => ['difficulty', 'int', '18', 'Cap for mobile User-Agents (tier 0-1 only)', 'Not applied at tier 2/3: the User-Agent is attacker controlled.', [14, 24]],
            'AB_BITS_PRIVACY'    => ['difficulty', 'int', '16', 'Cap for privacy browsers (LibreWolf; tier 0-1 only)', '', [14, 24]],
            'AB_CID_RATE'        => ['difficulty', 'int', '240', 'Requests per minute per pass cookie', 'Above this the client receives 429.', [5, 100000]],
            'AB_VERIFY_RATE'     => ['difficulty', 'int', '20', 'Verification attempts per minute per IP', '', [3, 100000]],
            // ---- Identity binding ----
            'AB_BIND_IP'         => ['identity', 'mode', 'enforce', 'Bind the pass to the network prefix', 'A mismatch re-challenges one tier higher (never a ban).'],
            'AB_BIND_V4_BITS'    => ['identity', 'int', '24', 'IPv4 prefix length', '', [8, 32]],
            'AB_BIND_V6_BITS'    => ['identity', 'int', '56', 'IPv6 prefix length', '', [16, 128]],
            'AB_TLS_BIND'        => ['identity', 'mode', 'monitor', 'Bind the pass to the TLS fingerprint (JA4 / JA3)', 'Needs a TRUSTED fingerprint source: Cloudflare "Add bot protection headers" (cf-ja4, cf-ja3-hash) or a server module.  No fingerprint = IP binding + stricter limit, never a failure.'],
            'AB_TLS_FP_HEADER_JA4' => ['identity', 'text', 'CF-JA4', 'JA4 header', ''],
            'AB_TLS_FP_HEADER_JA3' => ['identity', 'text', 'CF-JA3-Hash', 'JA3 header', ''],
            'AB_FP_TRUST'        => ['identity', 'select', 'proxy-list', 'Believe fingerprint headers when', 'proxy-list: only from the trusted proxies below.  always: your web server strips inbound copies and the origin is only reachable through the proxy.  never.', ['proxy-list', 'always', 'never']],
            'AB_TLS_JA3_ENFORCE' => ['identity', 'bool', '0', 'Enforce JA3 mismatches', 'JA3 is unstable (Chrome randomises the extension order); off = soft (logged + stricter limit).'],
            'AB_TRUSTED_PROXIES' => ['identity', 'list', '', 'Trusted proxies (CIDR, one per line)', 'Cloudflare ranges, load balancers.  Forwarded client-IP headers are honoured ONLY from these peers.  Not needed when your server already restores the client address (Apache mod_remoteip / nginx realip).'],
            'AB_REALIP_HEADER'   => ['identity', 'text', '', 'Client-IP header from trusted proxies', 'e.g. CF-Connecting-IP or X-Forwarded-For.'],
            'AB_MAX_REBINDS'     => ['identity', 'int', '4', 'Rebinds before a cookie is revoked', 'A cookie jar shared between workers shows up as repeated rebinds.', [1, 100]],
            // ---- Sensitive actions ----
            'AB_ACTION_MODE_LOGIN'    => ['actions', 'mode', 'monitor', 'Login: fresh PoW per attempt', 'monitor = evaluate and log, never reject.'],
            'AB_ACTION_MODE_REGISTER' => ['actions', 'mode', 'monitor', 'Registration', ''],
            'AB_ACTION_MODE_RESET'    => ['actions', 'mode', 'monitor', 'Password reset', ''],
            'AB_ACTION_MODE_COMMENT'  => ['actions', 'mode', 'monitor', 'Comments', ''],
            'AB_ACTION_MODE_SEARCH'   => ['actions', 'mode', 'monitor', 'Search', 'First result page only (pagination links carry no token).'],
            'AB_ACTION_BITS_BASE'     => ['actions', 'int', '18', 'Base difficulty of an action', 'Rises with failures per address, per hashed account and globally (cap below).', [4, 24]],
            'AB_ACTION_BITS_MAX'      => ['actions', 'int', '24', 'Maximum difficulty of an action', 'Hard cap 24.', [4, 24]],
            'AB_ACTION_LOCKOUT'       => ['actions', 'bool', '0', 'Soft lock-out (opt-in)', 'Escalation is the default.  Tick to also pause an account for a while after repeated failures.'],
            'AB_LOCKOUT_FAILS'        => ['actions', 'int', '10', 'Lock-out after failures', '', [3, 1000]],
            'AB_LOCKOUT_SECONDS'      => ['actions', 'int', '300', 'Lock-out seconds', '', [30, 86400]],
            'AB_WP_LOGIN_CONTEXT'     => ['actions', 'select', 'wp-login', 'Login, registration and reset PoW apply to', 'wp-login: only the wp-login.php screen (WooCommerce and other front-end account forms are untouched).  all: every form post that reaches wp_signon() / register_new_user() / retrieve_password() - those forms must load action.js (filter pow_shield_action_forms, see the README).  XML-RPC and REST logins can never carry the work and are not covered either way.', ['wp-login', 'all']],
            // ---- Detection ----
            'AB_HONEYPOT_MODE'   => ['detection', 'mode', 'monitor', 'Honeypot decoy paths', 'A request for a path that does not exist on your site (/.env, /.git, /backup.sql ...) revokes the pass cookie and blocks the address.'],
            'AB_HONEYPOT_PATHS'  => ['detection', 'list', '/.env,/.env.local,/.env.production,/.env.bak,/.git,/.aws,/.ssh,/backup.sql,/dump.sql,/internal-backup', 'Decoy paths', 'They must NOT exist.  Your web server must send them to WordPress (see the README for the nginx/Apache rules).'],
            'AB_HONEYPOT_BLOCK_IP' => ['detection', 'bool', '1', 'Also block the address after a hit', ''],
            'AB_HONEYPOT_BLOCK_TTL' => ['detection', 'int', '3600', 'Block duration (seconds)', '', [60, 604800]],
            'AB_HONEYPOT_INJECT' => ['detection', 'bool', '0', 'Insert the hidden honeypot link into pages', 'Off-screen, aria-hidden, tabindex=-1: humans and screen readers never reach it.'],
            'AB_BEACON_MODE'     => ['detection', 'mode', 'monitor', 'Asset-ratio beacon', 'Many page loads with zero beacon loads add risk.  Do not enforce for pages a CDN caches per URL.'],
            'AB_BEACON_MIN_LOADS' => ['detection', 'int', '8', 'Page loads before judging', '', [2, 1000]],
            'AB_VELOCITY_MODE'   => ['detection', 'mode', 'monitor', 'Request velocity', ''],
            'AB_VELOCITY_MAX'    => ['detection', 'int', '30', 'Max requests per window', '', [3, 100000]],
            'AB_RATIO404_MODE'   => ['detection', 'mode', 'monitor', '404 ratio', 'Clients that mostly request things that do not exist.'],
            'AB_UA_MODE'         => ['detection', 'mode', 'monitor', 'Default-tool User-Agents', 'python-requests, Go-http-client, curl, nuclei, sqlmap ... are SCORED (harder challenge), never blocked; only an EMPTY User-Agent is refused in enforce mode.'],
            'AB_REVOKE_SCORE'    => ['detection', 'int', '80', 'Revoke at this score', 'Enforced signal points at which the pass cookie is revoked.', [10, 100]],
            'AB_REVOKE_ACTION'   => ['detection', 'select', 'tier3', 'Revocation answer', 'tier3: forced to the hardest challenge.  block: HTTP 403.', ['tier3', 'block']],
            'AB_REVOKE_TTL'      => ['detection', 'int', '21600', 'Revocation lasts (seconds)', '', [60, 604800]],
            // ---- Logging and display ----
            'AB_LOG_LEVEL'       => ['logging', 'select', 'decisions', 'Decision log', 'JSON Lines with reason codes and daily-rotating hashed IPs; never raw IPs, User-Agents, cookies, query strings or usernames.', ['off', 'decisions', 'all']],
            'AB_LOG_RETENTION_DAYS' => ['logging', 'int', '7', 'Log retention (days)', '', [1, 365]],
            'AB_SHOW_VERSION'    => ['logging', 'bool', '1', 'Show the version on the challenge page', ''],
            'AB_STORE'           => ['logging', 'select', 'auto', 'State store', 'auto: persistent object cache, else APCu, else a database table.', ['auto', 'cache', 'apcu', 'db']],
        ];
        unset($m);
        return $s;
    }

    /** @return array<string,string> section => title */
    public static function sections(): array
    {
        return [
            'general'    => 'General: what is gated',
            'difficulty' => 'Pass cookie and difficulty',
            'identity'   => 'Identity binding and trusted proxies',
            'actions'    => 'Sensitive actions (per-request PoW)',
            'detection'  => 'Behavioural detection and revocation',
            'logging'    => 'Logging, store and display',
        ];
    }

    /* ------------------------------------------------------------------ storage */

    /** @return array<string,string> */
    public static function saved(): array
    {
        if (self::$saved === null) {
            $v = get_option(self::OPTION, []);
            self::$saved = [];
            foreach ((array)$v as $k => $val) {
                if (is_string($k) && (is_string($val) || is_int($val))) {
                    self::$saved[$k] = (string)$val;
                }
            }
        }
        return self::$saved;
    }

    public static function flush(): void
    {
        self::$saved = null;
    }

    public static function enabled(): bool
    {
        $s = self::saved();
        return ($s['enabled'] ?? '1') !== '0';
    }

    /** Effective value for the UI: constant > saved > schema default. */
    public static function effective(string $name): string
    {
        $def = self::schema()[$name] ?? null;
        if (defined($name)) {
            return self::constString($name);
        }
        $s = self::saved();
        return $s[$name] ?? ($def[2] ?? '');
    }

    public static function locked(string $name): bool
    {
        return defined($name);
    }

    private static function constString(string $name): string
    {
        $v = constant($name);
        if (is_bool($v)) {
            return $v ? '1' : '0';
        }
        if (is_array($v)) {
            return implode(',', array_map('strval', $v));
        }
        return (string)$v;
    }

    /** Per-class gate mode.  Classes: pages login post rest ajax xmlrpc admin. */
    public static function class_mode(string $class): string
    {
        $name = 'AB_WP_MODE_' . strtoupper($class);
        $v = self::effective($name);
        return in_array($v, ['off', 'monitor', 'enforce'], true) ? $v : 'enforce';
    }

    public static function set_gate_mode(string $mode): void
    {
        self::$gateMode = in_array($mode, ['off', 'monitor', 'enforce'], true) ? $mode : 'enforce';
    }

    /* ------------------------------------------------------------------ the PowConfig resolver */

    public static function resolver(string $name): ?string
    {
        switch ($name) {
            case 'AB_POW_SECRET':
                return self::secret();
            case 'AB_POW_SECRET_PREV':
                return self::secret_prev();
            case 'AB_GATE_MODE':
                return self::$gateMode;
        }
        if (strncmp($name, 'AB_', 3) !== 0) {
            return null;
        }
        if (defined($name)) {
            return self::constString($name);
        }
        $s = self::saved();
        if (isset($s[$name]) && $s[$name] !== '') {
            return $s[$name];
        }
        return self::computed($name);
    }

    /** WordPress-specific defaults for settings that have no UI. */
    private static function computed(string $name): ?string
    {
        switch ($name) {
            case 'AB_VERIFY_URL':
                return self::rel(admin_url('admin-ajax.php')) . '?action=pow_shield_verify';
            case 'AB_SOLVER_URL':
                return self::rel(plugins_url('assets/js/solver.js', POW_SHIELD_FILE));
            case 'AB_MEME_SRC':
                return self::rel(plugins_url('assets/img/clank.jpg', POW_SHIELD_FILE));
            case 'AB_FOOTER_GIF':
                return self::rel(plugins_url('assets/img/ahah.gif', POW_SHIELD_FILE));
            case 'AB_BEACON_URL':
                return self::site_path() . '?pow_shield_beacon={token}';
            case 'AB_COOKIE_DOMAIN':
                return self::cookie_domain();
            case 'AB_COOKIE_SECURE':
                return self::request_is_https() ? '1' : '0';
            case 'AB_CSP_ORIGINS':
                return self::csp_origins();
            case 'AB_LOG_DIR':
                return self::log_dir();
            case 'AB_ACTIONS':
                return 'login,register,reset,search,comment';
        }
        return null;
    }

    /** "/wp-content/plugins/x" for "https://host/wp-content/plugins/x": same-origin even if the host name differs (www / non-www). */
    public static function rel(string $url): string
    {
        $p = wp_parse_url($url);
        if (!is_array($p) || !isset($p['path'])) {
            return $url;
        }
        return $p['path'] . (isset($p['query']) ? '?' . $p['query'] : '');
    }

    /** "/" or "/blog/" for subdirectory installs. */
    public static function site_path(): string
    {
        $p = (string)(wp_parse_url(home_url('/'), PHP_URL_PATH) ?? '/');
        return $p === '' ? '/' : $p;
    }

    public static function request_is_https(): bool
    {
        if (function_exists('is_ssl') && is_ssl()) {
            return true;
        }
        $xfp = strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? ''));
        $cfv = (string)($_SERVER['HTTP_CF_VISITOR'] ?? '');
        return $xfp === 'https' || strpos($cfv, '"https"') !== false;
    }

    /**
     * Root domain (".example.com") so the pass is valid for www and non-www alike - but only when the request host really is
     * the site's host or its www variant (never derived from an arbitrary Host header).
     */
    public static function cookie_domain(): string
    {
        $home = strtolower((string)wp_parse_url(home_url(), PHP_URL_HOST));
        // a well-formed "host[:port]" only: anything else (user-info tricks, brackets, spaces) never gets a Domain attribute
        if (!preg_match('/^([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)(?::\d{1,5})?$/D', strtolower((string)($_SERVER['HTTP_HOST'] ?? '')), $m)) {
            return '';
        }
        $req = $m[1];
        if ($home === '' || filter_var($home, FILTER_VALIDATE_IP) || strpos($home, '.') === false) {
            return '';
        }
        $base = preg_replace('/^www\./', '', $home) ?? $home;
        if ($req === $base || $req === 'www.' . $base) {
            return '.' . $base;
        }
        return '';
    }

    /** Extra CSP origins when WordPress's home URL host differs from the request host (www vs non-www). */
    private static function csp_origins(): string
    {
        $p = wp_parse_url(home_url());
        if (!is_array($p) || empty($p['host'])) {
            return '';
        }
        $origin = ($p['scheme'] ?? 'https') . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '');
        return preg_match('#^https?://[A-Za-z0-9.-]+(:\d{1,5})?$#D', $origin) ? $origin : '';
    }

    /** Decision-log directory: unguessable name, direct web access denied where the server honours .htaccess / index.php. */
    public static function log_dir(): string
    {
        $secret = self::secret();
        $name = 'pow-shield-logs-' . substr(hash_hmac('sha256', 'logdir|' . wp_parse_url(home_url(), PHP_URL_HOST), $secret !== '' ? $secret : 'x'), 0, 16);
        $dir = rtrim(WP_CONTENT_DIR, '/\\') . '/' . $name;
        if (!is_dir($dir) && @mkdir($dir, 0750, true)) {
            @file_put_contents($dir . '/.htaccess', "# pow-shield decision logs: never served\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n");
            @file_put_contents($dir . '/index.php', "<?php\n// Silence is golden.\n");
        }
        return $dir;
    }

    /* ------------------------------------------------------------------ secrets */

    /**
     * The signing secret.  A wp-config.php constant POW_SHIELD_SECRET wins - but only if it is a strong secret (>= 256 bits, not a
     * placeholder); a weak constant is IGNORED (and flagged in the admin) rather than used or allowed to take the site down.
     */
    public static function secret(): string
    {
        if (defined('POW_SHIELD_SECRET') && PowKeys::secretError((string)POW_SHIELD_SECRET) === null) {
            return (string)POW_SHIELD_SECRET;
        }
        $s = (string)get_option(self::SECRET_OPTION, '');
        if ($s === '' || PowKeys::secretError($s) !== null) {
            $s = bin2hex(random_bytes(32));                                    // 256 bits
            update_option(self::SECRET_OPTION, $s, false);
        }
        return $s;
    }

    public static function secret_prev(): string
    {
        if (defined('POW_SHIELD_SECRET_PREV') && PowKeys::secretError((string)POW_SHIELD_SECRET_PREV) === null) {
            return (string)POW_SHIELD_SECRET_PREV;
        }
        return (string)get_option(self::SECRET_PREV_OPTION, '');
    }

    public static function weak_constant_secret(): bool
    {
        return defined('POW_SHIELD_SECRET') && PowKeys::secretError((string)POW_SHIELD_SECRET) !== null;
    }

    public static function rotate_secret(): void
    {
        $cur = (string)get_option(self::SECRET_OPTION, '');
        if ($cur !== '' && PowKeys::secretError($cur) === null) {
            update_option(self::SECRET_PREV_OPTION, $cur, false);
        }
        update_option(self::SECRET_OPTION, bin2hex(random_bytes(32)), false);
        PowKeys::resetCache();
    }

    /* ------------------------------------------------------------------ boot */

    public static function boot(): void
    {
        if (self::$booted) {
            return;
        }
        self::$booted = true;
        require_once POW_SHIELD_DIR . 'includes/lib/bootstrap.php';
        require_once POW_SHIELD_DIR . 'includes/class-pow-store.php';
        PowConfig::resolver([__CLASS__, 'resolver']);
        PowVersion::setProduct('PoW Shield', POW_SHIELD_VERSION);
        PowStores::use(Pow_Shield_Store::create(self::effective('AB_STORE')));
    }

    /* ------------------------------------------------------------------ sanitising / saving */

    /** Sanitise ONE setting according to its schema type; returns the normalised string value. */
    public static function sanitize_value(string $name, $raw): string
    {
        $def = self::schema()[$name] ?? null;
        if ($def === null) {
            return '';
        }
        [, $type, $default] = $def;
        $extra = $def[5] ?? [];
        switch ($type) {
            case 'bool':
                return (!empty($raw) && $raw !== '0' && $raw !== 'false') ? '1' : '0';
            case 'int':
                return (string)max((int)$extra[0], min((int)$extra[1], (int)$raw));
            case 'mode':
                return in_array((string)$raw, ['off', 'monitor', 'enforce'], true) ? (string)$raw : $default;
            case 'select':
                return in_array((string)$raw, $extra, true) ? (string)$raw : $default;
            case 'list':
                $items = preg_split('/[\s,]+/', is_array($raw) ? implode(',', $raw) : (string)$raw) ?: [];
                $items = array_values(array_filter(array_map('sanitize_text_field', $items), static fn($x) => $x !== ''));
                return implode(',', array_slice($items, 0, 200));
            default:
                return substr(trim(sanitize_text_field((string)$raw)), 0, 200);
        }
    }

    /**
     * Drop everything that equals the schema default, so library defaults keep applying.  The stored array carries a marker `_v`
     * ("already sanitised"): WordPress may run the register_setting() callback more than once on the same value, and a second run
     * over the COMPACTED array must not read the absent defaults as "checkbox unticked".
     */
    private static function compact(array $values): array
    {
        $out = ['_v' => '2'];
        foreach ($values as $k => $v) {
            if ($k === 'enabled') {
                if ($v === '0') {
                    $out[$k] = '0';
                }
                continue;
            }
            $def = self::schema()[$k] ?? null;
            if ($def !== null && (string)$v !== (string)$def[2]) {
                $out[$k] = (string)$v;
            }
        }
        return $out;
    }

    /**
     * register_setting() callback: the settings form posts every field (unchecked checkboxes are simply absent).  Fields locked by
     * a wp-config.php constant are not rendered and keep their saved value.
     *
     * @param mixed $input
     * @return array<string,string>
     */
    public static function sanitize($input): array
    {
        $input = is_array($input) ? $input : [];
        if (isset($input['_v'])) {
            // already sanitised once (idempotent): validate the values, never re-interpret an ABSENT key
            $values = [];
            foreach ($input as $k => $v) {
                if ($k === 'enabled') {
                    $values['enabled'] = $v === '0' ? '0' : '1';
                } elseif (isset(self::schema()[$k]) && !defined($k)) {
                    $values[$k] = self::sanitize_value($k, $v);
                }
            }
            return self::compact($values);
        }
        $current = self::saved();
        $values = ['enabled' => !empty($input['enabled']) ? '1' : '0'];
        foreach (self::schema() as $name => $def) {
            if (defined($name)) {
                $values[$name] = $current[$name] ?? $def[2];
            } elseif ($def[1] === 'bool') {
                $values[$name] = self::sanitize_value($name, $input[$name] ?? '0');
            } elseif (array_key_exists($name, $input)) {
                $values[$name] = self::sanitize_value($name, $input[$name]);
            } else {
                $values[$name] = $current[$name] ?? $def[2];
            }
        }
        return self::compact($values);
    }

    /** Programmatic partial update (WP-CLI, tests, the "enforce everything" button). @param array<string,mixed> $changes */
    public static function update(array $changes): void
    {
        $values = self::saved();
        foreach ($changes as $k => $v) {
            if ($k === 'enabled') {
                $values['enabled'] = !empty($v) && $v !== '0' ? '1' : '0';
            } elseif (isset(self::schema()[$k])) {
                $values[$k] = self::sanitize_value($k, $v);
            }
        }
        update_option(self::OPTION, self::compact($values), false);
        self::flush();
    }

    /* ------------------------------------------------------------------ upgrade from 1.x */

    /**
     * 1.x stored { enabled, protect_login, cookie_ttl, bits_*, exclude_paths[] } in `pow_shield_options` (and matched exclusions with
     * str_contains() on the whole URI).  Convert what still makes sense, keep the new, riskier coverage in MONITOR on upgraded sites
     * so nothing breaks silently, and remember what was dropped.
     */
    public static function migrate_legacy(): void
    {
        $legacy = get_option(self::LEGACY_OPTION, null);
        if (!is_array($legacy) || get_option(self::OPTION, null) !== null) {
            return;
        }
        $new = [];
        if (isset($legacy['enabled']) && empty($legacy['enabled'])) {
            $new['enabled'] = '0';
        }
        if (isset($legacy['cookie_ttl'])) {
            $v = max(300, min(86400, (int)$legacy['cookie_ttl']));
            if ($v !== 21600) {
                $new['AB_COOKIE_TTL'] = (string)$v;
            }
        }
        foreach (['bits_mobile' => 'AB_BITS_MOBILE', 'bits_privacy' => 'AB_BITS_PRIVACY'] as $old => $name) {
            if (isset($legacy[$old])) {
                $def = (int)self::schema()[$name][2];
                $v = max(14, min(24, (int)$legacy[$old]));
                if ($v !== $def) {
                    $new[$name] = (string)$v;
                }
            }
        }
        if (array_key_exists('protect_login', $legacy) && empty($legacy['protect_login'])) {
            $new['AB_WP_MODE_LOGIN'] = 'off';
        }
        $kept = [];
        $dropped = [];
        foreach ((array)($legacy['exclude_paths'] ?? []) as $frag) {
            $frag = trim((string)$frag);
            if ($frag !== '' && $frag[0] === '/' && PowPath::normalize($frag) !== null && PowPath::normalize($frag) !== '/') {
                $kept[] = $frag;
            } elseif ($frag !== '') {
                $dropped[] = $frag;
            }
        }
        if ($kept) {
            $new['AB_EXCLUDE_PATHS'] = implode(',', $kept);
        }
        // the new coverage (it did not exist in 1.x) starts in monitor on upgraded sites
        foreach (['POST', 'REST', 'AJAX', 'XMLRPC', 'ADMIN'] as $cls) {
            $new['AB_WP_MODE_' . $cls] = 'monitor';
        }
        $new['_v'] = '2';
        update_option(self::OPTION, $new, false);
        update_option('pow_shield_upgrade_notice', ['dropped' => $dropped, 'time' => time()], false);
        self::flush();
    }
}
