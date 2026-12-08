<?php
declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

/**
 * The gate, WordPress edition.
 *
 * The security logic is the pow-shield core library (includes/lib, PowGate): HMAC-verified pass cookie, single-use challenge tokens,
 * network/TLS binding, revocation, per-cookie rate limit, behavioural detection.  This class decides WHICH requests are gated and
 * connects the library to WordPress.
 *
 * Two stages:
 *   init  (priority 0)            entry points that are not front-end pages:
 *                                 wp-login.php, xmlrpc.php, REST, admin-ajax/admin-post, wp-admin, and every non-GET/HEAD request
 *   parse_request (first)         front-end GET/HEAD pages, BEFORE the main query runs and before anything hooked on `wp` or
 *                                 `template_redirect` (WooCommerce's wc-ajax handler, redirect plugins, ...).  Feeds / robots.txt /
 *                                 favicon / embeds are recognised from WordPress's own parsed query variables, never from URL text.
 *   template_redirect (priority 1) fallback for the rare request that skipped parse_request (a `do_parse_request` filter returned false)
 *
 * Exemptions are decided on the CANONICAL PATH (never a substring of the URI, never the query string):
 *   - logged-in users, wp-cron.php, WP-CLI, feeds / robots.txt / favicon (stage 2 only)
 *   - PoW Shield's own AJAX actions (exact action names)
 *   - /xmlrpc.php ONLY when "Allow XML-RPC" is ticked (opt-in)
 *   - the operator's "Excluded paths" (whole-segment prefixes, enforced by the library)
 * There is no interim-login bypass, and REST, admin-ajax, XML-RPC and POST are no longer blanket-exempt.
 */
final class Pow_Shield_Core
{
    /** wp_ajax_* actions PoW Shield serves itself (reachable without a pass). */
    private const OWN_ACTIONS = ['pow_shield_verify', 'pow_shield_action'];

    public static function init(): void
    {
        Pow_Shield_Settings::boot();
        if (!Pow_Shield_Settings::enabled() || PHP_SAPI === 'cli' || defined('WP_CLI')) {
            return;
        }

        // wp_magic_quotes() slashes $_SERVER / $_COOKIE / $_GET / $_POST a little AFTER the plugins are loaded (before `setup_theme`).
        // This canary tells request() whether the values it reads are slashed yet, whatever the WordPress version does.
        $_SERVER['POW_SHIELD_CANARY'] = "'";

        // beacon image: handled before WordPress does anything else
        if (isset($_GET['pow_shield_beacon']) && is_string($_GET['pow_shield_beacon'])) {
            self::serve_beacon();
        }

        // The gate asks "is this user logged in?" at `init`, before WordPress defines REST_REQUEST.  WordPress then caches the answer for the whole
        // request, and application-password (HTTP Basic) authentication is only attempted for API requests - so without this filter our own
        // question would silently break application-password REST clients (mobile apps, integrations, headless sites).
        add_filter('application_password_is_api_request', [__CLASS__, 'app_password_is_api'], 1);

        add_action('init', [__CLASS__, 'gate_early'], 0);
        add_action('parse_request', [__CLASS__, 'gate_parse'], PHP_INT_MIN);
        add_action('template_redirect', [__CLASS__, 'gate_frontend'], 1);

        add_action('wp_ajax_nopriv_pow_shield_verify', [__CLASS__, 'ajax_verify']);
        add_action('wp_ajax_pow_shield_verify', [__CLASS__, 'ajax_verify']);

        // GC about once in 500 requests (and daily via cron)
        add_action('shutdown', [PowStores::class, 'maybeGc']);

        foreach (['Pow_Shield_Actions', 'Pow_Shield_Detect'] as $cls) {
            if (class_exists($cls)) {
                $cls::init();
            }
        }
    }

    /* ------------------------------------------------------------------ request helpers */

    /** True once wp_magic_quotes() has slashed the superglobals (see the canary set in init()). */
    public static function slashed(): bool
    {
        $c = $_SERVER['POW_SHIELD_CANARY'] ?? null;
        if ($c === "\\'") {
            return true;
        }
        if ($c === "'") {
            return false;
        }
        return did_action('setup_theme') > 0;      // canary gone (something replaced $_SERVER): the quotes are applied just before setup_theme
    }

    /** @param array<mixed> $a */
    private static function unslash(array $a): array
    {
        $out = [];
        foreach ($a as $k => $v) {
            $out[$k] = is_string($v) ? wp_unslash($v) : $v;
        }
        return $out;
    }

    /** A request value as the visitor sent it (WordPress slashes $_GET / $_POST / $_REQUEST after the plugins are loaded). */
    public static function raw(string $v): string
    {
        return self::slashed() ? wp_unslash($v) : $v;
    }

    /** PowRequest from the superglobals as the client sent them (un-slashed when WordPress has slashed them). */
    public static function request(): PowRequest
    {
        $server = $_SERVER;
        $cookie = $_COOKIE;
        if (self::slashed()) {
            $server = self::unslash($server);
            $cookie = self::unslash($cookie);
        }
        unset($server['POW_SHIELD_CANARY']);
        $r = PowRequest::fromServer($server, $cookie);
        foreach ($r->stripKeys as $k) {
            unset($_SERVER[$k]);              // a forged TLS-fingerprint header must not reach other plugins either
        }
        return $r;
    }

    /** Candidate site-relative forms of a canonical path (WordPress in a sub-directory, siteurl != home). */
    private static function rel_forms(?string $canon): array
    {
        if ($canon === null) {
            return [];
        }
        $forms = [$canon];
        foreach ([home_url('/'), site_url('/')] as $u) {
            $p = PowPath::normalize((string)(wp_parse_url($u, PHP_URL_PATH) ?? '/'));
            if ($p !== null && $p !== '/' && PowPath::under($canon, $p)) {
                $rel = substr($canon, strlen($p));
                $forms[] = $rel === '' ? '/' : $rel;
            }
        }
        return array_values(array_unique($forms));
    }

    private static function is_path(?string $canon, string $path): bool
    {
        return in_array($path, self::rel_forms($canon), true);
    }

    private static function under_path(?string $canon, string $prefix): bool
    {
        foreach (self::rel_forms($canon) as $f) {
            if (PowPath::under($f, $prefix)) {
                return true;
            }
        }
        return false;
    }

    /**
     * `application_password_is_api_request`: true for REST requests as WE classify them (canonical path under the REST prefix, or ?rest_route=),
     * because REST_REQUEST is not defined yet when the gate looks at the current user.
     *
     * @param mixed $isApi
     */
    public static function app_password_is_api($isApi): bool
    {
        if ($isApi) {
            return true;
        }
        try {
            return self::classify(self::request()) === 'rest';
        } catch (Throwable $e) {
            return false;
        }
    }

    /** login | xmlrpc | ajax | admin | rest | cron | post | page */
    public static function classify(PowRequest $r): string
    {
        $p = $r->path;
        if (self::is_path($p, '/wp-cron.php')) {
            return 'cron';
        }
        if (self::is_path($p, '/wp-login.php')) {
            return 'login';
        }
        if (self::is_path($p, '/xmlrpc.php')) {
            return 'xmlrpc';
        }
        if (self::is_path($p, '/wp-admin/admin-ajax.php') || self::is_path($p, '/wp-admin/admin-post.php')) {
            return 'ajax';
        }
        if (self::under_path($p, '/wp-admin')) {
            return 'admin';
        }
        $rest = '/' . strtolower(trim(rest_get_url_prefix(), '/'));
        if (self::under_path($p, $rest) || isset($_GET['rest_route'])) {
            return 'rest';               // ?rest_route= is only used to classify (stricter); nothing is exempted by the query string
        }
        if ($r->method !== 'GET' && $r->method !== 'HEAD') {
            return 'post';
        }
        return 'page';
    }

    private static function is_own_action(): bool
    {
        $a = $_REQUEST['action'] ?? '';
        return is_string($a) && in_array($a, self::OWN_ACTIONS, true);
    }

    /* ------------------------------------------------------------------ gate */

    public static function gate_early(): void
    {
        $r = self::request();
        $class = self::classify($r);
        if ($class === 'page') {
            return;                      // stage 2
        }
        self::run_gate($class, $r);
    }

    /** Set once the front-end (page) gate has run for this request. */
    private static bool $stage2 = false;

    /**
     * Stage 2, early: `parse_request` fires before WP_Query runs.  Conditional tags (is_feed() ...) do not work yet, so the exemptions
     * are read from the query variables WordPress itself parsed - the same source the conditional tags use later.
     *
     * @param object $wp the WP object
     */
    public static function gate_parse($wp): void
    {
        $qv = (is_object($wp) && isset($wp->query_vars) && is_array($wp->query_vars)) ? $wp->query_vars : [];
        $set = static fn(string $k): bool => isset($qv[$k]) && is_string($qv[$k]) && $qv[$k] !== '';
        if ($set('robots') || $set('favicon') || $set('embed') || $set('tb')) {
            return;                      // WordPress's own robots.txt / favicon / embed / trackback endpoints
        }
        if ($set('feed') && Pow_Shield_Settings::effective('AB_WP_EXEMPT_FEEDS') !== '0') {
            return;                      // decided by WordPress's own query parsing, never by URL text
        }
        self::$stage2 = true;
        $r = self::request();
        if (self::classify($r) !== 'page') {
            return;                      // already handled at init
        }
        self::run_gate('pages', $r);
    }

    /** Stage 2, fallback (template_redirect): only when parse_request never ran for this request. */
    public static function gate_frontend(): void
    {
        if (self::$stage2) {
            return;
        }
        if (is_robots() || is_embed() || is_trackback() || (function_exists('is_favicon') && is_favicon())) {
            return;
        }
        if (is_feed() && Pow_Shield_Settings::effective('AB_WP_EXEMPT_FEEDS') !== '0') {
            return;
        }
        self::$stage2 = true;
        $r = self::request();
        if (self::classify($r) !== 'page') {
            return;                      // already handled at init
        }
        self::run_gate('pages', $r);
    }

    private static function run_gate(string $class, PowRequest $r): void
    {
        if ($class === 'cron' || wp_doing_cron() || defined('WP_INSTALLING')) {
            return;
        }
        $mode = Pow_Shield_Settings::class_mode($class === 'page' ? 'pages' : $class);
        if ($mode === 'off') {
            return;
        }
        if (is_user_logged_in()) {
            return;                      // authenticated: WordPress's own auth applies
        }
        if ($class === 'ajax' && self::is_own_action()) {
            return;
        }
        if ($class === 'xmlrpc' && Pow_Shield_Settings::effective('AB_WP_ALLOW_XMLRPC') === '1') {
            return;                      // explicit opt-in, exactly /xmlrpc.php
        }

        // Tell every caching plugin not to store the challenge (and not to serve a cached page past the gate)
        foreach (['DONOTCACHEPAGE', 'DONOTCACHEDB', 'DONOTMINIFY', 'DONOTCDN'] as $c) {
            if (!defined($c)) {
                define($c, true);
            }
        }

        Pow_Shield_Settings::set_gate_mode($mode);
        $v = PowGate::decide($r);
        PowGate::respond($v, $r);        // exits unless allowed (or monitor mode)
        PowGate::afterAllow($r, $v);
    }

    /* ------------------------------------------------------------------ own endpoints */

    /** admin-ajax.php?action=pow_shield_verify  (POST token, counter, next) */
    public static function ajax_verify(): void
    {
        nocache_headers();
        if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? '')) !== 'POST') {
            wp_send_json(['ok' => false, 'error' => 'method'], 405);
        }
        $r = self::request();
        $res = PowVerify::handle($r, self::slashed() ? self::unslash($_POST) : $_POST);
        if ($res['retry_after'] > 0) {
            header('Retry-After: ' . $res['retry_after']);
        }
        if ($res['cookie'] !== null) {
            PowPass::send($res['cookie'], $r);
        }
        wp_send_json($res['body'], $res['status']);
    }

    /** /?pow_shield_beacon=<token>  -> 1x1 GIF, credited to the pass cookie that came with the request */
    public static function serve_beacon(): void
    {
        foreach (['DONOTCACHEPAGE', 'DONOTCACHEDB', 'DONOTMINIFY', 'DONOTCDN'] as $c) {
            if (!defined($c)) {
                define($c, true);
            }
        }
        if (!headers_sent()) {
            header('Content-Type: image/gif');
            header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
            header('Pragma: no-cache');
            header('X-Content-Type-Options: nosniff');
            header('Content-Length: ' . strlen(PowBeacon::GIF));
        }
        if (PowKeys::readiness() === null && PowBeacon::mode() !== 'off') {
            $r = self::request();
            if (PowState::bump('brate', $r->ip, 60) <= PowConfig::int('AB_BEACON_RATE', 600, 30, 100000)) {
                PowBeacon::record($r, self::raw((string)$_GET['pow_shield_beacon']));
            }
        }
        echo PowBeacon::GIF;
        exit;
    }
}
