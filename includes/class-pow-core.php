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
 *   init  (priority 0)            entry points that never reach template_redirect or that are not "pages":
 *                                 wp-login.php, xmlrpc.php, REST, admin-ajax/admin-post, wp-admin, and every non-GET/HEAD request
 *   template_redirect (priority 1) front-end GET/HEAD pages, after WordPress knows whether it is a feed / robots.txt / favicon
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

        // beacon image: handled before WordPress does anything else
        if (isset($_GET['pow_shield_beacon']) && is_string($_GET['pow_shield_beacon'])) {
            self::serve_beacon();
        }

        add_action('init', [__CLASS__, 'gate_early'], 0);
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

    /** @param array<mixed> $a */
    private static function unslash(array $a): array
    {
        $out = [];
        foreach ($a as $k => $v) {
            $out[$k] = is_string($v) ? wp_unslash($v) : $v;
        }
        return $out;
    }

    /** PowRequest from the (un-slashed) superglobals: WordPress runs wp_magic_quotes() on $_SERVER / $_COOKIE. */
    public static function request(): PowRequest
    {
        $r = PowRequest::fromServer(self::unslash($_SERVER), self::unslash($_COOKIE));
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

    public static function gate_frontend(): void
    {
        if (is_robots() || is_embed() || is_trackback() || (function_exists('is_favicon') && is_favicon())) {
            return;
        }
        if (is_feed() && Pow_Shield_Settings::effective('AB_WP_EXEMPT_FEEDS') !== '0') {
            return;                      // decided by WordPress's own query parsing (is_feed()), never by URL text
        }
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
        $res = PowVerify::handle($r, self::unslash($_POST));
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
                PowBeacon::record($r, wp_unslash((string)$_GET['pow_shield_beacon']));
            }
        }
        echo PowBeacon::GIF;
        exit;
    }
}
