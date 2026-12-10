<?php
declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Per-request proof-of-work for sensitive actions (login, registration, password reset, comments, search).
 *
 * The pass cookie says "this client solved a PoW once".  An action PoW says "this client pays for THIS request": the form asks for a fresh
 * challenge when it is submitted (action.js, a Web Worker solves SHA-256), the server verifies the work, single-use, BEFORE it looks at a
 * password, creates a user, stores a comment or runs a search query.  Difficulty is not a lock-out: it rises with failures per network
 * address, per HASHED account and globally (capped at 24 bits).  The core library (PowAction) does the cryptography and bookkeeping; this
 * class connects it to WordPress:
 *
 *   endpoint   admin-ajax.php?action=pow_shield_action   POST pow_act=<action> [acct=<account>]   -> {ok, token, bits, ph, exp}
 *   login      authenticate (priority 1): on an enforced failure the core credential filters are removed - the password is never hashed
 *   register   registration_errors      reset   lostpassword_post
 *   comment    preprocess_comment (comment form, XML-RPC) and rest_pre_insert_comment (REST inserts with wp_insert_comment(), which skips the former)
 *   search     parse_request, i.e. BEFORE the search query runs; the first result page needs work, later pages of the SAME paid search do not;
 *              REST collections with ?search= (posts, pages, users, ...) through rest_pre_dispatch
 *   API clients cannot run action.js: they fetch a challenge from the endpoint and send the work as X-PoW-Token / X-PoW-Counter headers.
 *
 * Modes per action: off | monitor (default: evaluate + log, never reject) | enforce.  Every failure shows ONE generic message.
 */
final class Pow_Shield_Actions
{
    /** Verification results of this request (a token is single use: never verify the same action twice). */
    private static array $done = [];
    /** Set when an enforced login check failed: nothing may authenticate afterwards. */
    private static ?WP_Error $loginBlock = null;

    public static function init(): void
    {
        add_action('wp_ajax_nopriv_pow_shield_action', [__CLASS__, 'ajax_challenge']);
        add_action('wp_ajax_pow_shield_action', [__CLASS__, 'ajax_challenge']);

        add_action('login_footer', [__CLASS__, 'print_login_script'], 20);
        add_action('wp_footer', [__CLASS__, 'print_site_script'], 20);

        add_filter('authenticate', [__CLASS__, 'on_authenticate'], 1, 3);
        add_action('wp_login_failed', [__CLASS__, 'on_login_failed'], 10, 2);
        add_action('wp_login', [__CLASS__, 'on_login'], 10, 2);
        add_filter('registration_errors', [__CLASS__, 'on_registration'], 1, 3);
        add_action('lostpassword_post', [__CLASS__, 'on_lostpassword'], 1, 2);
        add_filter('preprocess_comment', [__CLASS__, 'on_comment'], 1);
        add_filter('rest_pre_insert_comment', [__CLASS__, 'on_rest_comment'], 1, 2);
        add_filter('rest_pre_dispatch', [__CLASS__, 'on_rest_search'], 1, 3);
        add_action('parse_request', [__CLASS__, 'on_search'], PHP_INT_MIN + 1);
    }

    /* ------------------------------------------------------------------ helpers */

    /** @return 'off'|'monitor'|'enforce' */
    public static function mode(string $action): string
    {
        return PowAction::mode($action);
    }

    /** A POST/GET field as the visitor sent it. */
    private static function field(string $name, bool $get = false): string
    {
        $src = $get ? $_GET : $_POST;
        $v = $src[$name] ?? '';
        return is_string($v) ? substr(Pow_Shield_Core::raw($v), 0, 4096) : '';
    }

    /** The work that came with the request: form fields, or X-PoW-Token / X-PoW-Counter headers for API clients (comments over REST). */
    private static function work(bool $get = false): array
    {
        $t = self::field('pow_token', $get);
        $c = self::field('pow_counter', $get);
        if ($t === '') {
            $t = substr((string)($_SERVER['HTTP_X_POW_TOKEN'] ?? ''), 0, 4096);
            $c = substr((string)($_SERVER['HTTP_X_POW_COUNTER'] ?? ''), 0, 32);
        }
        return [$t, $c];
    }

    /**
     * Verify; true = proceed (also true in monitor mode and when the action is off).  Account forms and searches are one action per HTTP
     * request, so the result is remembered (a token is single use: verifying it twice would refuse the second look).  Comments are NOT
     * remembered: should WordPress ever allow several inserts in one HTTP request (REST batches do not support comments or GET searches
     * today), they share one set of headers, and every inserted comment must bring its own work.
     */
    private static function check(string $action, PowRequest $r, string $account, bool $get = false, bool $remember = true): bool
    {
        if ($remember && isset(self::$done[$action])) {
            return self::$done[$action];
        }
        [$t, $c] = self::work($get);
        $res = PowAction::verify($action, $r, $t, $c, $account !== '' ? $account : null);
        if ($remember) {
            self::$done[$action] = (bool)$res['ok'];
        }
        return (bool)$res['ok'];
    }

    /** Account forms (login / registration / reset): wp-login.php only, or every form post when "all" is selected. */
    private static function account_form_applies(PowRequest $r): bool
    {
        if ($r->method !== 'POST') {
            return false;
        }
        $class = Pow_Shield_Core::classify($r);
        if (Pow_Shield_Settings::effective('AB_WP_LOGIN_CONTEXT') === 'all') {
            return !in_array($class, ['xmlrpc', 'rest', 'cron'], true);      // those can never carry the work
        }
        return $class === 'login';
    }

    private static function active(string $action): bool
    {
        return self::mode($action) !== 'off' && PowKeys::readiness() === null;
    }

    /* ------------------------------------------------------------------ challenge endpoint */

    /** admin-ajax.php?action=pow_shield_action  (POST pow_act, acct) */
    public static function ajax_challenge(): void
    {
        nocache_headers();
        header('X-Content-Type-Options: nosniff');
        if (PowKeys::readiness() !== null) {
            wp_send_json(['ok' => false, 'error' => 'misconfigured'], 500);
        }
        if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? '')) !== 'POST') {
            wp_send_json(['ok' => false, 'error' => 'method'], 405);
        }
        if (strtolower((string)($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '')) === 'cross-site') {
            wp_send_json(['ok' => false, 'error' => 'cross-site'], 403);
        }
        $r = Pow_Shield_Core::request();
        if (PowState::bump('arate', $r->ip, 60) > PowConfig::int('AB_ACTION_CHALLENGE_RATE', 60, 5, 100000)) {
            header('Retry-After: 30');
            wp_send_json(['ok' => false, 'error' => 'rate'], 429);
        }
        $action = self::field('pow_act');
        $acct = substr(self::field('acct'), 0, 254);
        if (!PowAction::known($action)) {
            wp_send_json(['ok' => false, 'error' => 'unknown-action'], 400);
        }
        if (PowAction::mode($action) === 'off') {
            wp_send_json(['ok' => true, 'skip' => true, 'action' => $action]);      // nothing to solve: the form submits straight away
        }
        $res = PowAction::challenge($action, $r, $acct !== '' ? $acct : null);
        if (empty($res['ok'])) {
            wp_send_json(['ok' => false, 'error' => (string)($res['error'] ?? 'error')], 400);
        }
        wp_send_json($res);
    }

    /* ------------------------------------------------------------------ login */

    /**
     * The work is checked BEFORE any credential: on an enforced failure the core credential filters are removed and a final filter
     * overrides whatever other plugins return, so the password is never even hashed and the answer cannot reveal whether the account
     * exists or the password was right.
     *
     * @param mixed $user
     * @return mixed
     */
    public static function on_authenticate($user, $username = '', $password = '')
    {
        $r = Pow_Shield_Core::request();
        if (!self::active('login') || !self::account_form_applies($r) || is_user_logged_in()) {
            return $user;
        }
        if (self::check('login', $r, self::login_account())) {
            return $user;
        }
        self::$loginBlock = new WP_Error('pow_shield_failed', PowAction::MESSAGE);
        remove_filter('authenticate', 'wp_authenticate_username_password', 20);
        remove_filter('authenticate', 'wp_authenticate_email_password', 20);
        remove_filter('authenticate', 'wp_authenticate_application_password', 20);
        remove_filter('authenticate', 'wp_authenticate_cookie', 30);
        add_filter('authenticate', [__CLASS__, 'final_block'], PHP_INT_MAX, 1);
        PowUtil::status(403);
        return self::$loginBlock;
    }

    /** @param mixed $user */
    public static function final_block($user)
    {
        return self::$loginBlock ?? $user;
    }

    /** The account string exactly as the form had it (the browser binds the challenge to that field's value). */
    private static function login_account(): string
    {
        foreach (['log', 'username', 'user_login', 'email'] as $f) {
            $v = self::field($f);
            if ($v !== '') {
                return $v;
            }
        }
        return '';
    }

    /** @param string $username @param mixed $error */
    public static function on_login_failed($username = '', $error = null): void
    {
        if ($error instanceof WP_Error && $error->get_error_code() === 'pow_shield_failed') {
            return;                      // our own refusal is not a failed credential attempt
        }
        $r = Pow_Shield_Core::request();
        if (!self::active('login') || !self::account_form_applies($r)) {
            return;
        }
        $acct = self::login_account();
        PowAction::recordFailure('login', $r, $acct !== '' ? $acct : (string)$username);   // identical for existing and unknown accounts
    }

    public static function on_login($userLogin = '', $user = null): void
    {
        $r = Pow_Shield_Core::request();
        if (!self::active('login') || !self::account_form_applies($r)) {
            return;
        }
        $acct = self::login_account();
        PowAction::recordSuccess('login', $r, $acct !== '' ? $acct : (string)$userLogin);
    }

    /* ------------------------------------------------------------------ registration, password reset */

    /**
     * Registrations, reset requests and comments are not "failures", but every attempt is counted: a human does these rarely, a bot does
     * them in bursts, and the difficulty ladder then rises for that network address.
     *
     * @param mixed $errors
     * @return mixed
     */
    public static function on_registration($errors, $login = '', $email = '')
    {
        $r = Pow_Shield_Core::request();
        if (!self::active('register') || !self::account_form_applies($r) || is_user_logged_in()) {
            return $errors;
        }
        $acct = self::field('user_login');
        if (!self::check('register', $r, $acct)) {
            if ($errors instanceof WP_Error) {
                $errors->add('pow_shield_failed', PowAction::MESSAGE);
            }
            PowUtil::status(403);
            return $errors;
        }
        PowAction::recordFailure('register', $r, $acct !== '' ? $acct : null);
        return $errors;
    }

    /** @param mixed $errors */
    public static function on_lostpassword($errors, $userData = null): void
    {
        $r = Pow_Shield_Core::request();
        if (!self::active('reset') || !self::account_form_applies($r) || is_user_logged_in()) {
            return;
        }
        $acct = self::field('user_login');
        if (!self::check('reset', $r, $acct)) {
            if ($errors instanceof WP_Error) {
                $errors->add('pow_shield_failed', PowAction::MESSAGE);
            }
            PowUtil::status(403);
            return;
        }
        PowAction::recordFailure('reset', $r, $acct !== '' ? $acct : null);
    }

    /* ------------------------------------------------------------------ comments */

    /**
     * preprocess_comment is the one choke point of wp_new_comment(): the comment form, the REST API and XML-RPC all pass through it.
     *
     * @param mixed $commentdata
     * @return mixed
     */
    public static function on_comment($commentdata)
    {
        if (!is_array($commentdata) || !self::active('comment') || is_user_logged_in()) {
            return $commentdata;
        }
        $type = (string)($commentdata['comment_type'] ?? '');
        if ($type === 'pingback' || $type === 'trackback') {
            return $commentdata;         // sent by other servers, which cannot solve anything (the gate already covers the transport)
        }
        $r = Pow_Shield_Core::request();
        if (!self::check('comment', $r, '', false, false)) {
            wp_die(esc_html(PowAction::MESSAGE), esc_html__('Comment blocked', 'pow-shield'), ['response' => 403, 'back_link' => true]);
        }
        PowAction::recordFailure('comment', $r, null);
        return $commentdata;
    }

    /**
     * The REST API inserts comments with wp_insert_comment() and never runs preprocess_comment.
     *
     * @param mixed $prepared
     * @param mixed $request
     * @return mixed
     */
    public static function on_rest_comment($prepared, $request = null)
    {
        if (!self::active('comment') || is_user_logged_in()) {
            return $prepared;
        }
        $r = Pow_Shield_Core::request();
        if (!self::check('comment', $r, '', false, false)) {
            return new WP_Error('pow_shield_failed', PowAction::MESSAGE, ['status' => 403]);
        }
        PowAction::recordFailure('comment', $r, null);
        return $prepared;
    }

    /**
     * Any anonymous REST GET with a `search` parameter (posts, pages, users, the search endpoint ...) is a search too.
     *
     * @param mixed $result
     * @param mixed $server
     * @param mixed $request
     * @return mixed
     */
    public static function on_rest_search($result, $server = null, $request = null)
    {
        if ($result !== null || !($request instanceof WP_REST_Request) || !self::active('search') || is_user_logged_in()) {
            return $result;
        }
        $m = $request->get_method();
        if (($m !== 'GET' && $m !== 'HEAD') || $request->get_param('search') === null) {
            return $result;
        }
        $r = Pow_Shield_Core::request();
        if (!self::check('search', $r, '', true, false)) {
            return new WP_Error('pow_shield_failed', PowAction::MESSAGE, ['status' => 403]);
        }
        return $result;
    }

    /* ------------------------------------------------------------------ search */

    /**
     * Runs on parse_request, before WP_Query: a search that needs work never reaches the database.  Searches are not counted as failures (a
     * visitor may search a lot), so the cost stays at the base difficulty per search - an attacker still pays it for EVERY probe.
     *
     * @param object $wp
     */
    public static function on_search($wp): void
    {
        if (!self::active('search') || !is_object($wp) || !isset($wp->query_vars) || !is_array($wp->query_vars)) {
            return;
        }
        $qv = $wp->query_vars;
        if (!array_key_exists('s', $qv) || is_user_logged_in()) {
            return;
        }
        $r = Pow_Shield_Core::request();
        $class = Pow_Shield_Core::classify($r);
        if ($class !== 'page' && $class !== 'post') {
            return;                      // (WordPress also runs a search for a POSTed `s`: the work then travels in the POST body)
        }
        $get = $class === 'page';
        $term = is_string($qv['s']) ? $qv['s'] : 'array';
        $paged = max(0, (int)($qv['paged'] ?? 0));
        $key = bin2hex(substr(hash('sha256', self::search_scope($r) . '|' . (function_exists('mb_strtolower') ? mb_strtolower($term, 'UTF-8') : strtolower($term)), true), 0, 12));

        if ($paged >= 2 && PowState::lookup('sp', $key) !== null) {
            return;                      // later pages of a search whose first page was paid for
        }
        $tried = self::field('pow_token', $get) !== '';
        if (self::check('search', $r, '', $get)) {
            PowState::mark('sp', $key, 900);
            return;
        }
        self::search_refusal($r, $tried, $get);
    }

    /** The pass-cookie id (or the network address without a pass) scopes "this search was paid for". */
    private static function search_scope(PowRequest $r): string
    {
        [$ok, $p] = PowToken::parse($r->cookie(PowPass::cookieName()), 'pass');
        return ($ok && is_array($p) && is_string($p['cid'] ?? null)) ? $p['cid'] : 'ip:' . $r->ip;
    }

    /** Detect if this is a real browser request (vs API client, tool, etc). Browsers show challenge page, tools show 403 JSON. */
    private static function is_browser_request(PowRequest $r, bool $get): bool
    {
        // Must be GET request to be a browser
        if (!$get || $r->method !== 'GET') {
            return false;
        }
        
        // Check User-Agent: exclude known tools
        $ua = (string)($r->headers['user-agent'] ?? '');
        if ($ua === '') {
            return false; // Empty UA = tool, not browser
        }
        
        // Known tool patterns that should get 403, not challenge page
        $tool_patterns = ['curl', 'wget', 'python', 'perl', 'php', 'java', 'node', 'nmap', 'masscan', 'nikto'];
        foreach ($tool_patterns as $pattern) {
            if (stripos($ua, $pattern) !== false) {
                return false; // Tool UA = should get 403
            }
        }
        
        // Real browsers usually include one of these in Accept header or UA
        // Chrome, Firefox, Safari, Edge, Opera, etc.
        $browser_patterns = ['mozilla', 'chrome', 'safari', 'firefox', 'edge', 'opera', 'opr/'];
        foreach ($browser_patterns as $pattern) {
            if (stripos($ua, $pattern) !== false) {
                return true; // Real browser UA
            }
        }
        
        // Also check Accept header as secondary signal
        $accept = (string)($r->headers['accept'] ?? '');
        if (stripos($accept, 'text/html') !== false) {
            return true; // Accepts HTML = likely a browser
        }
        
        // Default: treat as browser if it's a GET with User-Agent
        // (conservative: errors on the side of showing challenge page, not 403)
        return $ua !== '';
    }

    /** Enforced failure on a search request: an interstitial that solves the work by itself, or 403 for non-browsers. Never returns. */
    private static function search_refusal(PowRequest $r, bool $tried, bool $get): void
    {
        nocache_headers();
        header('X-Robots-Tag: noindex, nofollow');
        header('X-Content-Type-Options: nosniff');
        $html = self::is_browser_request($r, $get);
        if (!$html) {
            // Non-browser: return JSON error
            PowUtil::status(403);
            if ($r->method !== 'HEAD') {
                header('Content-Type: application/json; charset=utf-8');
                echo PowUtil::json(['error' => 'pow-required', 'action' => 'search']);
            }
            exit;
        }
        // Browser: show challenge page
        PowUtil::status(200);            // the interstitial itself is a normal page; it submits the search again once the work is done
        header('Content-Type: text/html; charset=utf-8');

        // Build form with all query parameters (excluding PoW-specific ones)
        $hidden = '';
        $walk = static function (array $a, string $prefix) use (&$walk, &$hidden): void {
            foreach ($a as $k => $v) {
                $name = $prefix === '' ? (string)$k : $prefix . '[' . $k . ']';
                if ($prefix === '' && in_array($k, ['pow_token', 'pow_counter', 'pow_action'], true)) {
                    continue;
                }
                if (is_array($v)) {
                    $walk($v, $name);
                } else {
                    $hidden .= '<input type="hidden" name="' . esc_attr($name) . '" value="' . esc_attr(Pow_Shield_Core::raw((string)$v)) . '">';
                }
            }
        };
        $walk(is_array($_GET) ? $_GET : [], '');
        
        // Preserve the original URI with query string; extract path and query parts
        [$path, $qs] = array_pad(explode('?', (string)($r->uri !== '' ? $r->uri : '/'), 2), 2, '');
        $name = esc_html(wp_specialchars_decode((string)get_bloginfo('name'), ENT_QUOTES));
        
        // Show browser challenge page (auto-submit form with solver)
        echo '<!doctype html><html lang="' . esc_attr(get_bloginfo('language')) . '"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1">'  
            . '<meta name="robots" content="noindex,nofollow">'
            . '<title>' . esc_html__('Security check', 'pow-shield') . ' - ' . $name . '</title>'
            . '<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32em;margin:12vh auto;padding:0 1em;color:#222}[data-pow-status]{display:block;margin:1em 0;font-weight:600}</style></head><body><main>'
            . '<h1>' . esc_html__('Running a short security check…', 'pow-shield') . '</h1>'
            . ($tried ? '<p role="alert">' . esc_html(PowAction::MESSAGE) . '</p>' : '')
            . '<form method="get" action="' . esc_url($path . ($qs !== '' ? '?' . $qs : '')) . '"' . ($tried ? '' : ' data-pow-autosubmit') . ' data-pow-action="search" data-pow-account="">' . $hidden
            . '<input type="hidden" name="pow_action" value="search"><input type="hidden" name="pow_token" value=""><input type="hidden" name="pow_counter" value="">'
            . '<span data-pow-status role="status" aria-live="polite"></span>'
            . '<noscript><p>' . esc_html__('JavaScript is required for this search.', 'pow-shield') . '</p></noscript>'
            . '<button type="submit">' . esc_html__('Continue', 'pow-shield') . '</button></form>'
            . self::script_tag([]) . '</main></body></html>';
        exit;
    }

    /* ------------------------------------------------------------------ front-end script */

    /** @param list<array<string,mixed>> $forms */
    private static function script_tag(array $forms): string
    {
        $attrs = [
            'src'              => Pow_Shield_Settings::rel(plugins_url('assets/js/action.js', POW_SHIELD_FILE)),
            'data-endpoint'    => Pow_Shield_Settings::rel(admin_url('admin-ajax.php')) . '?action=pow_shield_action',
            'data-solver'      => Pow_Shield_Settings::rel(plugins_url('assets/js/solver.js', POW_SHIELD_FILE)),
            'data-action-param' => 'pow_act',
        ];
        if ($forms) {
            $attrs['data-forms'] = (string)wp_json_encode($forms);
        }
        $out = '<script id="pow-shield-action-js"';
        foreach ($attrs as $k => $v) {
            $out .= ' ' . $k . '="' . esc_attr($v) . '"';
        }
        return $out . ' defer></script>';
    }

    /**
     * Forms the plugin knows, by action.  `account` is the NAME of the field whose value the challenge is bound to ("" = none).
     * Integrators add their own forms (WooCommerce, membership plugins ...) with the filter `pow_shield_action_forms`.
     *
     * @return list<array<string,mixed>>
     */
    private static function forms(string $where): array
    {
        $forms = [];
        if ($where === 'login') {
            $forms = [
                ['selector' => '#loginform', 'action' => 'login', 'account' => 'log'],
                ['selector' => '#registerform', 'action' => 'register', 'account' => 'user_login'],
                ['selector' => '#lostpasswordform', 'action' => 'reset', 'account' => 'user_login'],
            ];
        } else {
            $forms = [
                ['selector' => '#commentform', 'action' => 'comment', 'account' => ''],
                ['selector' => 'form[role="search"], form.search-form, form#searchform', 'action' => 'search', 'account' => ''],
            ];
        }
        $forms = apply_filters('pow_shield_action_forms', $forms, $where);
        $out = [];
        foreach (is_array($forms) ? $forms : [] as $f) {
            if (is_array($f) && isset($f['selector'], $f['action']) && is_string($f['selector']) && is_string($f['action']) && self::active($f['action'])) {
                $out[] = $f;
            }
        }
        return $out;
    }

    public static function print_login_script(): void
    {
        $forms = self::forms('login');
        if ($forms && PowKeys::readiness() === null) {
            echo self::script_tag($forms) . "\n";
        }
    }

    public static function print_site_script(): void
    {
        if (is_user_logged_in() || PowKeys::readiness() !== null) {
            return;
        }
        $forms = self::forms('site');
        if ($forms) {
            echo self::script_tag($forms) . "\n";
        }
    }
}
