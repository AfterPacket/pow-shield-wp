<?php
/**
 * Test-only must-use plugin (copied to wp-content/mu-plugins/pow-test-spy.php by the test harness).
 *
 * It lets a test PROVE what did NOT happen: a refused request must never reach the password check or the search query.
 *   check_password  -> "check_password" in $WPT_SPY_FILE        (a password was hashed / compared)
 *   pre_get_posts   -> "main-query" for the main query and "search-query:<s>" when it is a search (the database query is about to run)
 *   template_redirect (priority 0) -> "template_redirect-0": what a handler that runs before a priority-1 gate (WooCommerce wc-ajax ...) would do
 *   rest_allow_anonymous_comments is switched on when WPT_REST_ANON_COMMENTS is defined (REST comment path test)
 *   plugins_loaded / init -> "ua-plugins_loaded:<base64>" / "ua-init:<base64>": the User-Agent Pow_Shield_Core::request() reports at those moments
 *   (before and after wp_magic_quotes()), so a test can prove it is the REAL User-Agent at both
 *   (mu-plugins load before plugins) a request for the beacon image -> "beacon-request:cookie|nocookie": did a real browser fetch it, with the pass cookie?
 *   comment_flood_filter is switched off: WordPress's own 15-second flood check would answer before (REST) or after (form) the PoW check
 *   and make comment tests depend on timing
 */
$spy = static function (string $line): void {
    $f = getenv('WPT_SPY_FILE');
    if ($f) {
        file_put_contents($f, $line . "\n", FILE_APPEND | LOCK_EX);
    }
};
add_filter('check_password', static function ($check) use ($spy) {
    $spy('check_password');
    return $check;
}, 1, 1);
add_action('pre_get_posts', static function ($q) use ($spy): void {
    if ($q instanceof WP_Query && $q->is_main_query()) {
        $spy('main-query');
        if ($q->is_search()) {
            $spy('search-query:' . (string)$q->get('s'));
        }
    }
}, 1);
add_action('template_redirect', static function () use ($spy): void {
    $spy('template_redirect-0');
}, 0);
add_action('plugins_loaded', static function () use ($spy): void {
    if (class_exists('Pow_Shield_Core') && defined('WPT_SPY_UA')) {
        $spy('ua-plugins_loaded:' . base64_encode(Pow_Shield_Core::request()->ua));
    }
}, 2);
add_action('init', static function () use ($spy): void {
    if (class_exists('Pow_Shield_Core') && defined('WPT_SPY_UA')) {
        $spy('ua-init:' . base64_encode(Pow_Shield_Core::request()->ua));
    }
}, 5);
if (isset($_GET['pow_shield_beacon'])) {
    $spy('beacon-request:' . (isset($_COOKIE['abp']) ? 'cookie' : 'nocookie'));
}
add_filter('comment_flood_filter', '__return_false');
if (defined('WPT_REST_ANON_COMMENTS')) {
    add_filter('rest_allow_anonymous_comments', '__return_true');
}
