<?php
declare(strict_types=1);

T::suite('Per-request action PoW (real WordPress)');

const TA_EP = '/wp-admin/admin-ajax.php?action=pow_shield_action';

/** A visitor who already passed the gate (a pass cookie). */
function ta_client(WpSite $s, string $ip = '198.51.100.7'): Client
{
    $c = new Client($s->port, $ip);
    $c->passGate('/wp-login.php');
    return $c;
}

/** What action.js fetches: a challenge bound to the action (and the account the form shows). */
function ta_challenge(Client $c, string $action, string $acct = ''): array
{
    $post = ['pow_act' => $action];
    if ($acct !== '') {
        $post['acct'] = $acct;
    }
    $r = $c->post(TA_EP, $post, ['Accept' => 'application/json']);
    $j = json_decode($r['body'], true);
    return is_array($j) ? $j + ['_status' => $r['status']] : ['ok' => false, '_status' => $r['status'], '_body' => $r['body']];
}

/** Fetch + solve: the fields the form would post. @return array{pow_token:string,pow_counter:string} */
function ta_work(Client $c, string $action, string $acct = ''): array
{
    $ch = ta_challenge($c, $action, $acct);
    T::ok(!empty($ch['ok']) && isset($ch['token']), 'challenge issued: ' . json_encode($ch));
    return ['pow_token' => (string)$ch['token'], 'pow_counter' => (string)Solver::solve((string)$ch['token'], (int)$ch['bits'])];
}

function ta_login(Client $c, string $user, string $pass, array $work = []): array
{
    $c->get('/wp-login.php');                                      // sets the wordpress_test_cookie
    return $c->post('/wp-login.php', array_merge(['log' => $user, 'pwd' => $pass, 'wp-submit' => 'Log In', 'redirect_to' => '/wp-admin/', 'testcookie' => '1'], $work));
}

function ta_post_id(WpSite $s): int
{
    return (int)$s->wp('return url_to_postid(home_url("/hello-pow/"));');
}

function ta_comment_count(WpSite $s, int $pid): int
{
    return (int)$s->wp('return (int)get_comments(["count" => true, "post_id" => ' . $pid . ', "status" => "all"]);');
}

/** Attributes of the action.js <script> tag as a browser would read them. @return array<string,string> */
function ta_script_attrs(string $html): array
{
    if (!preg_match('/<script id="pow-shield-action-js"([^>]*)><\/script>/', $html, $m)) {
        return [];
    }
    preg_match_all('/\s(src|data-[a-z-]+)="([^"]*)"/', $m[1], $a, PREG_SET_ORDER);
    $out = [];
    foreach ($a as $x) {
        $out[$x[1]] = html_entity_decode($x[2], ENT_QUOTES);
    }
    return $out;
}

T::test('login (enforce): the work is checked BEFORE the password - no work, replayed work, another account\'s work, tampered work never reach a credential check', function () {
    tw_site(['AB_ACTION_MODE_LOGIN' => 'enforce'], function (WpSite $s) {
        $c = ta_client($s);
        // 1. no work at all, valid credentials
        $r = ta_login($c, 'alice', 'AlicePass-456!');
        T::eq(403, $r['status'], 'refused: ' . substr(strip_tags($r['body']), 0, 200));
        T::contains('Verification failed', $r['body']);
        T::ok(!tg_logged_in($c), 'not logged in although the password was right');
        T::eq(0, $s->spyCount('check_password'), 'the password was never hashed or compared');
        // 2. unknown user, no work: the same visible message (no enumeration through the PoW layer)
        $r2 = ta_login($c, 'no-such-user', 'x');
        T::eq(403, $r2['status']);
        T::contains('Verification failed', $r2['body']);
        T::notContains('Invalid username', $r2['body']);
        T::notContains('incorrect', $r2['body']);
        // 3. valid work + wrong password: the PoW layer lets it through, WordPress says what it always says
        $w = ta_work($c, 'login', 'alice');
        $r3 = ta_login($c, 'alice', 'wrong-password', $w);
        T::contains('login_error', $r3['body']);
        T::notContains('Verification failed', $r3['body']);
        T::eq(1, $s->spyCount('check_password'), 'now the password check ran (positive control)');
        // 4. replay of the SAME work: refused, the password is not checked again
        $r4 = ta_login($c, 'alice', 'AlicePass-456!', $w);
        T::contains('Verification failed', $r4['body']);
        T::ok(!tg_logged_in($c));
        T::eq(1, $s->spyCount('check_password'), 'replay: no credential check');
        // 5. work fetched for another account
        $r5 = ta_login($c, 'alice', 'AlicePass-456!', ta_work($c, 'login', 'bob'));
        T::contains('Verification failed', $r5['body']);
        T::ok(!tg_logged_in($c));
        // 6. tampered token (signature)
        $t = ta_work($c, 'login', 'alice');
        $t['pow_token'] = substr($t['pow_token'], 0, -3) . (substr($t['pow_token'], -3) === 'AAA' ? 'BBB' : 'AAA');
        $r6 = ta_login($c, 'alice', 'AlicePass-456!', $t);
        T::contains('Verification failed', $r6['body']);
        // 7. a challenge for another ACTION
        $r7 = ta_login($c, 'alice', 'AlicePass-456!', ta_work($c, 'comment'));
        T::contains('Verification failed', $r7['body']);
        T::eq(1, $s->spyCount('check_password'), 'none of the refused attempts reached the password check');
        // 8. the real thing
        $ok = ta_login($c, 'alice', 'AlicePass-456!', ta_work($c, 'login', 'alice'));
        T::eq(302, $ok['status'], substr(strip_tags($ok['body']), 0, 200));
        T::ok(tg_logged_in($c));
        T::eq(2, $s->spyCount('check_password'));
        foreach (['missing', 'replay', 'account-mismatch', 'sig', 'action-mismatch'] as $why) {
            T::ok(count($s->logWhy($why)) >= 1, "reason code '$why' logged (" . implode(',', array_unique(array_column($s->log(), 'why'))) . ')');
        }
        // the log never contains the account name or the password
        $raw = json_encode($s->log());
        T::notContains('alice', $raw);
        T::notContains('AlicePass', $raw);
    });
});

T::test('login: difficulty rises with failures per address and per HASHED account - identically for existing and unknown accounts; a stale cheap challenge is refused', function () {
    tw_site(['AB_ACTION_MODE_LOGIN' => 'enforce'], function (WpSite $s) {
        $run = function (string $user, string $ip) use ($s): array {
            $c = ta_client($s, $ip);
            $base = (int)ta_challenge($c, 'login', $user)['bits'];
            $stale = ta_work($c, 'login', $user);                          // fetched while the difficulty is still the base
            for ($i = 0; $i < 3; $i++) {
                ta_login($c, $user, 'wrong-' . $i, ta_work($c, 'login', $user));
            }
            return [$base, (int)ta_challenge($c, 'login', $user)['bits'], $c, $stale];
        };
        [$b1, $a1, $c1, $stale1] = $run('alice', '198.51.100.31');
        [$b2, $a2] = $run('no-such-user', '198.51.100.32');
        T::eq(8, $b1, 'base difficulty (fast test profile)');
        T::eq($b1, $b2);
        T::ok($a1 > $b1, "three failures raised the difficulty ($b1 -> $a1)");
        T::eq($a1, $a2, 'an unknown account escalates exactly like a real one: no enumeration oracle');
        T::ok($a1 <= 24, 'capped');
        // a challenge fetched before the burst is too cheap NOW (difficulty is re-evaluated at verification)
        $r = ta_login($c1, 'alice', 'AlicePass-456!', $stale1);
        T::contains('Verification failed', $r['body']);
        T::ok(!tg_logged_in($c1));
        T::ok(count($s->logWhy('insufficient')) >= 1, 'reason insufficient');
        // the legitimate owner pays the raised price once, and a success gives the ACCOUNT its normal difficulty back
        $ok = ta_login($c1, 'alice', 'AlicePass-456!', ta_work($c1, 'login', 'alice'));
        T::eq(302, $ok['status']);
        $c3 = ta_client($s, '198.51.100.33');
        $other = (int)ta_challenge($c3, 'login', 'alice')['bits'];
        T::eq($b1, $other, 'account counters reset by the success (and nothing recorded for the new address)');
    });
});

T::test('login: opt-in soft lock-out pauses an account after repeated failures, with the same generic message', function () {
    tw_site(['AB_ACTION_MODE_LOGIN' => 'enforce', 'AB_ACTION_LOCKOUT' => '1', 'AB_LOCKOUT_FAILS' => '3', 'AB_LOCKOUT_SECONDS' => '60'], function (WpSite $s) {
        $c = ta_client($s);
        for ($i = 0; $i < 3; $i++) {
            ta_login($c, 'bob', 'nope-' . $i, ta_work($c, 'login', 'bob'));
        }
        $before = $s->spyCount('check_password');
        $r = ta_login($c, 'bob', 'BobPass-789!', ta_work($c, 'login', 'bob'));       // the RIGHT password, valid work
        T::contains('Verification failed', $r['body'], 'locked: the generic message, not "account locked"');
        T::ok(!tg_logged_in($c));
        T::eq($before, $s->spyCount('check_password'), 'the password was not checked while locked');
        T::ok(count($s->logWhy('locked')) >= 1);
        // another account is not affected
        $a = ta_login($c, 'alice', 'AlicePass-456!', ta_work($c, 'login', 'alice'));
        T::eq(302, $a['status']);
    });
});

T::test('modes: monitor (the default) evaluates and logs but never rejects; off removes the script and the challenge', function () {
    tw_site([], function (WpSite $s) {
        $c = ta_client($s);
        $page = $c->get('/wp-login.php');
        T::ok(isset(ta_script_attrs($page['body'])['src']), 'monitor still loads action.js: the form must carry work so the log shows what would be rejected');
        $r = ta_login($c, 'alice', 'AlicePass-456!');                       // no work at all
        T::eq(302, $r['status'], 'monitor never rejects');
        T::ok(tg_logged_in($c));
        T::ok(count($s->logWhy('missing')) >= 1, 'but "missing" is logged: this request WOULD have been refused');
    });
    tw_site(['AB_ACTION_MODE_LOGIN' => 'off', 'AB_ACTION_MODE_REGISTER' => 'off', 'AB_ACTION_MODE_RESET' => 'off', 'AB_ACTION_MODE_COMMENT' => 'off', 'AB_ACTION_MODE_SEARCH' => 'off'], function (WpSite $s) {
        $c = ta_client($s);
        T::eq([], ta_script_attrs($c->get('/wp-login.php')['body']), 'no script at all when every action is off');
        T::eq(true, ta_challenge($c, 'login')['skip'] ?? false, 'the endpoint says "nothing to solve"');
        T::eq(302, ta_login($c, 'alice', 'AlicePass-456!')['status']);
        T::eq([], $s->logWhy('missing'));
    });
});

T::test('challenge endpoint: POST only, no cross-site, unknown actions refused, rate limited, reachable without a pass, bound to the pass cookie when there is one', function () {
    tw_site(['AB_ACTION_CHALLENGE_RATE' => '8'], function (WpSite $s) {
        $anon = new Client($s->port, '198.51.100.50');
        $r = ta_challenge($anon, 'login', 'alice');
        T::eq(200, $r['_status'], 'own action: reachable without a pass (the form page itself is gated)');
        T::eq('login', $r['action']);
        T::ok(($r['exp'] - time()) <= 121, 'at most 120 s');
        T::eq('sha256', $r['ph']);
        $p = iw_pass($r['token']);
        T::eq('', (string)($p['cid'] ?? ''), 'no pass cookie: the challenge cannot be bound to a cookie id');
        $with = ta_client($s, '198.51.100.51');
        $p2 = iw_pass(ta_challenge($with, 'login')['token']);
        T::eq(iw_pass($with->jar['abp'])['cid'], $p2['cid'] ?? null, 'with a pass cookie the challenge carries its id');
        $p3 = iw_pass(ta_challenge($with, 'login', 'alice')['token']);
        T::ok(($p3['ah'] ?? '') !== '' && !str_contains(json_encode($p3), 'alice'), 'the account is bound as an HMAC tag only, never as plaintext');
        T::eq(405, $anon->get(TA_EP)['status'], 'GET refused');
        $x = $anon->post(TA_EP, ['pow_act' => 'login'], ['Sec-Fetch-Site' => 'cross-site', 'Accept' => 'application/json']);
        T::eq(403, $x['status'], 'cross-site refused');
        T::eq(400, $anon->post(TA_EP, ['pow_act' => 'nonsense'], ['Accept' => 'application/json'])['status'], 'unknown action');
        T::eq(400, $anon->post(TA_EP, [], ['Accept' => 'application/json'])['status'], 'no action');
        // the "action" POST field of 3.0 clients is NOT the action here (it would collide with admin-ajax's own dispatch)
        $legacy = $with->post(TA_EP, ['action' => 'login'], ['Accept' => 'application/json']);
        T::eq(400, $legacy['status'], 'admin-ajax then dispatches "login", which does not exist');
        T::notContains('"token"', $legacy['body']);
        $codes = [];
        $f = new Client($s->port, '198.51.100.60');
        for ($i = 0; $i < 10; $i++) {
            $codes[] = $f->post(TA_EP, ['pow_act' => 'login'], ['Accept' => 'application/json'])['status'];
        }
        T::ok(in_array(429, $codes, true), 'per-address rate limit: ' . implode(',', $codes));
        T::eq(200, $codes[0]);
    });
});

T::test('registration (enforce): no work = no user; with work the user is created; every attempt raises the price', function () {
    tw_site(['AB_ACTION_MODE_REGISTER' => 'enforce'], function (WpSite $s) {
        $s->wp('update_option("users_can_register", 1); return true;');
        $c = ta_client($s);
        $c->get('/wp-login.php?action=register');
        $post = ['user_login' => 'newbie', 'user_email' => 'newbie@example.org', 'wp-submit' => 'Register'];
        $r = $c->post('/wp-login.php?action=register', $post);
        T::eq(403, $r['status'], substr(strip_tags($r['body']), 0, 200));
        T::contains('Verification failed', $r['body']);
        T::eq(false, $s->wp('return (bool)get_user_by("login", "newbie");'), 'no user without work');
        $base = (int)ta_challenge($c, 'register', 'newbie')['bits'];
        $ok = $c->post('/wp-login.php?action=register', $post + ta_work($c, 'register', 'newbie'));
        T::eq(302, $ok['status'], substr(strip_tags($ok['body']), 0, 300));
        T::contains('checkemail=registered', $ok['headers']['location'][0] ?? '');
        T::eq(true, $s->wp('return (bool)get_user_by("login", "newbie");'), 'user created with valid work');
        $after = (int)ta_challenge($c, 'register', 'other')['bits'];
        T::ok($after > $base, "the next registration from this address costs more ($base -> $after)");
        // replay
        $again = $c->post('/wp-login.php?action=register', ['user_login' => 'newbie2', 'user_email' => 'newbie2@example.org', 'wp-submit' => 'Register'] + ta_work($c, 'register', 'other'));
        T::contains('Verification failed', $again['body'], 'work fetched for account "other" cannot register "newbie2"');
        T::eq(false, $s->wp('return (bool)get_user_by("login", "newbie2");'));
    });
});

T::test('password reset (enforce): no work = no reset key and no mail; with work WordPress proceeds', function () {
    tw_site(['AB_ACTION_MODE_RESET' => 'enforce'], function (WpSite $s) {
        $c = ta_client($s);
        $c->get('/wp-login.php?action=lostpassword');
        $r = $c->post('/wp-login.php?action=lostpassword', ['user_login' => 'alice', 'redirect_to' => '', 'wp-submit' => 'Get New Password']);
        T::eq(403, $r['status']);
        T::contains('Verification failed', $r['body']);
        T::eq('', $s->wp('return (string)get_user_by("login", "alice")->user_activation_key;'), 'no reset key was generated');
        $ok = $c->post('/wp-login.php?action=lostpassword', ['user_login' => 'alice', 'redirect_to' => '', 'wp-submit' => 'Get New Password'] + ta_work($c, 'reset', 'alice'));
        T::notContains('Verification failed', $ok['body']);
        T::ok($s->wp('return (string)get_user_by("login", "alice")->user_activation_key;') !== '', 'with work WordPress generated the reset key (mail delivery is not part of the test)');
    });
});

T::test('comments (enforce): the comment form AND the REST API need work; none = nothing stored', function () {
    tw_site(['AB_ACTION_MODE_COMMENT' => 'enforce', 'WPT_REST_ANON_COMMENTS' => '1'], function (WpSite $s) {
        $pid = ta_post_id($s);
        T::ok($pid > 0, 'test post exists');
        $c = new Client($s->port);
        $c->passGate('/hello-pow/');
        $fields = ['comment_post_ID' => (string)$pid, 'author' => 'Visitor', 'email' => 'visitor@example.org', 'url' => '', 'comment' => 'A comment from a human', 'comment_parent' => '0', 'submit' => 'Post Comment'];
        $r = $c->post('/wp-comments-post.php', $fields);
        T::eq(403, $r['status'], substr(strip_tags($r['body']), 0, 200));
        T::contains('Verification failed', $r['body']);
        T::eq(0, ta_comment_count($s, $pid), 'nothing stored without work');
        $ok = $c->post('/wp-comments-post.php', $fields + ta_work($c, 'comment'));
        T::eq(302, $ok['status'], substr(strip_tags($ok['body']), 0, 300));
        T::eq(1, ta_comment_count($s, $pid), 'stored with work');
        // a second comment with fresh work is stored; replaying that work is refused
        $w = ta_work($c, 'comment');
        $two = $c->post('/wp-comments-post.php', array_merge($fields, ['comment' => 'Second comment, valid work']) + $w);
        T::eq(302, $two['status'], substr(strip_tags($two['body']), 0, 300));
        T::eq(2, ta_comment_count($s, $pid));
        $rep = $c->post('/wp-comments-post.php', array_merge($fields, ['comment' => 'Third comment, replayed work']) + $w);
        T::eq(403, $rep['status'], 'replayed work refused');
        T::eq(2, ta_comment_count($s, $pid), 'and nothing stored');
        // REST: anonymous comments are off in WordPress by default; with them on, the work travels in X-PoW-Token / X-PoW-Counter headers
        $c->accept = 'application/json';
        $rest = ['post' => (string)$pid, 'content' => 'REST comment without work', 'author_name' => 'Bot', 'author_email' => 'bot@example.org'];
        $r1 = $c->post('/wp-json/wp/v2/comments', $rest);
        T::eq(403, $r1['status'], 'REST comment without work refused: ' . substr($r1['body'], 0, 200));
        T::contains('Verification failed', $r1['body']);
        T::eq(2, ta_comment_count($s, $pid), 'nothing stored over REST without work');
        $w2 = ta_work($c, 'comment');
        $r2 = $c->post('/wp-json/wp/v2/comments', array_merge($rest, ['content' => 'REST comment with work']), ['X-PoW-Token' => $w2['pow_token'], 'X-PoW-Counter' => $w2['pow_counter']]);
        T::eq(201, $r2['status'], 'REST comment with work in the headers is accepted: ' . substr($r2['body'], 0, 200));
        T::eq(3, ta_comment_count($s, $pid));
        $r3 = $c->post('/wp-json/wp/v2/comments', array_merge($rest, ['content' => 'REST comment replaying the work']), ['X-PoW-Token' => $w2['pow_token'], 'X-PoW-Counter' => $w2['pow_counter']]);
        T::eq(403, $r3['status'], 'REST replay refused');
        T::eq(3, ta_comment_count($s, $pid));
    });
});

T::test('search over REST: ?search= on any anonymous collection needs work, sent in headers', function () {
    tw_site(['AB_ACTION_MODE_SEARCH' => 'enforce'], function (WpSite $s) {
        $c = new Client($s->port);
        $c->passGate('/');
        $c->accept = 'application/json';
        foreach (['/wp-json/wp/v2/posts?search=unicorn', '/wp-json/wp/v2/users?search=admin', '/wp-json/wp/v2/search?search=unicorn', '/?rest_route=/wp/v2/posts&search=unicorn'] as $u) {
            $r = $c->get($u);
            T::eq(403, $r['status'], "$u needs work: " . substr($r['body'], 0, 160));
            T::contains('Verification failed', $r['body']);
            T::notContains('Searchable-unicorn-text', $r['body']);
        }
        T::eq(200, $c->get('/wp-json/wp/v2/posts')['status'], 'a listing without ?search= is not a search');
        $w = ta_work($c, 'search');
        $ok = $c->get('/wp-json/wp/v2/posts?search=unicorn', ['X-PoW-Token' => $w['pow_token'], 'X-PoW-Counter' => $w['pow_counter']]);
        T::eq(200, $ok['status'], substr($ok['body'], 0, 200));
        T::contains('hello-pow', $ok['body']);
        $again = $c->get('/wp-json/wp/v2/posts?search=unicorn', ['X-PoW-Token' => $w['pow_token'], 'X-PoW-Counter' => $w['pow_counter']]);
        T::eq(403, $again['status'], 'every REST search is paid for: replay refused');
    });
});

T::test('search (enforce): the work is checked BEFORE the search query runs; an interstitial solves it for browsers; later pages of a paid search are free', function () {
    tw_site(['AB_ACTION_MODE_SEARCH' => 'enforce'], function (WpSite $s) {
        $c = new Client($s->port);
        $c->passGate('/');
        // 1. no work: interstitial (HTML), the query never ran
        $r = $c->get('/?s=unicorn&post_type=post');
        T::eq(200, $r['status']);
        T::contains('data-pow-action="search"', $r['body']);
        T::contains('data-pow-autosubmit', $r['body'], 'first visit: the interstitial runs the check by itself');
        T::contains('name="s" value="unicorn"', $r['body'], 'the search is preserved');
        T::contains('name="post_type" value="post"', $r['body'], 'and every other query variable');
        T::notContains('Searchable-unicorn-text', $r['body'], 'no results leaked');
        T::eq(0, $s->spyCount('search-query'), 'WP_Query never ran for the refused search');
        T::contains('noindex', $r['headers']['x-robots-tag'][0] ?? '');
        $attrs = ta_script_attrs($r['body']);
        T::eq('pow_act', $attrs['data-action-param'] ?? null);
        // 2. non-browsers: 403 JSON
        $c->accept = '*/*';
        $j = $c->get('/?s=unicorn');
        T::eq(403, $j['status']);
        T::contains('pow-required', $j['body']);
        $c->accept = 'text/html';
        // 3. an empty search lists everything: gated like any other
        T::contains('data-pow-action="search"', $c->get('/?s=')['body'], 'empty search is gated too');
        T::eq(0, $s->spyCount('search-query'));
        // 4. with valid work the search runs and shows its results
        $w = ta_work($c, 'search');
        $q = '/?s=unicorn&pow_action=search&pow_token=' . rawurlencode($w['pow_token']) . '&pow_counter=' . $w['pow_counter'];
        $ok = $c->get($q);
        T::contains('Searchable-unicorn-text', $ok['body'], 'results shown');
        T::eq(1, $s->spyCount('search-query:unicorn'), 'the query ran exactly once');
        // 5. replay: refused again, and this time the page does NOT auto-submit (no loop) but says so
        $rep = $c->get($q);
        T::contains('data-pow-action="search"', $rep['body']);
        T::notContains('data-pow-autosubmit', $rep['body'], 'a failed attempt never loops');
        T::contains('Verification failed', $rep['body']);
        T::eq(1, $s->spyCount('search-query:unicorn'));
        // 6. page 2 of the PAID search needs no new work; page 2 of another search does
        $p2 = $c->get('/?s=unicorn&paged=2');
        T::notContains('data-pow-action="search"', $p2['body'], 'paging through paid results');
        T::contains('data-pow-action="search"', $c->get('/?s=other&paged=2')['body'], 'a different term needs its own work');
        T::eq(0, $s->spyCount('search-query:other'));
        // 7. pretty search URLs are the same request for WordPress
        T::contains('data-pow-action="search"', $c->get('/search/unicorn/')['body']);
        $w3 = ta_work($c, 'search');
        $pretty = $c->get('/search/unicorn/?pow_action=search&pow_token=' . rawurlencode($w3['pow_token']) . '&pow_counter=' . $w3['pow_counter']);
        T::contains('Searchable-unicorn-text', $pretty['body']);
        // 8. ordinary pages are not searches
        T::contains('Searchable-unicorn-text', $c->get('/hello-pow/')['body']);
    });
    tw_site([], function (WpSite $s) {                                   // default: monitor
        $c = new Client($s->port);
        $c->passGate('/');
        $r = $c->get('/?s=unicorn');
        T::contains('Searchable-unicorn-text', $r['body'], 'monitor mode never refuses');
        T::ok(count($s->logWhy('missing')) >= 1, 'but logs that work was missing');
    });
});

T::test('the forms get action.js with a CSP-friendly configuration (no inline script); logged-in users and disabled actions get nothing', function () {
    tw_site(['AB_ACTION_MODE_LOGIN' => 'enforce'], function (WpSite $s) {
        $c = ta_client($s);
        $a = ta_script_attrs($c->get('/wp-login.php')['body']);
        T::contains('/wp-content/plugins/pow-shield/assets/js/action.js', $a['src'] ?? '');
        T::eq('/wp-admin/admin-ajax.php?action=pow_shield_action', $a['data-endpoint'] ?? '');
        T::contains('/assets/js/solver.js', $a['data-solver'] ?? '');
        T::eq('pow_act', $a['data-action-param'] ?? '');
        $forms = json_decode($a['data-forms'] ?? '[]', true);
        $by = [];
        foreach ($forms as $f) {
            $by[$f['action']] = $f;
        }
        T::eq(['#loginform', 'log'], [$by['login']['selector'] ?? null, $by['login']['account'] ?? null]);
        T::eq(['#registerform', 'user_login'], [$by['register']['selector'] ?? null, $by['register']['account'] ?? null]);
        T::eq(['#lostpasswordform', 'user_login'], [$by['reset']['selector'] ?? null, $by['reset']['account'] ?? null]);
        T::notContains('<script>window.PowActionForms', $c->get('/wp-login.php')['body'], 'no inline script: works under a strict CSP');

        // the front end: comment + search forms, for visitors only
        $page = $c->get('/hello-pow/');
        $fa = ta_script_attrs($page['body']);
        $ff = json_decode($fa['data-forms'] ?? '[]', true);
        $sel = array_column($ff, 'selector', 'action');
        T::eq('#commentform', $sel['comment'] ?? null);
        T::contains('role="search"', $sel['search'] ?? '');
        T::eq('', $ff[0]['account'] ?? 'x', 'comment and search forms bind no account');
        // (login mode is enforce on this site: log in WITH work)
        $in2 = ta_client($s, '198.51.100.10');
        ta_login($in2, 'alice', 'AlicePass-456!', ta_work($in2, 'login', 'alice'));
        T::ok(tg_logged_in($in2));
        T::eq([], ta_script_attrs($in2->get('/hello-pow/')['body']), 'a logged-in user gets no action.js');
    });
});

T::test('action.js (the real script, in a DOM stub) configured by the markup this plugin prints produces work WordPress accepts', function () {
    if (Tools::node() === null) {
        T::skip('node not found');
    }
    tw_site(['AB_ACTION_MODE_LOGIN' => 'enforce'], function (WpSite $s) {
        $c = ta_client($s);
        $attrs = ta_script_attrs($c->get('/wp-login.php')['body']);
        $forms = json_decode($attrs['data-forms'], true);
        $login = array_values(array_filter($forms, static fn($f) => $f['action'] === 'login'));
        T::eq(1, count($login));
        $attrs['data-forms'] = json_encode($login);                  // the stub has ONE form object; a browser has one per selector
        $ch = ta_challenge($c, 'login', 'alice');
        $f = tempnam(sys_get_temp_dir(), 'abch');
        file_put_contents($f, json_encode($ch));
        putenv('AB_STUB_ATTRS=' . json_encode($attrs));
        putenv('AB_STUB_FIELDS=' . json_encode(['log' => 'alice', 'pwd' => 'AlicePass-456!']));
        $out = [];
        exec('"' . Tools::node() . '" ' . escapeshellarg(dirname(__DIR__) . '/js/action-check.js') . ' ' . escapeshellarg($f) . ' worker 2>&1', $out);
        putenv('AB_STUB_ATTRS');
        putenv('AB_STUB_FIELDS');
        @unlink($f);
        $j = json_decode(implode("\n", $out), true);
        T::ok(is_array($j), 'node output: ' . implode("\n", $out));
        T::eq('/wp-admin/admin-ajax.php?action=pow_shield_action', $j['fetched']['url'], 'the script posts to the plugin endpoint');
        parse_str($j['fetched']['body'], $body);
        T::eq(['pow_act' => 'login', 'acct' => 'alice'], $body, 'the request carries pow_act (not "action") and the account the form shows');
        T::eq('login', $j['action']);
        T::contains('/assets/js/solver.js', $j['workerUrls'][0] ?? '', 'the Web Worker solver URL comes from the markup');
        // the request the script sent is a request the endpoint understands ...
        T::eq(true, ta_challenge($c, $body['pow_act'], $body['acct'])['ok'] ?? false);
        // ... and the work the script computed logs alice in
        $r = ta_login($c, 'alice', 'AlicePass-456!', ['pow_token' => $j['token'], 'pow_counter' => $j['counter']]);
        T::eq(302, $r['status'], substr(strip_tags($r['body']), 0, 200));
        T::ok(tg_logged_in($c), 'browser-side work accepted by WordPress');
    });
});

T::test('the login choke point holds against other plugins: whatever later authenticate filters return, a refused request cannot log in', function () {
    tw_site(['AB_ACTION_MODE_LOGIN' => 'enforce'], function (WpSite $s) {
        // a hostile / buggy plugin that authenticates everybody at priority 999
        $in = $s->wp('
            Pow_Shield_Settings::boot();
            $_SERVER["REQUEST_METHOD"] = "POST";
            $_SERVER["REQUEST_URI"] = "/wp-login.php";
            $_SERVER["REMOTE_ADDR"] = "198.51.100.77";
            add_filter("authenticate", static function () { return get_user_by("login", "alice"); }, 999, 3);
            Pow_Shield_Actions::init();
            $u = wp_authenticate("alice", "wrong");
            return $u instanceof WP_Error ? $u->get_error_code() : "authenticated";
        ');
        T::eq('pow_shield_failed', $in, 'a later filter that returns a user is overridden: ' . json_encode($in));
    });
});
