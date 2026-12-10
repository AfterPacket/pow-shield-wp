<?php
declare(strict_types=1);

T::suite('Gate (real WordPress)');

/** True when the response is the PoW challenge page. */
function tg_challenge(array $r): bool
{
    return $r['status'] === 200 && strpos($r['body'], 'pow_shield_verify') !== false;
}

/** True when the real WordPress front end answered (not the gate). */
function tg_wp(array $r): bool
{
    return strpos($r['body'], 'pow_shield_verify') === false && in_array($r['status'], [200, 404], true) && (strpos($r['body'], 'wp-content') !== false || strpos($r['body'], 'wp-includes') !== false || strpos($r['body'], '<html') !== false);
}

/** Log in through wp-login.php (the gate first, then credentials).  Returns the login response. */
function tg_login(Client $c, string $user, string $pass): array
{
    if (!isset($c->jar['abp'])) {
        $c->passGate('/wp-login.php');
    }
    $c->get('/wp-login.php');                                      // sets wordpress_test_cookie
    return $c->post('/wp-login.php', ['log' => $user, 'pwd' => $pass, 'wp-submit' => 'Log In', 'redirect_to' => '/wp-admin/', 'testcookie' => '1']);
}

function tg_logged_in(Client $c): bool
{
    foreach (array_keys($c->jar) as $k) {
        if (strpos($k, 'wordpress_logged_in_') === 0) {
            return true;
        }
    }
    return false;
}

T::test('(i) normal human flow on a real site: challenge -> solve -> admin-ajax verify -> cookie -> the real page', function () {
    tw_site([], function (WpSite $s) {
        $c = new Client($s->port);
        $t0 = microtime(true);
        $r = $c->get('/hello-pow/');
        T::ok(tg_challenge($r), 'challenge for a visitor');
        T::eq(8, Client::parseChallenge($r['body'])['bits'], 'tier 0 (fast test profile)');
        $v = $c->solve($r['body'], '/hello-pow/');
        T::eq(200, $v['status'], $v['body']);
        T::contains('"ok":true', $v['body']);
        T::contains('"to":"\/hello-pow\/"', $v['body']);
        $cookie = $v['headers']['set-cookie'][0] ?? '';
        T::ok(strncmp($c->jar['abp'] ?? '', 'v3.', 3) === 0, 'v3 cookie issued: ' . $cookie);
        T::ok(stripos($cookie, 'HttpOnly') !== false && stripos($cookie, 'SameSite=Lax') !== false, $cookie);
        T::ok(stripos($cookie, 'domain=') === false, 'host-only cookie for an IP / localhost site');
        $page = $c->get('/hello-pow/');
        T::eq(200, $page['status']);
        T::contains('Searchable-unicorn-text', $page['body'], 'the real WordPress post is served after the pass');
        T::notContains('pow_shield_verify', $page['body']);
        T::ok((microtime(true) - $t0) < 5.0, 'human flow within 5 s');
        T::$report['WordPress human flow'] = sprintf('challenge -> solve -> verify -> page: %.0f ms on a real WordPress %s site', (microtime(true) - $t0) * 1000, 'install');
    });
});

T::test('(a) forged cookies never pass the PHP gate: random MAC, tampered payload, foreign secret, wrong type, v2/v1 shapes, alg=none', function () {
    tw_site([], function (WpSite $s) {
        $good = new Client($s->port);
        $good->passGate('/');
        [$v, $p64, $sig] = explode('.', $good->jar['abp']);
        $payload = json_decode(PowUtil::b64d($p64), true);
        $forge = [
            'random mac' => 'v3.' . $p64 . '.' . PowUtil::b64e(random_bytes(32)),
            'tampered payload' => 'v3.' . PowUtil::b64e(json_encode(array_merge($payload, ['cid' => PowUtil::id(), 'exp' => time() + 99999999]))) . '.' . $sig,
            'alg none' => 'v3.' . PowUtil::b64e(json_encode(array_merge($payload, ['alg' => 'none']))) . '.',
            'v2 shape' => 'v2.' . $p64 . '.' . $sig,
            'v1 shape (1.x plugin accepted v2 only; the old Apache regex 4-part)' => '1700000000.1700021600.' . PowUtil::b64e(random_bytes(16)) . '.' . PowUtil::b64e(random_bytes(32)),
        ];
        PowConfig::override(['AB_POW_SECRET' => bin2hex(random_bytes(32))]);
        PowKeys::resetCache();
        $forge['attacker secret'] = PowToken::issue('pass', $payload, 3600);
        $forge['challenge token as cookie'] = PowToken::issue('chal', ['jti' => PowUtil::id()], 60);
        T::reset();
        foreach ($forge as $name => $val) {
            $c = new Client($s->port);
            $c->jar['abp'] = $val;
            $r = $c->get('/hello-pow/');
            T::ok(tg_challenge($r), "forged cookie '$name' must be challenged, got {$r['status']}");
            T::notContains('Searchable-unicorn-text', $r['body']);
        }
        T::ok(tg_wp($good->get('/hello-pow/')) && strpos($good->get('/hello-pow/')['body'], 'Searchable-unicorn-text') !== false, 'the genuine cookie still works');
        T::ok(count($s->logWhy('cookie-sig')) >= 2 && count($s->logWhy('cookie-typ')) >= 1 && count($s->logWhy('cookie-alg')) >= 1, 'reason codes logged');
    });
});

T::test('(b) challenge tokens are single use and bound: replay, other network, other UA, tampered bits, cookie-as-token', function () {
    tw_site([], function (WpSite $s) {
        $c = new Client($s->port, '198.51.100.7');
        $ch = Client::parseChallenge($c->get('/')['body']);
        $counter = Solver::solve($ch['token'], $ch['bits']);
        $post = ['token' => $ch['token'], 'counter' => (string)$counter, 'next' => '/'];
        $ok = $c->post($c->verifyPath, $post);
        T::contains('"ok":true', $ok['body']);
        $replay = (new Client($s->port, '198.51.100.7'))->post($c->verifyPath, $post);
        T::eq(400, $replay['status']);
        T::contains('"error":"replay"', $replay['body']);
        T::ok(!isset($replay['headers']['set-cookie']) || strpos(implode(';', $replay['headers']['set-cookie']), 'abp=v3') === false, 'no cookie on replay');

        $a = new Client($s->port, '198.51.100.20');
        $ch2 = Client::parseChallenge($a->get('/')['body']);
        $cnt2 = Solver::solve($ch2['token'], $ch2['bits']);
        $b = new Client($s->port, '203.0.113.77');
        T::contains('"error":"ip-bind"', $b->post($b->verifyPath, ['token' => $ch2['token'], 'counter' => (string)$cnt2, 'next' => '/'])['body'], 'fetched on one network, used from another');
        T::contains('"ok":true', $a->post($a->verifyPath, ['token' => $ch2['token'], 'counter' => (string)$cnt2, 'next' => '/'])['body'], 'the rightful owner can still use it');

        $u = new Client($s->port, '198.51.100.30');
        $ch3 = Client::parseChallenge($u->get('/')['body']);
        $u->ua = 'python-requests/2.31';
        T::contains('"error":"ua-mismatch"', $u->post($u->verifyPath, ['token' => $ch3['token'], 'counter' => (string)Solver::solve($ch3['token'], $ch3['bits']), 'next' => '/'])['body']);

        $t = new Client($s->port, '198.51.100.40');
        $ch4 = Client::parseChallenge($t->get('/')['body']);
        [$v, $p64, $sg] = explode('.', $ch4['token']);
        $pl = json_decode(PowUtil::b64d($p64), true);
        $pl['bits'] = 1;
        T::contains('"error":"sig"', $t->post($t->verifyPath, ['token' => 'v3.' . PowUtil::b64e(json_encode($pl)) . '.' . $sg, 'counter' => '1', 'next' => '/'])['body']);
        T::contains('"error":"typ"', $t->post($t->verifyPath, ['token' => $c->jar['abp'], 'counter' => '1', 'next' => '/'])['body']);
        T::contains('"error":"method"', $t->get($t->verifyPath)['body']);
    });
});

T::test('(c) a cookie replayed from another network prefix is re-challenged one tier higher, not banned', function () {
    tw_site([], function (WpSite $s) {
        $a = new Client($s->port, '198.51.100.7');
        $a->passGate('/');
        $same = new Client($s->port, '198.51.100.201');
        $same->jar['abp'] = $a->jar['abp'];
        T::ok(!tg_challenge($same->get('/hello-pow/')), 'same /24 keeps working');
        $other = new Client($s->port, '203.0.113.9');
        $other->jar['abp'] = $a->jar['abp'];
        $r = $other->get('/hello-pow/');
        T::ok(tg_challenge($r));
        T::eq(9, Client::parseChallenge($r['body'])['bits'], 'tier 1');
        T::contains('"ok":true', $other->solve($r['body'], '/hello-pow/')['body']);
        T::ok(!tg_challenge($other->get('/hello-pow/')), 'solving re-binds the pass to the new network');
        T::ok(count($s->logWhy('ipb-mismatch')) >= 1);
    });
});

T::test('F7: no substring exemptions - /?x=/wp-json/, //wp-json, /WP-JSON/, %2e%2e, /x/wp-login.php.jpg, ?interim-login are all gated', function () {
    tw_site([], function (WpSite $s) {
        $c = new Client($s->port);
        $pages = ['/?x=/wp-json/', '/?x=/wp-login.php', '/?next=/xmlrpc.php', '/x/wp-login.php.jpg', '/wp-login.php.jpg', '/wp-cron.php.php', '/?interim-login=1', '/hello-pow/?rest_route=/x/wp-json/'];
        foreach ($pages as $u) {
            $r = $c->get($u);
            T::ok(tg_challenge($r), "page $u must be challenged (status {$r['status']})");
        }
        $c->accept = '*/*';
        foreach (['//wp-json/wp/v2/users', '/WP-JSON/wp/v2/users', '/wp-json/wp/v2/users', '/%2e%2e/wp-json/wp/v2/users', '/wp-json/%2e%2e/wp-json/wp/v2/users', '/?rest_route=/wp/v2/users', '/%77p-json/wp/v2/posts'] as $u) {
            $r = $c->get($u);
            T::eq(403, $r['status'], "REST $u must be gated");
            T::contains('pow-required', $r['body']);
            T::notContains('"slug"', $r['body'], 'no user data leaks');
        }
        // feeds are exempt because WordPress says so (is_feed()), not because the URL contains some text
        $c->accept = 'text/html';
        T::ok(!tg_challenge($c->get('/?feed=rss2')), 'RSS reader compatibility: feeds are exempt by default');
        T::ok(!tg_challenge($c->get('/feed/')), 'pretty feed URL');
        T::ok(tg_challenge($c->get('/hello-pow/feedback')), '"feed" as a substring of another word is not a feed');
        // wp-login.php with the old interim-login bypass parameter, and the real thing
        $c->accept = 'text/html';
        T::ok(tg_challenge($c->get('/wp-login.php?interim-login=1')), 'interim-login is not a bypass any more');
        T::ok(tg_challenge($c->get('/wp-login.php')), 'wp-login.php is gated');
        T::ok(tg_challenge($c->get('/wp-login.php?action=register')), 'registration screen too');
    });
});

T::test('F7: REST, admin-ajax, XML-RPC, POST and cron are no longer blanket-exempt; only exact, named exceptions remain', function () {
    tw_site([], function (WpSite $s) {
        $c = new Client($s->port);
        $c->accept = '*/*';
        T::eq(403, $c->get('/wp-json/wp/v2/posts')['status'], 'REST gated');
        T::eq(403, $c->post('/wp-admin/admin-ajax.php', ['action' => 'heartbeat'])['status'], 'admin-ajax gated (wp_ajax_nopriv_* handlers)');
        T::eq(403, $c->get('/wp-admin/admin-ajax.php?action=anything')['status']);
        T::eq(403, $c->post('/xmlrpc.php', [])['status'], 'XML-RPC is gated by default (opt-in exemption only)');
        T::eq(403, $c->post('/', ['a' => 'b'])['status'], 'POST to a page');
        T::eq(403, $c->post('/hello-pow/', ['comment' => 'x'])['status']);
        $cron = $c->get('/wp-cron.php');
        T::ok($cron['status'] !== 403, 'wp-cron.php (exact path) stays reachable: ' . $cron['status']);
        T::eq(403, $c->get('/wp-cron.php/x')['status'], 'but /wp-cron.php/x is not wp-cron.php');
        // PoW Shield's own actions are reachable without a pass
        $r = $c->post('/wp-admin/admin-ajax.php?action=pow_shield_verify', ['token' => 'x', 'counter' => '1']);
        T::eq(400, $r['status'], 'verify endpoint answers itself (bad input), it is not gated');
        T::eq(405, $c->get('/wp-admin/admin-ajax.php?action=pow_shield_verify&x=1')['status'], 'GET on the verify action is answered by it (405), not gated');
        // a pass makes all of it work for a visitor
        $v = new Client($s->port);
        $v->passGate('/');
        $v->accept = '*/*';
        T::eq(200, $v->get('/wp-json/wp/v2/posts')['status'], 'with a pass REST works');
        T::eq('0', trim($v->post('/wp-admin/admin-ajax.php', ['action' => 'nonexistent_action'])['body']), 'with a pass, WordPress answers its own admin-ajax "0"');
    });
    tw_site(['AB_WP_ALLOW_XMLRPC' => '1'], function (WpSite $s) {
        $c = new Client($s->port);
        $c->accept = '*/*';
        $r = $c->post('/xmlrpc.php', []);
        T::ok($r['status'] !== 403 && strpos($r['body'], 'pow-required') === false, 'opt-in: exactly /xmlrpc.php is exempt (WordPress answers): ' . $r['status']);
        T::eq(403, $c->post('/xmlrpc.php/evil', [])['status'], 'only the exact path');
    });
});

T::test('operator exclusions are whole-segment prefixes on the canonical path; the query string never excludes', function () {
    tw_site(['AB_EXCLUDE_PATHS' => '/webhooks,/wp-json/jetpack'], function (WpSite $s) {
        $c = new Client($s->port);
        T::ok(!tg_challenge($c->get('/webhooks/stripe')), '/webhooks/stripe is excluded (WordPress answers 404)');
        T::ok(!tg_challenge($c->get('//WEBHOOKS/x')), 'canonical spelling');
        T::ok(tg_challenge($c->get('/webhooksx')), '/webhooksx is not /webhooks');
        T::ok(tg_challenge($c->get('/a/webhooks')), 'deeper occurrence');
        T::ok(tg_challenge($c->get('/?x=/webhooks/')), 'query string never excludes');
        T::ok(tg_challenge($c->get('/webhooks/../hello-pow/')), 'dot segments resolve before matching');
        $c->accept = '*/*';
        T::ok($c->get('/wp-json/jetpack/v4/module/all')['status'] !== 403, 'REST prefix exemption for a machine client');
        T::eq(403, $c->get('/wp-json/wp/v2/users')['status']);
    });
});

T::test('logged-in users skip the gate; logging in needs the pass first', function () {
    tw_site([], function (WpSite $s) {
        $c = new Client($s->port);
        $first = $c->post('/wp-login.php', ['log' => 'alice', 'pwd' => 'AlicePass-456!', 'wp-submit' => 'Log In']);
        T::ok(tg_challenge($first) || $first['status'] === 403, 'no credential check without a pass');
        $r = tg_login($c, 'alice', 'AlicePass-456!');
        T::eq(302, $r['status'], 'login succeeds once the pass is there: ' . substr($r['body'], 0, 200));
        T::ok(tg_logged_in($c));
        unset($c->jar['abp']);                                         // drop the PoW pass: the WordPress session alone is enough
        T::ok(!tg_challenge($c->get('/hello-pow/')), 'a logged-in user is never challenged');
        T::eq(200, $c->get('/wp-admin/profile.php')['status'], 'wp-admin works for the logged-in user');
        // wrong password stays a normal WordPress error (default action-PoW mode is monitor)
        $d = new Client($s->port);
        $bad = tg_login($d, 'alice', 'wrong');
        T::eq(200, $bad['status']);
        T::contains('login_error', $bad['body']);
    });
});

T::test('the challenge page: no-cache constants and headers, nonce CSP, Vary: Cookie, CDN no-store, version', function () {
    tw_site([], function (WpSite $s) {
        $r = (new Client($s->port))->get('/');
        $h = $r['headers'];
        T::eq('no-store', $h['cdn-cache-control'][0] ?? '');
        T::eq('no-store', $h['cloudflare-cdn-cache-control'][0] ?? '');
        T::eq('Cookie', $h['vary'][0] ?? '');
        T::contains('no-store', $h['cache-control'][0] ?? '');
        $csp = $h['content-security-policy'][0] ?? '';
        T::ok(preg_match("/script-src 'nonce-[A-Za-z0-9+\\/=]{20,}'/", $csp) === 1 && strpos($csp, 'unsafe-inline') === false, $csp);
        T::contains('worker-src \'self\'', $csp);
        T::contains('<meta name="generator" content="PoW Shield v3.0.0-main">', $r['body']);
        T::contains('/wp-content/plugins/pow-shield/assets/js/solver.js', $r['body']);
        T::contains('/wp-admin/admin-ajax.php?action=pow_shield_verify', str_replace('\\/', '/', $r['body']));
    });
});

T::test('W12: the page gate runs BEFORE the main query and before template_redirect handlers (WooCommerce wc-ajax, redirect plugins); the old plugin gated after both', function () {
    tw_site([], function (WpSite $s) {
        $c = new Client($s->port);
        $s->spyReset();
        foreach (['/hello-pow/', '/?s=unicorn', '/?author=1', '/?page_id=2', '/?p=1', '/category/uncategorized/', '/?wc-ajax=get_refreshed_fragments'] as $u) {
            T::ok(tg_challenge($c->get($u)), "$u is challenged");
        }
        T::eq([], $s->spy(), 'nothing ran: no WP_Query (main query), no template_redirect handler: ' . implode(',', $s->spy()));
        // positive control: with a pass both do run
        $c->passGate('/hello-pow/');
        $s->spyReset();
        T::contains('Searchable-unicorn-text', $c->get('/hello-pow/')['body']);
        T::ok($s->spyCount('main-query') === 1 && $s->spyCount('template_redirect-0') === 1, 'the spies work: ' . implode(',', $s->spy()));
    });
});

T::test('W13: REST clients that authenticate with an application password (HTTP Basic) keep working - the gate must not poison WordPress\'s current-user cache; wrong credentials and anonymous clients stay gated', function () {
    tw_site(['WP_ENVIRONMENT_TYPE' => 'local'], function (WpSite $s) {
        $pw = $s->wp('[$p] = WP_Application_Passwords::create_new_application_password(get_user_by("login", "admin")->ID, ["name" => "test"]); return $p;');
        T::ok(is_string($pw) && strlen($pw) >= 20, 'application password created');
        $basic = static fn(string $user, string $p): array => ['Authorization' => 'Basic ' . base64_encode($user . ':' . $p), 'Accept' => 'application/json'];
        $c = new Client($s->port);                                     // no pass cookie, no PoW: a machine client
        $c->accept = 'application/json';
        $r = $c->get('/wp-json/wp/v2/users/me', $basic('admin', $pw));
        T::eq(200, $r['status'], 'authenticated REST call: ' . substr($r['body'], 0, 200));
        T::contains('"slug":"admin"', $r['body']);
        $w = $c->post('/wp-json/wp/v2/posts', ['title' => 'Created over REST', 'status' => 'draft'], $basic('admin', $pw));
        T::eq(201, $w['status'], 'and it can write: ' . substr($w['body'], 0, 200));
        $q = $c->get('/?rest_route=/wp/v2/users/me', $basic('admin', $pw));
        T::eq(200, $q['status'], 'the ?rest_route= form too');
        // everything else stays gated
        T::eq(403, $c->get('/wp-json/wp/v2/users/me', $basic('admin', 'wrong-password-xxxx-xxxx'))['status'], 'wrong credentials: gated, not authenticated');
        T::eq(403, $c->get('/wp-json/wp/v2/users/me', $basic('nobody', $pw))['status'], 'unknown user: gated');
        T::eq(403, $c->get('/wp-json/wp/v2/posts')['status'], 'anonymous: gated');
        $h = new Client($s->port);
        T::ok(tg_challenge($h->get('/hello-pow/', array_merge($basic('admin', $pw), ['Accept' => 'text/html']))), 'application passwords authenticate API requests only: a page request with the same header is challenged');
        T::eq(403, $c->get('/wp-admin/admin-ajax.php?action=heartbeat', $basic('admin', $pw))['status'], 'and so is admin-ajax');
    });
});

T::test('W2: the challenge returns the visitor to where they were going - query string included (password-reset e-mail links) - and never to another origin (open redirect via /\\host)', function () {
    tw_site([], function (WpSite $s) {
        $link = '/wp-login.php?action=rp&key=abc%2Fdef&login=alice&x=1';
        $c = new Client($s->port);
        $page = $c->get($link);
        T::ok(tg_challenge($page));
        T::ok(preg_match('/const TARGET\s*=\s*"([^"]*)"/', $page['body'], $m) === 1, 'the page knows where to go');
        $target = json_decode('"' . $m[1] . '"');                    // a JavaScript string literal (JSON_HEX_* escapes)
        T::eq($link, $target, 'the whole URL, query string included');
        $v = $c->solve($page['body'], $target);
        T::eq($link, json_decode($v['body'], true)['to'] ?? null, 'and the verification sends the browser back there');
        // hostile `next` values: always the home page, never another origin
        foreach (['//evil.example/x', '/\\evil.example', '/\\/evil.example', 'https://evil.example/', 'javascript:alert(1)', "/ok\r\nSet-Cookie: x=1", '/__ab/pow.php'] as $bad) {
            $a = new Client($s->port, '198.51.100.' . random_int(20, 200));
            $ch = Client::parseChallenge($a->get('/')['body']);
            $res = $a->post($a->verifyPath, ['token' => $ch['token'], 'counter' => (string)Solver::solve($ch['token'], $ch['bits']), 'next' => $bad], ['Accept' => 'application/json']);
            T::eq('/', json_decode($res['body'], true)['to'] ?? null, 'next=' . json_encode($bad) . ' is refused');
        }
    });
});

T::test('W1: behind a CDN edge (one REMOTE_ADDR, many visitors) failures belong to the VISITOR\'s address, not to the edge; without trusted proxies the limit is real and the admin is told', function () {
    // a bad proof of work counts as a failure against the sender (PowRisk::noteFailure)
    $fail = static function (Client $c): void {
        $ch = Client::parseChallenge($c->get('/')['body']);
        $counter = 1;
        while (PowWork::meets(PowHashes::get('sha256'), $ch['token'], (string)$counter, $ch['bits'])) {
            $counter++;                                            // any counter that is NOT a solution
        }
        $c->post($c->verifyPath, ['token' => $ch['token'], 'counter' => (string)$counter, 'next' => '/'], ['Accept' => 'application/json']);
    };
    tw_site([], function (WpSite $s) use ($fail) {                // Cloudflare-style: the peer (127.0.0.1) is a trusted proxy, CF-Connecting-IP is the visitor
        $x = new Client($s->port, '203.0.113.50');
        for ($i = 0; $i < 4; $i++) {
            $fail($x);
        }
        T::ok((int)Client::parseChallenge($x->get('/')['body'])['bits'] > 8, 'the offender is penalised');
        T::eq(8, Client::parseChallenge((new Client($s->port, '198.51.100.60'))->get('/')['body'])['bits'], 'an innocent visitor behind the SAME edge is not');
    });
    tw_site(['AB_TRUSTED_PROXIES' => null, 'AB_REALIP_HEADER' => null], function (WpSite $s) use ($fail) {      // nothing configured: everybody is the edge address
        $x = new Client($s->port, '203.0.113.50');
        for ($i = 0; $i < 4; $i++) {
            $fail($x);
        }
        T::ok((int)Client::parseChallenge((new Client($s->port, '198.51.100.60'))->get('/')['body'])['bits'] > 8, 'unconfigured: the failures of one visitor are everybody\'s (this is why the admin notice offers the Cloudflare setup)');
    });
});

T::test('W3: the mobile / LibreWolf difficulty discount applies at tier 0-1 only - the User-Agent is attacker controlled, so a suspicious (tier 2+) client gets no discount', function () {
    tw_site(['AB_BITS_MOBILE' => '6', 'AB_BITS_PRIVACY' => '6'], function (WpSite $s) {
        $uas = [
            'mobile' => 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Mobile Safari/537.36',
            'LibreWolf' => 'Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0 LibreWolf/128.0',
        ];
        T::eq(8, Client::parseChallenge((new Client($s->port, '198.51.100.7'))->get('/')['body'])['bits'], 'desktop: tier 0');
        foreach ($uas as $name => $ua) {
            $octet = $name === 'mobile' ? 30 : 40;
            $a = new Client($s->port, "198.51.$octet.7", $ua);
            T::eq(6, Client::parseChallenge($a->get('/')['body'])['bits'], "$name at tier 0: the discount applies (an honest, slow device)");
            $a->passGate('/hello-pow/');
            // the pass moves to another network twice: tier 1, then tier 2
            $b = new Client($s->port, "198.51." . ($octet + 1) . ".7", $ua);
            $b->jar['abp'] = $a->jar['abp'];
            $r1 = $b->get('/hello-pow/');
            T::eq(6, Client::parseChallenge($r1['body'])['bits'], "$name at tier 1: still discounted (9 -> 6)");
            $b->solve($r1['body'], '/hello-pow/');
            $c = new Client($s->port, "198.51." . ($octet + 2) . ".7", $ua);
            $c->jar['abp'] = $a->jar['abp'];                          // the ORIGINAL cookie again, from a third network: tier 0 + 1 + one rebind = tier 2
            $r2 = $c->get('/hello-pow/');
            T::eq(10, Client::parseChallenge($r2['body'])['bits'], "$name at tier 2: NO discount (the old plugin gave min(10, 6) = 6 to anybody who claimed to be a phone)");
        }
    });
});

T::test('W8: the pass cookie Domain is only ever the site\'s own host (or its www / non-www twin) - never taken from an arbitrary Host header', function () {
    tw_site([], function (WpSite $s) {
        $dom = static function (string $home, string $host) use ($s) {
            return $s->wp('add_filter("home_url", static function () { return ' . var_export($home, true) . '; }); $_SERVER["HTTP_HOST"] = ' . var_export($host, true) . '; return Pow_Shield_Settings::cookie_domain();');
        };
        T::eq('.example.com', $dom('https://www.example.com', 'www.example.com'), 'www home, www request');
        T::eq('.example.com', $dom('https://www.example.com', 'example.com'), 'www home, bare request: the www twin');
        T::eq('.example.com', $dom('https://example.com', 'www.example.com'), 'bare home, www request');
        T::eq('', $dom('https://www.example.com', 'evil.example.net'), 'a foreign Host header never gets a Domain');
        T::eq('', $dom('https://www.example.com', 'sub.example.com'), 'sub-domains are not the twin');
        T::eq('', $dom('https://www.example.com', 'example.com.evil.net'), 'look-alike');
        T::eq('', $dom('https://www.example.com', 'www.example.com:8080@evil.net'), 'port / userinfo tricks');
        T::eq('', $dom('http://127.0.0.1:8080', '127.0.0.1:8080'), 'IP address: host-only cookie');
        T::eq('', $dom('http://localhost', 'localhost'), 'no dot: host-only cookie');
    });
});

T::test('W9: the verification endpoint is rate limited per address (the 1.x REST route was open to unlimited guessing)', function () {
    tw_site(['AB_VERIFY_RATE' => '5'], function (WpSite $s) {
        $a = new Client($s->port, '198.51.100.70');
        $codes = [];
        for ($i = 0; $i < 8; $i++) {
            $codes[] = $a->post($a->verifyPath, ['token' => 'garbage', 'counter' => '1', 'next' => '/'], ['Accept' => 'application/json'])['status'];
        }
        T::eq([400, 400, 400, 400, 400, 429, 429, 429], $codes, 'five attempts per minute, then 429');
        $r = $a->post($a->verifyPath, ['token' => 'garbage', 'counter' => '1', 'next' => '/'], ['Accept' => 'application/json']);
        T::ok(isset($r['headers']['retry-after']), 'Retry-After');
        T::eq(400, (new Client($s->port, '198.51.100.71'))->post($a->verifyPath, ['token' => 'garbage', 'counter' => '1', 'next' => '/'], ['Accept' => 'application/json'])['status'], 'other addresses are unaffected');
    });
});

T::test('W10: nothing a visitor puts in the URL can break out of the challenge page (script / attribute context): raw < > \' " & are hex-escaped inside a JSON string, and the page carries a nonce CSP', function () {
    tw_site([], function (WpSite $s) {
        $c = new Client($s->port);
        // RAW bytes in the request target (a browser would percent-encode them; an attacker's client need not)
        $payloads = ['/?q=<script>alert(1)</script>', '/?q="></script><script>alert(1)</script>', "/?a='-alert(1)-'", '/?x=<!--<script>', '/<img/src=x/onerror=alert(1)>', '/?amp=a&b=c'];
        foreach ($payloads as $u) {
            $r = $c->get($u);
            T::ok(tg_challenge($r), "$u is challenged (status {$r['status']})");
            T::notContains('<script>alert(1)', $r['body'], "$u: no raw script injection");
            T::notContains('</script><script', $r['body']);
            T::notContains('<img/src=x', $r['body']);
            T::notContains('<!--<script>', $r['body']);
            T::ok(preg_match('/const TARGET\\s*=\\s*"([^"\\n]*)"/', $r['body'], $m) === 1, 'TARGET is one JSON string literal');
            T::eq($u, json_decode('"' . $m[1] . '"'), 'and it decodes to exactly the requested URI (data, not markup)');
            T::ok(strpos($m[1], '<') === false && strpos($m[1], '>') === false && strpos($m[1], "'") === false && strpos($m[1], '&') === false, 'no raw < > \' & in the literal: ' . $m[1]);
            $csp = $r['headers']['content-security-policy'][0] ?? '';
            T::ok(strpos($csp, "script-src 'nonce-") !== false && strpos($csp, 'unsafe-inline') === false, 'nonce CSP: ' . $csp);
        }
    });
});
