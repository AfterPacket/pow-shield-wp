<?php
declare(strict_types=1);

T::suite('nginx + php-cgi (FastCGI) in front of WordPress');

/*
 * The same plugin, the same WordPress and database, but the requests arrive through a real nginx and a real FastCGI SAPI (php-cgi, the protocol php-fpm
 * speaks) instead of PHP's built-in server.  What this adds: REQUEST_URI / REMOTE_ADDR / header handling as nginx delivers them, status-line handling in a
 * FastCGI SAPI, the Link header, ngx_http_realip_module, and the nginx specifics from the README (dotfile deny rules, .htaccess being ignored).
 * Apache cannot be run in this environment; the gate is plain PHP inside WordPress, so nothing in it is Apache- or nginx-specific.
 */

const TN_PAGE = '/hello-pow/';

/** nginx restores REMOTE_ADDR from CF-Connecting-IP (realip module); the plugin needs no trusted-proxy settings of its own. */
const TN_REALIP = ['kind' => 'nginx', 'realip' => true];
const TN_NOREALIP = ['kind' => 'nginx'];                 // nginx passes the loopback peer; the plugin's own trusted-proxy handling reads CF-Connecting-IP

T::test('nginx: human flow, headers through FastCGI (CSP, no-store, Vary, Set-Cookie), and a gated 404 URL is answered with 200 (status-line override in a FastCGI SAPI)', function () {
    foreach ([TN_NOREALIP, TN_REALIP] as $srv) {
        $consts = !empty($srv['realip']) ? ['AB_TRUSTED_PROXIES' => null, 'AB_REALIP_HEADER' => null] : [];
        tw_site($consts, function (WpSite $s) {
            $c = new Client($s->port);
            $r = $c->get(TN_PAGE);
            T::ok(tg_challenge($r), 'challenge through nginx');
            T::eq('no-store', $r['headers']['cdn-cache-control'][0] ?? '');
            T::eq('Cookie', $r['headers']['vary'][0] ?? '');
            T::ok(preg_match("/script-src 'nonce-[A-Za-z0-9+\\/=]{20,}'/", $r['headers']['content-security-policy'][0] ?? '') === 1, 'nonce CSP');
            T::contains('v3.0.0-main', $r['body']);
            $nf = $c->get('/no/such/page/');
            T::eq(200, $nf['status'], 'WordPress pre-sends "HTTP/1.1 404"; the challenge must still be a 200 on a FastCGI SAPI');
            T::ok(tg_challenge($nf));
            $v = $c->solve($r['body'], TN_PAGE);
            T::contains('"ok":true', $v['body']);
            $cookie = $v['headers']['set-cookie'][0] ?? '';
            T::ok(stripos($cookie, 'HttpOnly') !== false && stripos($cookie, 'SameSite=Lax') !== false, $cookie);
            T::contains('Searchable-unicorn-text', $c->get(TN_PAGE)['body']);
            $miss = $c->get('/no/such/page/');
            T::eq(404, $miss['status'], 'after the pass WordPress\'s own 404 is a 404');
            T::ok(!tg_challenge($miss));
        }, [], $srv);
    }
});

T::test('nginx: forged cookies, the F7 bypass attempts (as nginx delivers them: // merged, %2e%2e resolved in $uri) and REST/AJAX/POST stay gated', function () {
    tw_site([], function (WpSite $s) {
        $good = new Client($s->port);
        $good->passGate(TN_PAGE);
        [$v, $p64, $sig] = explode('.', $good->jar['abp']);
        foreach (['random mac' => 'v3.' . $p64 . '.' . PowUtil::b64e(random_bytes(32)), 'alg none' => 'v3.' . PowUtil::b64e(json_encode(['alg' => 'none', 'typ' => 'pass'])) . '.', 'v2 shape' => 'v2.' . $p64 . '.' . $sig] as $name => $val) {
            $c = new Client($s->port);
            $c->jar['abp'] = $val;
            T::ok(tg_challenge($c->get(TN_PAGE)), "forged cookie '$name' is challenged");
        }
        $c = new Client($s->port);
        foreach (['/?x=/wp-json/', '/?x=/wp-login.php', '/x/wp-login.php.jpg', '/wp-login.php?interim-login=1', '/?next=/xmlrpc.php'] as $u) {
            T::ok(tg_challenge($c->get($u)), "$u is challenged");
        }
        $c->accept = '*/*';
        foreach (['//wp-json/wp/v2/users', '/WP-JSON/wp/v2/users', '/%2e%2e/wp-json/wp/v2/users', '/wp-json/%2e%2e/wp-json/wp/v2/users', '/?rest_route=/wp/v2/users', '/wp-json/wp/v2/users'] as $u) {
            $r = $c->get($u);
            T::eq(403, $r['status'], "REST $u gated");
            T::notContains('"slug"', $r['body']);
        }
        T::eq(403, $c->post('/wp-admin/admin-ajax.php', ['action' => 'heartbeat'])['status'], 'admin-ajax');
        T::eq(403, $c->post('/xmlrpc.php', [])['status'], 'XML-RPC');
        T::eq(403, $c->post('/', ['a' => 'b'])['status'], 'POST');
        T::ok($c->get('/wp-cron.php')['status'] !== 403, 'wp-cron.php stays reachable');
        T::eq(200, $good->get(TN_PAGE)['status'], 'the genuine cookie works');
    });
});

T::test('nginx: replay, network binding through the realip module (no plugin-level proxy settings), and a rebind keeps working after solving', function () {
    tw_site(['AB_TRUSTED_PROXIES' => null, 'AB_REALIP_HEADER' => null], function (WpSite $s) {
        $a = new Client($s->port, '198.51.100.7');
        $ch = Client::parseChallenge($a->get('/')['body']);
        $post = ['token' => $ch['token'], 'counter' => (string)Solver::solve($ch['token'], $ch['bits']), 'next' => '/'];
        T::contains('"ok":true', $a->post($a->verifyPath, $post)['body']);
        T::contains('"error":"replay"', (new Client($s->port, '198.51.100.7'))->post($a->verifyPath, $post)['body'], 'replay');
        $same = new Client($s->port, '198.51.100.201');
        $same->jar['abp'] = $a->jar['abp'];
        T::ok(!tg_challenge($same->get(TN_PAGE)), 'same /24: works');
        $other = new Client($s->port, '203.0.113.9');
        $other->jar['abp'] = $a->jar['abp'];
        $r = $other->get(TN_PAGE);
        T::ok(tg_challenge($r), 'another network: nginx restored REMOTE_ADDR from CF-Connecting-IP, the binding saw it');
        T::eq(9, Client::parseChallenge($r['body'])['bits'], 'tier 1');
        T::contains('"ok":true', $other->solve($r['body'], TN_PAGE)['body']);
        T::ok(!tg_challenge($other->get(TN_PAGE)));
        T::ok(count($s->logWhy('ipb-mismatch')) >= 1);
    }, [], TN_REALIP);
});

T::test('nginx: per-request PoW - the login checks the work BEFORE the password; search is refused before WP_Query and solved by the interstitial\'s work', function () {
    tw_site(['AB_ACTION_MODE_LOGIN' => 'enforce', 'AB_ACTION_MODE_SEARCH' => 'enforce'], function (WpSite $s) {
        $c = ta_client($s);
        $r = ta_login($c, 'alice', 'AlicePass-456!');
        T::eq(403, $r['status']);
        T::contains('Verification failed', $r['body']);
        T::ok(!tg_logged_in($c));
        T::eq(0, $s->spyCount('check_password'), 'the password was never hashed');
        $ok = ta_login($c, 'alice', 'AlicePass-456!', ta_work($c, 'login', 'alice'));
        T::eq(302, $ok['status'], substr(strip_tags($ok['body']), 0, 200));
        T::ok(tg_logged_in($c));
        $v = new Client($s->port, '198.51.100.9');
        $v->passGate('/');
        $s->spyReset();
        $page = $v->get('/?s=unicorn');
        T::contains('data-pow-action="search"', $page['body']);
        T::contains('data-pow-autosubmit', $page['body']);
        T::eq(0, $s->spyCount('search-query'), 'WP_Query never ran');
        $w = ta_work($v, 'search');
        T::contains('Searchable-unicorn-text', $v->get('/?s=unicorn&pow_action=search&pow_token=' . rawurlencode($w['pow_token']) . '&pow_counter=' . $w['pow_counter'])['body']);
        T::eq(1, $s->spyCount('search-query:unicorn'));
    }, [], TN_NOREALIP);
});

T::test('nginx: honeypot decoys reach WordPress through try_files; a typical dotfile deny rule answers FIRST (documented limit); non-dotfile decoys still fire', function () {
    tw_site(['AB_HONEYPOT_MODE' => 'enforce'], function (WpSite $s) {
        $r = (new Client($s->port, '198.51.100.50'))->get('/.env');
        T::eq('decoy', td_kind($r), 'plain 404 from the gate: status ' . $r['status']);
        T::eq('blocked', td_kind((new Client($s->port, '198.51.100.50'))->get('/')), 'address blocked');
        T::ok(count($s->logWhy('hit')) >= 1);
    }, [], TN_NOREALIP);
    tw_site(['AB_HONEYPOT_MODE' => 'enforce'], function (WpSite $s) {
        $r = (new Client($s->port, '198.51.100.51'))->get('/.env');
        T::eq(403, $r['status'], 'nginx denied the dotfile itself');
        T::ok($r['body'] !== 'Not Found.' && $r['body'] !== 'Forbidden.', 'the answer is nginx\'s own page, not the gate\'s');
        T::eq(0, count($s->logWhy('hit')), 'WordPress never saw it: the decoy cannot fire');
        T::eq('decoy', td_kind((new Client($s->port, '198.51.100.52'))->get('/backup.sql')), 'a decoy that is not a dotfile still fires');
    }, [], ['kind' => 'nginx', 'dotfile_deny' => true]);
});

T::test('nginx: the Link beacon header survives FastCGI; a zero-beacon client is revoked, a beacon-fetching one is not', function () {
    tw_site(['AB_BEACON_MODE' => 'enforce', 'AB_BEACON_MIN_LOADS' => '3', 'AB_REVOKE_SCORE' => '30'], function (WpSite $s) {
        $tool = new Client($s->port, '198.51.100.7');
        $tool->passGate(TN_PAGE);
        $kinds = [];
        for ($i = 1; $i <= 4; $i++) {
            $kinds[] = td_kind($tool->get(td_url($i)));
        }
        T::eq(['app', 'app', 'challenge', 'challenge'], $kinds);
        $browser = new Client($s->port, '198.51.100.8');
        $browser->passGate(TN_PAGE);
        for ($i = 1; $i <= 8; $i++) {
            $page = $browser->get(td_url($i));
            T::eq('app', td_kind($page), "browser load $i");
            $url = td_beacon_url($page);
            T::ok($url !== null, 'Link header present');
            $img = $browser->get((string)$url, ['Accept' => 'image/avif,image/webp,*/*']);
            T::eq(43, strlen($img['body']));
        }
        T::eq(1, count(td_events($s, 'revoke')), 'only the tool was revoked');
    }, [], TN_NOREALIP);
});

T::test('nginx: .htaccess is ignored, so the default log directory is readable over HTTP unless nginx denies it (README warning is real); the log holds no personal data either way', function () {
    $fetch = function (WpSite $s): array {
        $c = new Client($s->port, '198.51.100.77', 'python-requests/2.31.0');
        $c->get(TN_PAGE);                                           // writes a decision-log line
        $dir = (string)$s->wp('return Pow_Shield_Settings::log_dir();');
        $url = '/wp-content/' . basename($dir) . '/decisions-' . gmdate('Ymd') . '.jsonl';
        $c->accept = '*/*';
        return [$c->get($url), $dir, $url];
    };
    tw_site(['AB_LOG_DIR' => null], function (WpSite $s) use ($fetch) {
        [$r, $dir] = $fetch($s);
        T::ok(is_file($dir . '/.htaccess') && is_file($dir . '/index.php'), 'Apache protection and index.php guard exist');
        T::eq(200, $r['status'], 'nginx ignores .htaccess: the file IS served (that is why the README tells nginx users to add a deny rule)');
        T::contains('"ev":"gate"', $r['body']);
        foreach (['198.51.100.77', 'python-requests', 'abp=', 'v3.'] as $leak) {
            T::notContains($leak, $r['body'], "even when served, the log leaks no $leak");
        }
    }, [], TN_NOREALIP);
    tw_site(['AB_LOG_DIR' => null], function (WpSite $s) use ($fetch) {
        [$r] = $fetch($s);
        T::eq(403, $r['status'], 'with the README\'s deny rule the log is not served');
    }, [], ['kind' => 'nginx', 'log_deny' => true]);
});
