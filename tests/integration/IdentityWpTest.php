<?php
declare(strict_types=1);

T::suite('Identity binding (real WordPress)');

const IW_CHROME = 't13d1516h2_8daaf6152771_b186095e22b0';
const IW_CURL   = 't13d3112h2_e8f1e7e78f70_6c4e0c0f9e53';
const IW_UA     = 'Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0';

/** A page that exists on the test site (a 404 would not change the gate, but a 200 is easier to read). */
const IW_PAGE = '/hello-pow/';

/** Payload of a pass cookie WITHOUT verifying it (the test process does not know the site's secret). */
function iw_pass(string $cookie): array
{
    $parts = explode('.', $cookie);
    $j = json_decode(PowUtil::b64d($parts[1] ?? ''), true);
    return is_array($j) ? $j : [];
}

function iw_app(array $r): bool
{
    return $r['status'] === 200 && strpos($r['body'], 'Searchable-unicorn-text') !== false;
}

T::test('(d) a cookie replayed with a DIFFERENT TLS fingerprint is re-challenged one tier higher (headless browser -> curl/sqlmap/nuclei)', function () {
    tw_site(['AB_TLS_BIND' => 'enforce'], function (WpSite $s) {
        $browser = new Client($s->port, '198.51.100.7', IW_UA);
        $browser->ja4 = IW_CHROME;
        $browser->passGate(IW_PAGE);
        T::ok(iw_app($browser->get(IW_PAGE)), 'owner works');
        $p = iw_pass($browser->jar['abp']);
        T::eq('ja4', $p['fk'] ?? null);
        T::notContains('8daaf6152771', json_encode($p), 'no raw fingerprint in the cookie');

        // the agent steals the cookie, copies the UA, comes from the SAME network prefix - but speaks TLS like curl
        $tool = new Client($s->port, '198.51.100.7', IW_UA);
        $tool->ja4 = IW_CURL;
        $tool->jar['abp'] = $browser->jar['abp'];
        $r = $tool->get(IW_PAGE);
        T::ok(tg_challenge($r), 'curl-shaped TLS handshake + browser cookie => challenge');
        T::eq(9, Client::parseChallenge($r['body'])['bits'], 'one tier higher (tier 1 = 9 bits in the fast profile)');
        $tool->accept = '*/*';
        T::eq(403, $tool->get('/wp-json/wp/v2/posts')['status'], 'REST / script clients get 403 pow-required');
        T::ok(count($s->logWhy('tls-mismatch')) >= 1, 'reason code tls-mismatch logged');

        // stable-segment comparison: h3/QUIC flip, extension-count churn and SNI flag changes do NOT re-challenge
        foreach (['q13d1516h3_8daaf6152771_a1b2c3d4e5f6', 't13d1517h2_8daaf6152771_b186095e22b0', 't13i1516h2_8daaf6152771_b186095e22b0'] as $ja4) {
            $b2 = new Client($s->port, '198.51.100.7', IW_UA);
            $b2->ja4 = $ja4;
            $b2->jar['abp'] = $browser->jar['abp'];
            T::ok(iw_app($b2->get(IW_PAGE)), "$ja4 is the same browser");
        }
        // same transport, different extension hash => different client
        $b3 = new Client($s->port, '198.51.100.7', IW_UA);
        $b3->ja4 = 't13d1516h2_8daaf6152771_000000000000';
        $b3->jar['abp'] = $browser->jar['abp'];
        T::ok(tg_challenge($b3->get(IW_PAGE)));
        // not a ban: the tool can solve like anybody else, and the original browser keeps working
        $tool->accept = 'text/html';
        $v = $tool->solve($r['body'], IW_PAGE);
        T::contains('"ok":true', $v['body']);
        T::ok(iw_app($browser->get(IW_PAGE)));
    });
});

T::test('TLS binding modes: monitor logs a mismatch but serves; off ignores fingerprints entirely', function () {
    tw_site(['AB_TLS_BIND' => 'monitor'], function (WpSite $s) {
        $a = new Client($s->port);
        $a->ja4 = IW_CHROME;
        $a->passGate(IW_PAGE);
        $t = new Client($s->port);
        $t->ja4 = IW_CURL;
        $t->jar['abp'] = $a->jar['abp'];
        T::ok(iw_app($t->get(IW_PAGE)), 'monitor mode never changes the response');
        T::ok(count($s->logWhy('tls-mismatch')) >= 1, 'but the would-be decision is logged');
    });
    tw_site(['AB_TLS_BIND' => 'off'], function (WpSite $s) {
        $a = new Client($s->port);
        $a->ja4 = IW_CHROME;
        $a->passGate(IW_PAGE);
        $p = iw_pass($a->jar['abp']);
        T::ok(!isset($p['fk']), 'nothing bound when off');
        $t = new Client($s->port);
        $t->ja4 = IW_CURL;
        $t->jar['abp'] = $a->jar['abp'];
        T::ok(iw_app($t->get(IW_PAGE)));
    });
});

T::test('no fingerprint available: IP-prefix binding + a STRICTER per-cookie limit, never a hard failure', function () {
    tw_site(['AB_TLS_BIND' => 'enforce', 'AB_CID_RATE' => '10', 'AB_STRICT_RATE_PCT' => '50'], function (WpSite $s) {
        // cookie WITH a fingerprint, replayed on a request that carries none (e.g. a path that bypasses the fingerprinting proxy)
        $a = new Client($s->port);
        $a->ja4 = IW_CHROME;
        $a->passGate(IW_PAGE);
        $codes = [];
        $n = new Client($s->port);
        $n->jar['abp'] = $a->jar['abp'];                      // no CF-JA4 header at all
        for ($i = 0; $i < 7; $i++) {
            $codes[] = $n->get(IW_PAGE . '?n=' . $i)['status'];
        }
        T::eq([200, 200, 200, 200, 200, 429, 429], $codes, 'limit halved from 10 to 5 per minute, but never a challenge / ban');
        // and the same cookie WITH its fingerprint gets the normal limit
        $a2 = new Client($s->port, '198.51.100.9');
        $a2->ja4 = IW_CHROME;
        $a2->passGate(IW_PAGE);
        $ok = 0;
        for ($i = 0; $i < 9; $i++) {
            $ok += iw_app($a2->get(IW_PAGE . '?n=' . $i)) ? 1 : 0;
        }
        T::eq(9, $ok, 'fingerprint present and matching: normal limit (10/min)');
    });
});

T::test('untrusted fingerprint sources are ignored: header from a non-proxy peer, AB_FP_TRUST=never', function () {
    foreach (['untrusted peer' => ['AB_TRUSTED_PROXIES' => '192.0.2.1'], 'trust never' => ['AB_FP_TRUST' => 'never']] as $label => $env) {
        tw_site(array_merge(['AB_TLS_BIND' => 'enforce'], $env), function (WpSite $s) use ($label) {
            $a = new Client($s->port);
            $a->ja4 = IW_CHROME;
            $a->passGate(IW_PAGE);
            $p = iw_pass($a->jar['abp']);
            T::ok(!isset($p['fk']), "[$label] a forged / untrusted header is never turned into a binding");
            $t = new Client($s->port);
            $t->ja4 = IW_CURL;
            $t->jar['abp'] = $a->jar['abp'];
            T::ok(iw_app($t->get(IW_PAGE)), "[$label] nothing to compare");
        });
    }
});

T::test('JA3 fallback: soft by default (logged + strict limits), hard with AB_TLS_JA3_ENFORCE=1', function () {
    $ja3a = '579ccef312d18482fc42e2b822467aa7';
    $ja3b = 'e7d705a3286e19ea42f587b344ee6865';
    tw_site(['AB_TLS_BIND' => 'enforce'], function (WpSite $s) use ($ja3a, $ja3b) {
        $a = new Client($s->port);
        $a->ja3 = $ja3a;
        $a->passGate(IW_PAGE);
        $p = iw_pass($a->jar['abp']);
        T::eq('ja3', $p['fk'] ?? null);
        $t = new Client($s->port);
        $t->ja3 = $ja3b;
        $t->jar['abp'] = $a->jar['abp'];
        T::ok(iw_app($t->get(IW_PAGE)), 'JA3 is unstable (extension order randomisation): a soft mismatch never re-challenges');
        T::ok(count($s->logWhy('tls-ja3-soft')) >= 1);
    });
    tw_site(['AB_TLS_BIND' => 'enforce', 'AB_TLS_JA3_ENFORCE' => '1'], function (WpSite $s) use ($ja3a, $ja3b) {
        $a = new Client($s->port);
        $a->ja3 = $ja3a;
        $a->passGate(IW_PAGE);
        $t = new Client($s->port);
        $t->ja3 = $ja3b;
        $t->jar['abp'] = $a->jar['abp'];
        T::ok(tg_challenge($t->get(IW_PAGE)));
    });
});

T::test('rebinding keeps the cookie id, escalates the tier, and a flood revokes it (shared cookie-jar detection)', function () {
    tw_site(['AB_TLS_BIND' => 'enforce', 'AB_MAX_REBINDS' => '2'], function (WpSite $s) {
        $owner = new Client($s->port, '198.51.100.7');
        $owner->ja4 = IW_CHROME;
        $owner->passGate(IW_PAGE);
        $p0 = iw_pass($owner->jar['abp']);
        $cid = $p0['cid'];

        // worker 1 (other network): re-challenged at tier+1, solves, inherits the SAME cid
        $w1 = new Client($s->port, '203.0.113.10');
        $w1->ja4 = IW_CHROME;
        $w1->jar['abp'] = $owner->jar['abp'];
        $r = $w1->get(IW_PAGE);
        T::ok(tg_challenge($r));
        T::eq(9, Client::parseChallenge($r['body'])['bits'], 'tier 1 for the first rebind');
        $w1->solve($r['body'], IW_PAGE);
        $p1 = iw_pass($w1->jar['abp']);
        T::eq($cid, $p1['cid'], 'the new pass inherits the cookie id (limits and revocation follow the identity)');
        T::ok(iw_app($w1->get(IW_PAGE)));

        // worker 2: second rebind => tier 2
        $w2 = new Client($s->port, '203.0.114.10');
        $w2->ja4 = IW_CHROME;
        $w2->jar['abp'] = $owner->jar['abp'];
        $r = $w2->get(IW_PAGE);
        T::eq(10, Client::parseChallenge($r['body'])['bits'], 'tier 2 for the second rebind');
        $w2->solve($r['body'], IW_PAGE);

        // worker 3: AB_MAX_REBINDS reached => the id is revoked and everything holding it is forced to tier 3
        $w3 = new Client($s->port, '203.0.115.10');
        $w3->ja4 = IW_CHROME;
        $w3->jar['abp'] = $owner->jar['abp'];
        $r = $w3->get(IW_PAGE);
        T::ok(tg_challenge($r));
        T::eq(12, Client::parseChallenge($r['body'])['bits'], 'tier 3 (12 bits in the fast profile)');
        T::ok(count($s->logWhy('rebind-flood')) >= 1, 'revocation reason rebind-flood');
        T::ok(tg_challenge($owner->get(IW_PAGE)), 'the shared identity is revoked everywhere, including the owner (costs one solve)');
        $w3->solve($r['body'], IW_PAGE);                               // the revoked id is never inherited: solving gives a NEW cid
        $p3 = iw_pass($w3->jar['abp']);
        T::ok($p3['cid'] !== $cid);
    });
});

T::test('trusted proxies: a client-IP header is believed ONLY from a trusted peer (no spoofing of CF-Connecting-IP / X-Forwarded-For)', function () {
    // 1. the peer (127.0.0.1) is a trusted proxy: the header decides the address -> the network binding sees two networks
    tw_site([], function (WpSite $s) {
        $a = new Client($s->port, '198.51.100.7');
        $a->passGate(IW_PAGE);
        $o = new Client($s->port, '203.0.113.9');
        $o->jar['abp'] = $a->jar['abp'];
        T::ok(tg_challenge($o->get(IW_PAGE)), 'trusted peer: CF-Connecting-IP is believed -> other network -> re-challenge');
    });
    // 2. the peer is NOT trusted: every forwarded header is ignored, the real peer address (127.0.0.1) is the client for everybody
    tw_site(['AB_TRUSTED_PROXIES' => '192.0.2.1'], function (WpSite $s) {
        $a = new Client($s->port, '198.51.100.7');
        $a->passGate(IW_PAGE);
        $o = new Client($s->port, '203.0.113.9');
        $o->jar['abp'] = $a->jar['abp'];
        $o->extra = ['X-Forwarded-For' => '203.0.113.9', 'X-Real-IP' => '203.0.113.9', 'Forwarded' => 'for=203.0.113.9'];
        T::ok(iw_app($o->get(IW_PAGE)), 'untrusted peer: no header can change the address (same peer address -> same binding)');
        T::eq([], $s->logWhy('ipb-mismatch'), 'no spoofed address ever reached the binding');
    });
    // 3. no proxy configured at all: same as 2 for the real client address
    tw_site(['AB_TRUSTED_PROXIES' => null, 'AB_REALIP_HEADER' => null], function (WpSite $s) {
        $a = new Client($s->port, '198.51.100.7');
        $a->passGate(IW_PAGE);
        $o = new Client($s->port, '203.0.113.9');
        $o->jar['abp'] = $a->jar['abp'];
        T::ok(iw_app($o->get(IW_PAGE)), 'no trusted proxy configured: CF-Connecting-IP ignored');
    });
});

T::test('W11: WordPress slashes $_SERVER and $_COOKIE (wp_magic_quotes); the gate binds the pass to the REAL User-Agent - before and after the quotes are applied', function () {
    tw_site(['WPT_SPY_UA' => '1'], function (WpSite $s) {
        $ua = 'Mozilla/5.0 (X11; O\'Brien "quoted" back\\slash) Firefox/128.0';
        $c = new Client($s->port, '198.51.100.7', $ua);
        // non-vacuity: WordPress really does hand slashed copies to plugins (wp_magic_quotes), this is what the gate must undo
        $c->jar['x'] = 'a"b\'c';
        $echo = json_decode($c->get('/pow-test-echo.php')['body'], true);
        T::eq('Mozilla/5.0 (X11; O\\\'Brien \\"quoted\\" back\\\\slash) Firefox/128.0', $echo['ua'], 'WordPress adds slashes to $_SERVER[HTTP_USER_AGENT]');
        T::eq('a\\"b\\\'c', $echo['cookie'], 'and to $_COOKIE');
        unset($c->jar['x']);
        $c->passGate(IW_PAGE);
        $p = iw_pass($c->jar['abp']);
        T::eq(PowUtil::b64e(substr(hash('sha256', $ua, true), 0, 16)), $p['uah'] ?? '', 'the bound UA hash is the hash of the UA the browser sent, not of the slashed copy');
        T::ok(iw_app($c->get(IW_PAGE)), 'and it still matches on the next request');
        $c2 = new Client($s->port, '198.51.100.7', $ua . ' changed');
        $c2->jar['abp'] = $c->jar['abp'];
        T::ok(tg_challenge($c2->get(IW_PAGE)), 'a different UA does not');
        // request() is called at plugins_loaded (quotes NOT applied yet: a handler like the beacon runs here) and at init (applied)
        $seen = ['ua-plugins_loaded:' => 0, 'ua-init:' => 0];
        foreach ($s->spy() as $line) {
            foreach ($seen as $prefix => $n) {
                if (strpos($line, $prefix) === 0 && base64_decode(substr($line, strlen($prefix))) === $ua) {
                    $seen[$prefix]++;
                }
            }
        }
        T::ok($seen['ua-plugins_loaded:'] >= 1, 'at plugins_loaded request() reports the real UA (no double un-slashing): ' . json_encode($s->spy()));
        T::ok($seen['ua-init:'] >= 1, 'and at init, after the quotes were applied');
    });
});

T::test('Cloudflare: an admin behind Cloudflare without trusted proxies is told, and one confirmed click configures the published ranges', function () {
    tw_site(['AB_TRUSTED_PROXIES' => null, 'AB_REALIP_HEADER' => null], function (WpSite $s) {
        $admin = new Client($s->port, '198.51.100.7');
        T::eq(302, tg_login($admin, 'admin', WpSite::ADMIN_PASS)['status']);
        $page = $admin->get('/wp-admin/options-general.php?page=pow-shield');
        T::eq(200, $page['status']);
        T::contains('came through Cloudflare', $page['body'], 'the warning is shown (the request carries CF-Connecting-IP)');
        preg_match('/name="action" value="pow_shield_cloudflare">\s*<input[^>]*value="([^"]+)"/s', $page['body'], $n);
        T::ok(isset($n[1]), 'nonce on the button');
        // CSRF: no nonce => nothing changes
        $bad = $admin->post('/wp-admin/admin-post.php', ['action' => 'pow_shield_cloudflare']);
        T::contains('link you followed has expired', $bad['body']);
        T::eq('', (string)($s->wp('Pow_Shield_Settings::boot(); return Pow_Shield_Settings::saved()["AB_TRUSTED_PROXIES"] ?? "";')));
        // a subscriber cannot do it even with a (their own) valid nonce
        $alice = new Client($s->port, '198.51.100.8');
        tg_login($alice, 'alice', 'AlicePass-456!');
        $deny = $alice->post('/wp-admin/admin-post.php', ['action' => 'pow_shield_cloudflare', '_wpnonce' => 'abcdef1234']);
        T::ok($deny['status'] >= 400 || strpos($deny['body'], 'link you followed has expired') !== false);
        // the administrator confirms
        $ok = $admin->post('/wp-admin/admin-post.php', ['action' => 'pow_shield_cloudflare', '_wpnonce' => $n[1], '_wp_http_referer' => '/wp-admin/options-general.php?page=pow-shield']);
        T::eq(302, $ok['status']);
        $saved = $s->wp('Pow_Shield_Settings::boot(); return Pow_Shield_Settings::saved();');
        T::eq('CF-Connecting-IP', $saved['AB_REALIP_HEADER']);
        T::contains('173.245.48.0/20', $saved['AB_TRUSTED_PROXIES']);
        T::contains('2400:cb00::/32', $saved['AB_TRUSTED_PROXIES']);
        T::notContains('0.0.0.0/0', $saved['AB_TRUSTED_PROXIES'], 'never "trust everyone"');
        $after = $admin->get('/wp-admin/options-general.php?page=pow-shield');
        T::notContains('came through Cloudflare', $after['body'], 'warning gone once configured');
    });
});
