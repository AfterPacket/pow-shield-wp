<?php
declare(strict_types=1);

T::suite('Behavioural detection + revocation (real WordPress)');

const TD_PAGE = '/hello-pow/';

/** A real, always-200 page URL that differs per call (the query variable `n` means nothing to WordPress). */
function td_url(int $i): string
{
    return TD_PAGE . '?n=' . $i;
}

/** URL of the beacon image from the Link header of a response, or null. */
function td_beacon_url(array $res): ?string
{
    foreach ($res['headers']['link'] ?? [] as $l) {
        if (preg_match('/<([^>]*pow_shield_beacon=[^>]+)>;\s*rel=preload;\s*as=image/', $l, $m)) {
            return $m[1];
        }
    }
    return null;
}

/** 'app' | 'challenge' | 'blocked' | 'decoy' | 'other' */
function td_kind(array $res): string
{
    if ($res['status'] === 200 && strpos($res['body'], 'Searchable-unicorn-text') !== false) {
        return 'app';
    }
    if (tg_challenge($res)) {
        return 'challenge';
    }
    if ($res['status'] === 403 && $res['body'] === 'Forbidden.') {
        return 'blocked';
    }
    return $res['status'] === 404 && $res['body'] === 'Not Found.' ? 'decoy' : 'other';
}

function td_events(WpSite $s, string $ev, string $why = ''): array
{
    return array_values(array_filter($s->log(), static fn($e) => ($e['ev'] ?? '') === $ev && ($why === '' || ($e['why'] ?? '') === $why)));
}

T::test('(g) honeypot hit REVOKES the pass cookie (enforce), answers a plain 404 (not WordPress\'s), penalises the network, and logs', function () {
    tw_site(['AB_HONEYPOT_MODE' => 'enforce', 'AB_HONEYPOT_BLOCK_IP' => '0'], function (WpSite $s) {
        $c = new Client($s->port, '198.51.100.7');
        $c->passGate(TD_PAGE);
        T::eq('app', td_kind($c->get(TD_PAGE)), 'the cookie works before the hit');
        $p = iw_pass($c->jar['abp']);

        $r = $c->get('/.git/config');                                   // the agent probes a decoy (WordPress's rewrite sends it to index.php)
        T::eq(404, $r['status']);
        T::eq('Not Found.', $r['body'], 'nothing tells the client it was a trap, and it is not WordPress\'s own 404 page');
        T::eq('challenge', td_kind($c->get(TD_PAGE)), 'the SAME valid cookie is now revoked: back to a challenge');
        T::eq(12, Client::parseChallenge($c->get(TD_PAGE)['body'])['bits'], 'forced to the hardest tier (tier 3 = 12 bits in the fast profile)');
        $hp = td_events($s, 'honeypot', 'hit');
        T::ok(count($hp) >= 1 && $hp[0]['mode'] === 'enforce', 'honeypot hit logged');
        T::eq(1, count(td_events($s, 'revoke', 'honeypot')), 'revocation logged with reason code honeypot');
        // the revoked id is never inherited: solving gives a NEW cookie id
        $c->solve($c->get(TD_PAGE)['body'], TD_PAGE);
        T::ok(iw_pass($c->jar['abp'])['cid'] !== $p['cid']);
        // a fresh visitor from the offender's network starts higher (prefix penalty); other networks are unaffected
        T::eq(9, Client::parseChallenge((new Client($s->port, '198.51.100.99'))->get('/')['body'])['bits'], 'penalty on the prefix => tier 1');
        T::eq(8, Client::parseChallenge((new Client($s->port, '203.0.113.9'))->get('/')['body'])['bits'], 'other networks are unaffected');
    });
});

T::test('(g) honeypot: by default the address is blocked for a TTL (403), also for cookie-less scanners; decoys are canonical-path and segment aware', function () {
    tw_site(['AB_HONEYPOT_MODE' => 'enforce'], function (WpSite $s) {
        $scanner = new Client($s->port, '198.51.100.50', 'Mozilla/5.0 (compatible; scanner)');
        T::eq(404, $scanner->get('/backup.sql')['status']);
        T::eq('blocked', td_kind($scanner->get('/')), 'blocked for the TTL');
        $scanner->accept = '*/*';
        T::eq(403, $scanner->get('/anything')['status']);
        T::eq('challenge', td_kind((new Client($s->port, '198.51.100.51'))->get('/')), 'other addresses are unaffected');
        // spellings WordPress / the browser may normalise are decoys too (canonical path), each from its own address
        foreach (['/.ENV', '//.env', '/%2eenv', '/.env/', '/./.env', '/x/../.env', '/.env.local', '/.git/logs/HEAD', '/internal-backup/x/y', '/.aws/credentials'] as $i => $spell) {
            $r = (new Client($s->port, '198.51.102.' . (10 + $i)))->get($spell);
            T::eq('decoy', td_kind($r), "$spell is a decoy (status {$r['status']})");
        }
        // paths that merely LOOK similar are not decoys: neither the cookie is revoked nor the address blocked
        foreach (['/environment', '/.envx', '/a/.env', '/backup.sql.txt', '/.gitignore', '/.github/x'] as $i => $legit) {
            $c = new Client($s->port, '198.51.101.' . (60 + $i));
            $c->passGate(TD_PAGE);
            $c->get($legit);
            T::eq('app', td_kind($c->get(TD_PAGE)), "$legit is not a decoy: the cookie is still valid and the address not blocked");
        }
    });
});

T::test('honeypot monitor (default): the hit is logged, nothing else changes; mode off ignores it', function () {
    tw_site([], function (WpSite $s) {
        $c = new Client($s->port, '198.51.100.7');
        $c->passGate(TD_PAGE);
        $r = $c->get('/.env');
        T::eq(404, $r['status'], 'WordPress answers its own 404 in monitor mode');
        T::ok($r['body'] !== 'Not Found.', 'the request was NOT short-circuited');
        T::eq('app', td_kind($c->get(TD_PAGE)), 'monitor mode: the cookie is still valid and the address is not blocked');
        $hp = td_events($s, 'honeypot', 'hit');
        T::ok(count($hp) >= 1 && $hp[0]['mode'] === 'monitor');
        T::eq(0, count(td_events($s, 'revoke')), 'no revocation in monitor mode');
    });
    tw_site(['AB_HONEYPOT_MODE' => 'off'], function (WpSite $s) {
        $c = new Client($s->port, '198.51.100.7');
        $c->passGate(TD_PAGE);
        $c->get('/.env');
        T::eq('app', td_kind($c->get(TD_PAGE)));
        T::eq(0, count(td_events($s, 'honeypot')), 'mode off: not even logged');
    });
});

T::test('logged-in users are never gated, so they never trip a signal (an editor following a link to /.env is not revoked or blocked)', function () {
    tw_site(['AB_HONEYPOT_MODE' => 'enforce'], function (WpSite $s) {
        $c = new Client($s->port, '198.51.100.7');
        T::eq(302, tg_login($c, 'admin', WpSite::ADMIN_PASS)['status']);
        $r = $c->get('/.env');
        T::eq(404, $r['status']);
        T::ok($r['body'] !== 'Not Found.', 'WordPress answered, the decoy logic did not run');
        T::eq(200, $c->get('/wp-admin/profile.php')['status'], 'the admin still works');
        T::eq(0, count(td_events($s, 'honeypot')));
        T::eq('challenge', td_kind((new Client($s->port, '198.51.100.7'))->get('/')), 'the address is not blocked');
    });
});

T::test('hidden honeypot link is added to HTML pages (opt-in) and is unreachable by humans, keyboards and screen readers', function () {
    tw_site(['AB_HONEYPOT_INJECT' => '1'], function (WpSite $s) {
        $c = new Client($s->port);
        $c->passGate(TD_PAGE);
        $r = $c->get(TD_PAGE);
        T::ok(preg_match('#<a href="/internal-backup/" aria-hidden="true" tabindex="-1" rel="nofollow noindex"[^>]*left:-10000px#', $r['body']) === 1, 'link present');
        T::ok(strpos($r['body'], 'internal-backup') < strripos($r['body'], '</body>'), 'before </body>');
        $c->accept = '*/*';
        T::notContains('internal-backup', $c->get(TD_PAGE)['body'], 'not added to non-navigation responses');
        T::notContains('internal-backup', (new Client($s->port))->get(TD_PAGE)['body'], 'nor to the challenge page');
    });
    tw_site([], function (WpSite $s) {
        $c = new Client($s->port);
        $c->passGate(TD_PAGE);
        T::notContains('internal-backup', $c->get(TD_PAGE)['body'], 'off by default');
    });
});

T::test('robots.txt: the decoy paths are listed in WordPress\'s own "User-agent: *" group (monitor/enforce); not when off or when the site discourages crawlers', function () {
    tw_site([], function (WpSite $s) {
        $c = new Client($s->port);
        $c->accept = '*/*';
        $robots = $c->get('/robots.txt');
        T::eq(200, $robots['status']);
        $body = $robots['body'];
        T::eq(1, substr_count($body, 'User-agent: *'), 'one group, not a second one');
        foreach (['/.env', '/.git', '/backup.sql', '/internal-backup'] as $p) {
            T::contains('Disallow: ' . $p, $body);
        }
        T::contains('Disallow: /wp-admin/', $body);
        T::ok(strpos($body, 'Disallow: /.env') > strpos($body, 'User-agent: *'), 'inside the group');
        $s->wp('update_option("blog_public", 0); return true;');
        T::notContains('/.env', $c->get('/robots.txt')['body'], 'a site that discourages crawlers already says Disallow: /');
    });
    tw_site(['AB_HONEYPOT_MODE' => 'off'], function (WpSite $s) {
        $c = new Client($s->port);
        $c->accept = '*/*';
        T::notContains('/.env', $c->get('/robots.txt')['body']);
    });
});

T::test('(h) a ZERO-BEACON client is flagged and revoked; a client that loads the beacon is not (asset-ratio)', function () {
    tw_site(['AB_BEACON_MODE' => 'enforce', 'AB_BEACON_MIN_LOADS' => '3', 'AB_REVOKE_SCORE' => '30'], function (WpSite $s) {
        // curl-like: perfectly valid cookie, never fetches the beacon
        $tool = new Client($s->port, '198.51.100.7');
        $tool->passGate(TD_PAGE);
        $kinds = [];
        for ($i = 1; $i <= 5; $i++) {
            $kinds[] = td_kind($tool->get(td_url($i)));
        }
        T::eq(['app', 'app', 'challenge', 'challenge', 'challenge'], $kinds, 'flagged on the 3rd HTML load without a single beacon, then forced to a harder challenge');
        $sig = td_events($s, 'signal', 'beacon-missing');
        T::eq(1, count($sig), 'one signal line (not one per request)');
        T::eq(30, $sig[0]['pts']);
        T::eq(1, count(td_events($s, 'revoke', 'score:beacon-missing')), 'revocation reason score:beacon-missing');
        T::eq(12, Client::parseChallenge($tool->get(TD_PAGE)['body'])['bits'], 'tier 3');

        // browser-like: fetches the beacon the Link header points at, after every load
        $browser = new Client($s->port, '198.51.100.8');
        $browser->passGate(TD_PAGE);
        for ($i = 1; $i <= 12; $i++) {
            $page = $browser->get(td_url($i));
            T::eq('app', td_kind($page), "browser load $i");
            $url = td_beacon_url($page);
            T::ok($url !== null, 'Link: rel=preload; as=image on HTML navigations');
            T::eq(200, $browser->get($url, ['Accept' => 'image/avif,image/webp,*/*'])['status']);
        }
        T::eq(1, count(td_events($s, 'revoke')), 'only the tool was revoked');
    });
});

T::test('beacon endpoint: 43-byte GIF, never cached, no cookie, token identical for every visitor (cache-safe), header only on navigations, answered before the gate', function () {
    tw_site(['AB_BEACON_MODE' => 'enforce'], function (WpSite $s) {
        $a = new Client($s->port, '198.51.100.7');
        $a->passGate(TD_PAGE);
        $b = new Client($s->port, '198.51.100.8');
        $b->passGate(TD_PAGE);
        $pa = $a->get(TD_PAGE);
        $pb = $b->get(TD_PAGE);
        if (td_beacon_url($pa) !== td_beacon_url($pb)) {                 // the token is bucketed per hour: retry across a bucket boundary
            $pa = $a->get(TD_PAGE);
            $pb = $b->get(TD_PAGE);
        }
        T::eq(td_beacon_url($pa), td_beacon_url($pb), 'byte-identical Link header for different visitors (cache-safe)');
        T::ok(strpos((string)td_beacon_url($pa), '/?pow_shield_beacon=') === 0, 'a same-origin relative URL: ' . td_beacon_url($pa));
        $img = $a->get((string)td_beacon_url($pa), ['Accept' => 'image/*']);
        T::eq('image/gif', $img['headers']['content-type'][0] ?? '');
        T::eq(43, strlen($img['body']));
        T::eq('GIF89a', substr($img['body'], 0, 6));
        T::contains('no-store', $img['headers']['cache-control'][0] ?? '');
        T::ok(!isset($img['headers']['set-cookie']), 'the beacon never sets cookies');
        // answered BEFORE the gate: a visitor without a pass gets the image, not the challenge page; garbage tokens get the same bytes (no oracle)
        $anon = new Client($s->port, '198.51.100.9');
        T::eq(43, strlen($anon->get((string)td_beacon_url($pa), ['Accept' => 'image/*'])['body']));
        T::eq(43, strlen($a->get('/?pow_shield_beacon=garbage', ['Accept' => 'image/*'])['body']));
        // not on non-navigations (XHR, curl) and not on HEAD
        $a->accept = '*/*';
        T::ok(td_beacon_url($a->get(TD_PAGE)) === null, 'no Link header for non-navigation requests');
        $a->accept = 'text/html';
        T::ok(td_beacon_url($a->req('HEAD', TD_PAGE)) === null, 'no Link header on HEAD');
    });
    tw_site(['AB_BEACON_MODE' => 'off'], function (WpSite $s) {
        $a = new Client($s->port);
        $a->passGate(TD_PAGE);
        T::ok(td_beacon_url($a->get(TD_PAGE)) === null, 'off => no header');
    });
});

T::test('beacon in monitor (default): signals and "would revoke" are logged, nothing is revoked', function () {
    tw_site(['AB_BEACON_MIN_LOADS' => '3', 'AB_REVOKE_SCORE' => '30'], function (WpSite $s) {
        $tool = new Client($s->port);
        $tool->passGate(TD_PAGE);
        for ($i = 1; $i <= 6; $i++) {
            T::eq('app', td_kind($tool->get(td_url($i))), 'monitor never changes the response');
        }
        $m = td_events($s, 'monitor', 'beacon-missing');
        T::eq(1, count($m));
        T::eq('monitor', $m[0]['mode']);
        T::eq(1, count($s->logWhy('would-revoke')), 'the combined score WOULD have revoked');
        T::eq(0, count(td_events($s, 'revoke')));
    });
});

T::test('velocity: a burst far above human speed is flagged and revoked (enforce)', function () {
    tw_site(['AB_VELOCITY_MODE' => 'enforce', 'AB_VELOCITY_MAX' => '5', 'AB_VELOCITY_WINDOW' => '60', 'AB_REVOKE_SCORE' => '25'], function (WpSite $s) {
        $c = new Client($s->port);
        $c->passGate(TD_PAGE);
        $kinds = [];
        for ($i = 1; $i <= 8; $i++) {
            $kinds[] = td_kind($c->get(td_url($i)));
        }
        T::eq(['app', 'app', 'app', 'app', 'app', 'challenge', 'challenge', 'challenge'], $kinds);
        T::eq(1, count(td_events($s, 'signal', 'velocity')));
        $slow = new Client($s->port, '198.51.100.9');
        $slow->passGate(TD_PAGE);
        for ($i = 1; $i <= 4; $i++) {
            T::eq('app', td_kind($slow->get(td_url($i))), 'a human pace is never flagged');
        }
    });
});

T::test('404 ratio: a client that mostly asks for things that do not exist is flagged (WordPress 404 pages, recorded at shutdown)', function () {
    tw_site(['AB_RATIO404_MODE' => 'enforce', 'AB_RATIO404_MIN' => '8', 'AB_RATIO404_PCT' => '50', 'AB_REVOKE_SCORE' => '35'], function (WpSite $s) {
        $fuzz = new Client($s->port, '198.51.100.7');
        $fuzz->passGate(TD_PAGE);
        $kinds = [];
        for ($i = 1; $i <= 10; $i++) {
            $r = $fuzz->get('/missing-page-' . $i);
            $kinds[] = $r['status'] === 404 ? '404' : (tg_challenge($r) ? 'challenge' : 'other:' . $r['status']);
        }
        T::ok(in_array('challenge', $kinds, true), 'revoked once >= 50% of >= 8 gated responses were 404: ' . implode(',', $kinds));
        T::eq('404', $kinds[0]);
        T::eq(1, count(td_events($s, 'signal', 'ratio404')));
        // ordinary browsing with the odd 404 is fine (3 of 12)
        $user = new Client($s->port, '198.51.100.8');
        $user->passGate(TD_PAGE);
        for ($i = 1; $i <= 12; $i++) {
            $res = $user->get($i % 4 === 0 ? '/missing-page-x' . $i : td_url($i));
            T::ok($res['status'] === 200 || $res['status'] === 404, "normal browsing $i: " . $res['status']);
        }
        T::eq('app', td_kind($user->get(TD_PAGE)), 'not flagged');
    });
});

T::test('default-tool User-Agents are SCORED (tier up), never blocked; only an EMPTY UA is refused - and only in enforce mode', function () {
    tw_site(['AB_UA_MODE' => 'enforce'], function (WpSite $s) {
        $browser = new Client($s->port, '198.51.100.7');
        $tool = new Client($s->port, '198.51.100.8', 'python-requests/2.31.0');
        $sqlmap = new Client($s->port, '198.51.100.9', 'sqlmap/1.7.11#stable (https://sqlmap.org)');
        T::eq(8, Client::parseChallenge($browser->get('/')['body'])['bits'], 'browser: tier 0');
        $r = $tool->get('/');
        T::ok(tg_challenge($r), 'a tool UA still gets a normal challenge page (not blocked)');
        T::eq(9, Client::parseChallenge($r['body'])['bits'], 'but one tier up (score 30)');
        T::eq(9, Client::parseChallenge($sqlmap->get('/')['body'])['bits']);
        $empty = new Client($s->port, '198.51.100.10', '');
        $r = $empty->get('/');
        T::eq(403, $r['status'], 'empty UA: the one hard block');
        T::eq('Forbidden.', $r['body']);
        T::ok(count($s->logWhy('empty-ua')) >= 1);
    });
    tw_site([], function (WpSite $s) {                                    // monitor (default): nothing changes
        $tool = new Client($s->port, '198.51.100.8', 'python-requests/2.31.0');
        T::eq(8, Client::parseChallenge($tool->get('/')['body'])['bits'], 'monitor: no score change');
        $empty = new Client($s->port, '198.51.100.10', '');
        T::ok(tg_challenge($empty->get('/')), 'monitor: an empty UA is logged, not blocked');
        T::ok(count(td_events($s, 'monitor', 'empty-ua')) >= 1);
    });
});

T::test('signals FOLD into one score: tool UA + zero beacons + burst cross the default threshold (80) although each alone does not; AB_REVOKE_ACTION=block answers 403', function () {
    tw_site(['AB_UA_MODE' => 'enforce', 'AB_BEACON_MODE' => 'enforce', 'AB_BEACON_MIN_LOADS' => '3', 'AB_VELOCITY_MODE' => 'enforce', 'AB_VELOCITY_MAX' => '5', 'AB_VELOCITY_WINDOW' => '60'], function (WpSite $s) {
        $scanner = new Client($s->port, '198.51.100.7', 'python-requests/2.31.0');
        $scanner->passGate(TD_PAGE);
        $kinds = [];
        for ($i = 1; $i <= 8; $i++) {
            $kinds[] = td_kind($scanner->get(td_url($i)));
        }
        T::eq(['app', 'app', 'app', 'app', 'app', 'challenge', 'challenge', 'challenge'], $kinds, 'ua-tool 30 -> +beacon 30 (60) -> +velocity 25 (85 >= 80): revoked on the 6th request');
        $rev = td_events($s, 'revoke');
        T::eq(1, count($rev));
        foreach (['ua-tool', 'beacon-missing', 'velocity'] as $sig) {
            T::contains($sig, $rev[0]['why']);
        }
        $sigs = array_map(static fn($e) => $e['why'], td_events($s, 'signal'));
        sort($sigs);
        T::eq(['beacon-missing', 'ua-tool', 'velocity'], array_values($sigs));
    });
    tw_site(['AB_UA_MODE' => 'enforce', 'AB_BEACON_MODE' => 'enforce', 'AB_BEACON_MIN_LOADS' => '3'], function (WpSite $s) {
        $scanner = new Client($s->port, '198.51.100.7', 'python-requests/2.31.0');
        $scanner->passGate(TD_PAGE);
        for ($i = 1; $i <= 4; $i++) {
            T::eq('app', td_kind($scanner->get(td_url($i))), 'ua-tool 30 + beacon 30 = 60 < 80: still allowed');
        }
    });
    tw_site(['AB_BEACON_MODE' => 'enforce', 'AB_BEACON_MIN_LOADS' => '3', 'AB_REVOKE_SCORE' => '30', 'AB_REVOKE_ACTION' => 'block'], function (WpSite $s) {
        $c = new Client($s->port);
        $c->passGate(TD_PAGE);
        $codes = [];
        for ($i = 1; $i <= 4; $i++) {
            $codes[] = $c->get(td_url($i))['status'];
        }
        T::eq([200, 200, 403, 403], $codes, 'AB_REVOKE_ACTION=block answers 403 instead of a tier-3 challenge');
    });
});

T::test('a normal human session is never revoked even with EVERY signal in enforce mode (no lock-out of humans)', function () {
    tw_site(['AB_HONEYPOT_MODE' => 'enforce', 'AB_BEACON_MODE' => 'enforce', 'AB_VELOCITY_MODE' => 'enforce', 'AB_RATIO404_MODE' => 'enforce', 'AB_UA_MODE' => 'enforce'], function (WpSite $s) {
        $c = new Client($s->port, '198.51.100.7', 'Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0');
        $c->passGate(TD_PAGE);
        for ($i = 1; $i <= 16; $i++) {
            $page = $c->get(td_url($i));
            T::eq('app', td_kind($page), "page view $i");
            $url = td_beacon_url($page);
            if ($url !== null) {
                $c->get($url, ['Accept' => 'image/avif,image/webp,*/*']);          // the browser's preload fetch
            }
            if ($i === 5 || $i === 11) {
                $c->get('/apple-touch-icon.png');                                  // the odd 404 a browser produces by itself
            }
            $c->get('/robots.txt');                                                // not gated, not counted
        }
        T::eq(0, count(td_events($s, 'revoke')), 'no revocation');
        T::eq([], $s->logWhy('would-revoke'));
        T::eq('app', td_kind($c->get(TD_PAGE)));
    });
});

T::test('privacy: detection logs carry reason codes and hashed ids only (no raw IP, User-Agent, cookie, token or account)', function () {
    tw_site(['AB_HONEYPOT_MODE' => 'enforce', 'AB_BEACON_MODE' => 'enforce', 'AB_BEACON_MIN_LOADS' => '2', 'AB_REVOKE_SCORE' => '30', 'AB_UA_MODE' => 'enforce'], function (WpSite $s) {
        $c = new Client($s->port, '198.51.100.77', 'python-requests/2.31.0');
        $c->passGate(TD_PAGE);
        $cid = iw_pass($c->jar['abp'])['cid'];
        for ($i = 1; $i <= 3; $i++) {
            $c->get(td_url($i));
        }
        $c->get('/.env');
        $raw = (string)file_get_contents($s->logDir . '/decisions-' . gmdate('Ymd') . '.jsonl');
        foreach (['198.51.100.77', 'python-requests', $cid, 'abp=', 'v3.'] as $leak) {
            T::notContains($leak, $raw, "log leaks $leak");
        }
        foreach (['signal', 'revoke', 'honeypot', 'challenge'] as $ev) {
            T::ok(strpos($raw, '"ev":"' . $ev . '"') !== false, "event $ev is logged");
        }
        foreach ($s->log() as $rec) {
            T::ok(!isset($rec['ip']) && !isset($rec['ua']) && !isset($rec['cid']), 'only hashed ipp/cidh fields');
        }
    });
});
