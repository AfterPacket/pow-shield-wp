<?php
declare(strict_types=1);

T::suite('Real browser (headless Chrome / Edge) against a real WordPress');

/*
 * Everything else in this suite drives the site with an HTTP client plus a PHP/Node solver.  Here a REAL browser engine loads the pages: the challenge page
 * runs under its nonce CSP, the Web Worker solves the proof of work at the REAL difficulty (18 bits), action.js (the script the plugin prints, configured by
 * its own data-* attributes) solves the per-request work of a login and a search, and Chromium decides whether to honour `Link: rel=preload` for the beacon.
 *
 * Needs Chrome, Chromium or Edge (AB_TEST_BROWSER=/path/to/binary, or a default install location); otherwise the tests skip.
 */

function tb_browser(): ?string
{
    foreach ([(string)getenv('AB_TEST_BROWSER'), 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', 'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
              'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', 'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
              '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/microsoft-edge'] as $b) {
        if ($b !== '' && is_file($b)) {
            return $b;
        }
    }
    return null;
}

/**
 * Drive the browser through DevTools (tests/js/browser-steps.js): one session, cookies persist between the steps.  Each step waits (real time) until the
 * DOM contains one of the `until` strings.  @param list<array{url:string,until:string|list<string>,timeout?:int,settle?:int}> $steps  @return list<array{url:string,matched:bool,ms:int,dom:string}>
 */
function tb_steps(string $browser, array $steps): array
{
    foreach ($steps as $st) {
        Loopback::assert((string)parse_url($st['url'], PHP_URL_HOST));
    }
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'abchrome_' . bin2hex(random_bytes(4));
    $file = $dir . '.steps.json';
    file_put_contents($file, json_encode($steps));
    $out = [];
    $rc = 0;
    exec('"' . (string)Tools::node() . '" ' . escapeshellarg(dirname(__DIR__) . '/js/browser-steps.js') . ' ' . escapeshellarg($browser) . ' ' . escapeshellarg($dir) . ' ' . escapeshellarg($file) . ' 2>&1', $out, $rc);
    @unlink($file);
    $j = json_decode(implode("\n", $out), true);
    if (!is_array($j) || !isset($j['steps'])) {
        throw new RuntimeException('browser driver failed (' . $rc . '): ' . substr(implode("\n", $out), 0, 500));
    }
    return $j['steps'];
}

function tb_skip(): string
{
    $b = tb_browser();
    if ($b === null || Tools::node() === null) {
        T::skip('no Chrome / Chromium / Edge (set AB_TEST_BROWSER) or no node found');
    }
    return $b;
}

/** The markup the plugin prints for action.js, as a static test page that submits a login form by itself. */
function tb_login_page(WpSite $s, bool $withActionJs, string $user, string $pass): string
{
    $c = new Client($s->port);
    $c->passGate('/wp-login.php');
    $tag = '';
    if ($withActionJs) {
        $html = $c->get('/wp-login.php')['body'];
        preg_match('/<script id="pow-shield-action-js"[^>]*><\/script>/', $html, $m);
        $tag = $m[0] ?? '';
    }
    $page = '<!doctype html><meta charset="utf-8"><title>pow-test-login</title><body>'
        . '<form id="loginform" method="post" action="/wp-login.php">'
        . '<input name="log" value="' . htmlspecialchars($user) . '"><input name="pwd" type="password" value="' . htmlspecialchars($pass) . '">'
        . '<input type="submit" name="wp-submit" value="Log In"></form>' . $tag
        . '<script>window.addEventListener("load", function () { setTimeout(function () { document.getElementById("loginform").requestSubmit(document.querySelector("[name=wp-submit]")); }, 100); });</script></body>';
    return $s->writeCoreFile('pow-test-login-' . ($withActionJs ? 'js' : 'nojs') . '.html', $page);
}

T::test('a REAL browser passes the gate at the real difficulty (18 bits, Web Worker, nonce CSP), gets the page, and fetches the Link-preload beacon with its pass cookie', function () {
    $b = tb_skip();
    tw_site(['AB_BITS_T0' => '18', 'AB_BITS_T1' => '20', 'AB_BITS_T2' => '22', 'AB_BITS_T3' => '24', 'AB_BITS_MOBILE' => '18', 'AB_BITS_PRIVACY' => '16', 'AB_BITS_MIN' => '14', 'AB_BEACON_MODE' => 'enforce'], function (WpSite $s) use ($b) {
        $r = tb_steps($b, [['url' => $s->url . '/hello-pow/', 'until' => 'Searchable-unicorn-text', 'settle' => 1500]])[0];
        T::ok($r['matched'], 'the real page, after the browser solved the challenge and the script reloaded (' . $r['ms'] . ' ms): ' . substr(strip_tags($r['dom']), 0, 200));
        T::notContains('const TOKEN', $r['dom'], 'not the challenge page any more');
        $verify = array_values(array_filter($s->log(), static fn($e) => ($e['ev'] ?? '') === 'verify' && ($e['why'] ?? '') === 'ok'));
        T::eq(1, count($verify), 'one successful verification');
        T::eq(18, $verify[0]['bits'] ?? null, 'at the REAL tier-0 difficulty');
        T::eq([], $s->logWhy('ua-headless'), 'the browser identified itself like a normal one');
        T::ok($s->spyCount('beacon-request:cookie') >= 1, 'Chromium honoured Link: rel=preload and fetched the beacon WITH the pass cookie: ' . json_encode(array_values(array_unique($s->spy()))));
        T::$report['Real browser'] = sprintf('headless Chromium solved a real 18-bit challenge in a Web Worker and loaded the WordPress page in %.1f s', $r['ms'] / 1000);
    });
});

T::test('a REAL browser: action.js solves the per-request work of a login (the password is checked only after it) and of a search; without action.js the same form is refused', function () {
    $b = tb_skip();
    tw_site(['AB_ACTION_MODE_LOGIN' => 'enforce', 'AB_ACTION_MODE_SEARCH' => 'enforce', 'AB_ACTION_BITS_BASE' => '18', 'AB_BITS_T0' => '18', 'AB_BITS_T1' => '20', 'AB_BITS_T2' => '22', 'AB_BITS_T3' => '24', 'AB_BITS_MIN' => '14'], function (WpSite $s) use ($b) {
        $nojs = $s->url . tb_login_page($s, false, 'alice', 'AlicePass-456!');
        $withjs = $s->url . tb_login_page($s, true, 'alice', 'AlicePass-456!');
        $res = tb_steps($b, [
            ['url' => $s->url . '/hello-pow/', 'until' => 'Searchable-unicorn-text'],                       // 0: the pass cookie
            ['url' => $s->url . '/?s=unicorn', 'until' => ['Searchable-unicorn-text', 'Verification failed']],  // 1: search: interstitial -> action.js -> results
            ['url' => $nojs, 'until' => 'Verification failed'],                                              // 2: a plain form post: refused
            ['url' => $withjs, 'until' => ['profile', 'Profile', 'Verification failed']],                    // 3: the plugin's own action.js: logged in
        ]);
        T::ok($res[0]['matched'], 'the browser has a pass cookie now');
        T::ok($res[1]['matched'] && strpos($res[1]['dom'], 'Searchable-unicorn-text') !== false, 'search results shown after the browser paid for the search (' . $res[1]['ms'] . ' ms): ' . substr(strip_tags($res[1]['dom']), 0, 200));
        T::notContains('data-pow-autosubmit', $res[1]['dom'], 'the results page, not the interstitial');
        T::eq(1, $s->spyCount('search-query:unicorn'), 'WP_Query ran exactly once, for the paid search');
        T::ok($res[2]['matched'], 'a plain form post carries no work: refused (' . substr(strip_tags($res[2]['dom']), 0, 200) . ')');
        T::notContains('Verification failed', $res[3]['dom'], 'with action.js the login was not refused: ' . substr(strip_tags($res[3]['dom']), 0, 200));
        T::ok($res[3]['matched'] && (stripos($res[3]['dom'], 'profile') !== false), 'alice landed in the admin area (' . $res[3]['ms'] . ' ms)');
        T::eq(1, $s->spyCount('check_password'), 'the password was checked exactly once: for the form that brought work, never for the one that did not');
        $actions = array_values(array_filter($s->log(), static fn($e) => ($e['ev'] ?? '') === 'action'));
        T::ok(count(array_filter($actions, static fn($e) => ($e['why'] ?? '') === 'ok')) >= 2, 'two verified action works (search, login): ' . json_encode(array_column($actions, 'why')));
        T::ok(count(array_filter($actions, static fn($e) => ($e['why'] ?? '') === 'missing')) >= 1, 'and the refused form logged "missing"');
    });
});

T::test('a REAL browser posts a comment through the real comment form: action.js binds no account (the e-mail field is not picked up), solves, WordPress stores it', function () {
    $b = tb_skip();
    tw_site(['AB_ACTION_MODE_COMMENT' => 'enforce', 'AB_ACTION_BITS_BASE' => '18', 'AB_BITS_T0' => '18', 'AB_BITS_T1' => '20', 'AB_BITS_T2' => '22', 'AB_BITS_T3' => '24', 'AB_BITS_MIN' => '14'], function (WpSite $s) use ($b) {
        $pid = ta_post_id($s);
        $fill = static fn(string $text): string => "(function(){document.querySelector('#comment').value=" . json_encode($text) . ";"
            . "var a=document.querySelector('#author'); if (a) a.value='Browser Visitor'; var e=document.querySelector('#email'); if (e) e.value='visitor@example.org';"
            . "document.querySelector('#commentform').requestSubmit(); return true;})()";
        $res = tb_steps($b, [
            ['url' => $s->url . '/hello-pow/', 'until' => 'Searchable-unicorn-text'],                                                  // the pass cookie
            ['url' => $s->url . '/hello-pow/?n=2', 'until' => 'id="commentform"', 'ready' => "document.readyState === 'complete' && !!document.querySelector('#commentform') && document.querySelector('#commentform').__powAttached === true", 'eval' => $fill('Comment typed in a real browser'), 'until2' => ['awaiting moderation', 'Comment typed in a real browser'], 'timeout2' => 60000],
        ]);
        T::ok($res[1]['matched'], 'the comment was accepted after the browser paid for it (' . $res[1]['ms'] . ' ms): ' . substr(strip_tags($res[1]['dom']), 0, 300));
        T::eq(1, ta_comment_count($s, $pid), 'stored');
        $actions = array_values(array_filter($s->log(), static fn($e) => ($e['ev'] ?? '') === 'action'));
        T::ok(count(array_filter($actions, static fn($e) => ($e['why'] ?? '') === 'ok')) >= 1, 'verified action work: ' . json_encode(array_column($actions, 'why')));
        T::eq([], array_values(array_filter($actions, static fn($e) => ($e['why'] ?? '') === 'account-mismatch')), 'no account binding on the comment form (the e-mail field was not read)');
    });
});
