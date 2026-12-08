<?php
declare(strict_types=1);

T::suite('Settings, secrets, store (real WordPress + database)');

T::test('settings: schema-driven sanitising, clamping, compaction (defaults are not stored), wp-config constants lock fields', function () {
    tw_site(['AB_BITS_T0' => '8'], function (WpSite $s) {
        $r = $s->wp('Pow_Shield_Settings::boot();
            $a = Pow_Shield_Settings::sanitize([
              "enabled" => "1", "AB_COOKIE_TTL" => "999999", "AB_VELOCITY_MAX" => "1", "AB_BITS_T0" => "20",
              "AB_WP_MODE_LOGIN" => "bogus", "AB_WP_MODE_REST" => "monitor",
              "AB_EXCLUDE_PATHS" => "/a/\n  /b ,/c\n<script>alert(1)</script>",
              "AB_UA_MODE" => "enforce", "AB_FP_TRUST" => "nonsense", "AB_WP_ALLOW_XMLRPC" => "1", "AB_TLS_FP_HEADER_JA4" => "CF-JA4\r\nX: y",
            ]);
            return ["saved" => $a, "locked" => Pow_Shield_Settings::locked("AB_BITS_T0"), "effective_t0" => Pow_Shield_Settings::effective("AB_BITS_T0"),
                    "t0_resolver" => PowConfig::int("AB_BITS_T0", 18), "ttl_default" => Pow_Shield_Settings::effective("AB_COOKIE_TTL")];');
        $a = $r['saved'];
        T::eq('86400', $a['AB_COOKIE_TTL'], 'int clamped to its maximum');
        T::eq('3', $a['AB_VELOCITY_MAX'], 'int clamped to its minimum');
        T::ok(!isset($a['AB_BITS_T0']), 'a field locked by a wp-config constant keeps the saved value (nothing saved)');
        T::ok($r['locked'] === true && $r['effective_t0'] === '8' && $r['t0_resolver'] === 8, 'the constant wins');
        T::ok(!isset($a['AB_WP_MODE_LOGIN']), 'an invalid mode falls back to the default, which is not stored');
        T::eq('monitor', $a['AB_WP_MODE_REST']);
        T::notContains('<', $a['AB_EXCLUDE_PATHS'], 'tags stripped');
        T::contains('/a/,/b,/c', $a['AB_EXCLUDE_PATHS']);
        T::eq('enforce', $a['AB_UA_MODE']);
        T::ok(!isset($a['AB_FP_TRUST']), 'invalid select -> default');
        T::eq('1', $a['AB_WP_ALLOW_XMLRPC']);
        T::notContains("\n", $a['AB_TLS_FP_HEADER_JA4'], 'header names cannot carry line breaks');
        T::eq('0', $a['AB_SHOW_VERSION'], 'an UNCHECKED checkbox is absent from the form and therefore off (compaction keeps it because its default is on)');
        T::ok(!isset($a['AB_COOKIE_SECURE']) && !isset($a['enabled']), 'unknown keys are dropped; enabled=1 is the default');
        $a2 = $s->wp('Pow_Shield_Settings::boot(); $once = Pow_Shield_Settings::sanitize(["enabled" => "1", "AB_WP_MODE_REST" => "monitor", "AB_UA_MODE" => "enforce"]); return ["once" => $once, "twice" => Pow_Shield_Settings::sanitize($once), "thrice" => Pow_Shield_Settings::sanitize(Pow_Shield_Settings::sanitize($once))];');
        T::eq($a2['once'], $a2['twice'], 'sanitising is IDEMPOTENT (WordPress may run the callback twice)');
        T::eq($a2['once'], $a2['thrice']);
        T::eq('2', $a2['once']['_v']);
        $d = $s->wp('Pow_Shield_Settings::boot(); return Pow_Shield_Settings::sanitize(["enabled" => "0"]);');
        T::eq('0', $d['enabled'], 'disabling is stored');
    });
});

T::test('upgrade from 1.x: options are converted, substring exclusions are NOT carried over, new coverage starts in monitor', function () {
    tw_site([], function (WpSite $s) {
        $r = $s->wp('Pow_Shield_Settings::boot();
            delete_option("pow_shield_settings");
            update_option("pow_shield_options", ["enabled" => true, "protect_login" => false, "cookie_ttl" => 7200, "bits_desktop" => 20, "bits_mobile" => 16, "bits_privacy" => 14,
               "exclude_paths" => ["/webhooks", "wp-json", "/api/hook?x=1", "  ", "feed"]]);
            Pow_Shield_Settings::flush();
            Pow_Shield_Settings::migrate_legacy();
            return ["s" => Pow_Shield_Settings::saved(), "n" => get_option("pow_shield_upgrade_notice")];');
        $m = $r['s'];
        T::eq('7200', $m['AB_COOKIE_TTL']);
        T::eq('16', $m['AB_BITS_MOBILE']);
        T::eq('14', $m['AB_BITS_PRIVACY']);
        T::eq('off', $m['AB_WP_MODE_LOGIN'], 'protect_login=false becomes login class off');
        T::eq('/webhooks,/api/hook?x=1', $m['AB_EXCLUDE_PATHS']);
        T::eq(['wp-json', 'feed'], $r['n']['dropped'], 'fragments that were not paths are reported, not silently reinterpreted');
        foreach (['POST', 'REST', 'AJAX', 'XMLRPC', 'ADMIN'] as $cls) {
            T::eq('monitor', $m['AB_WP_MODE_' . $cls], "new coverage $cls starts in monitor on upgraded sites");
        }
        T::ok(!isset($m['AB_WP_MODE_PAGES']), 'the gate that existed in 1.x stays enforced');
        // and it really behaves that way over HTTP: REST is open (monitor, logged), pages are gated
        $c = new Client($s->port);
        $c->accept = '*/*';
        $rest = $c->get('/wp-json/wp/v2/posts');
        T::eq(200, $rest['status'], 'REST not enforced on an upgraded site yet');
        T::ok(count(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'monitor' || (($e['ev'] ?? '') === 'gate' && ($e['mode'] ?? '') === 'monitor'))) >= 1, 'the would-be decision is logged');
        $c->accept = 'text/html';
        T::ok(tg_challenge($c->get('/hello-pow/')), 'front-end pages still gated');
    });
});

T::test('secrets: a weak wp-config.php constant is IGNORED (never used, never an outage); a strong one is used; rotation keeps one previous secret', function () {
    tw_site(['POW_SHIELD_SECRET' => 'your-64-char-random-hex-string-here'], function (WpSite $s) {
        $r = $s->wp('Pow_Shield_Settings::boot(); $sec = Pow_Shield_Settings::secret(); return ["weak" => Pow_Shield_Settings::weak_constant_secret(), "len" => strlen($sec), "err" => PowKeys::secretError($sec), "ready" => PowKeys::readiness(), "is_const" => $sec === POW_SHIELD_SECRET];');
        T::eq(true, $r['weak']);
        T::eq(64, $r['len']);
        T::eq(null, $r['err']);
        T::eq(null, $r['ready']);
        T::eq(false, $r['is_const']);
        $c = new Client($s->port);
        T::eq(200, $c->passGate('/')['status'], 'the site works with the generated secret');
    });
    $strong = bin2hex(random_bytes(32));
    tw_site(['POW_SHIELD_SECRET' => $strong], function (WpSite $s) use ($strong) {
        T::eq(true, $s->wp('Pow_Shield_Settings::boot(); return Pow_Shield_Settings::secret() === POW_SHIELD_SECRET && !Pow_Shield_Settings::weak_constant_secret();'));
        $c = new Client($s->port);
        $c->passGate('/');
        [$ok, $p] = PowToken::parse($c->jar['abp'], 'pass', null);
        T::ok($ok === false, 'the test runner uses another secret: it cannot verify the cookie (signed with the wp-config secret)');
        PowConfig::override(['AB_POW_SECRET' => $strong]);
        PowKeys::resetCache();
        T::ok(PowToken::parse($c->jar['abp'], 'pass')[0], 'but it verifies with the wp-config secret');
        T::reset();
    });
    tw_site([], function (WpSite $s) {
        $c = new Client($s->port);
        $c->passGate('/');
        T::ok(!tg_challenge($c->get('/hello-pow/')));
        $s->wp('Pow_Shield_Settings::boot(); Pow_Shield_Settings::rotate_secret(); return true;');
        T::ok(!tg_challenge($c->get('/hello-pow/')), 'after ONE rotation the old pass still works (previous secret kept)');
        $s->wp('Pow_Shield_Settings::boot(); Pow_Shield_Settings::rotate_secret(); return true;');
        T::ok(tg_challenge($c->get('/hello-pow/')), 'after TWO rotations it is gone');
    });
});

T::test('DB store: add() is set-if-absent, incr() exact, TTL honoured (single process)', function () {
    tw_site([], function (WpSite $s) {
        $r = $s->wp('Pow_Shield_Settings::boot();
            $st = new Pow_Shield_Store("db"); PowTime::set(1700000000); $o = [];
            $o["add1"] = $st->add("k", "v1", 10); $o["add2"] = $st->add("k", "v2", 10); $o["get"] = $st->get("k");
            $o["i"] = [$st->incr("c", 10), $st->incr("c", 10), $st->incr("c", 10, 5)]; $o["cget"] = $st->get("c");
            $st->set("s", ["a" => 1, "b" => [2]], 10); $o["arr"] = $st->get("s");
            PowTime::advance(11);
            $o["expired"] = $st->get("k"); $o["readd"] = $st->add("k", "v3", 10); $o["incr_after_expiry"] = $st->incr("c", 10);
            $st->delete("k"); $o["deleted"] = $st->get("k");
            PowTime::advance(100); $o["gc"] = $st->gc() >= 2; $o["count"] = $st->count();
            global $wpdb; $o["table"] = Pow_Shield_Store::table();
            $o["raw_keys_in_clear"] = (int)$wpdb->get_var("SELECT COUNT(*) FROM " . Pow_Shield_Store::table() . " WHERE k IN (\"k\", \"c\", \"s\")");
            return $o;');
        T::eq([true, false, 'v1'], [$r['add1'], $r['add2'], $r['get']]);
        T::eq([1, 2, 7], $r['i']);
        T::eq(7, $r['cget']);
        T::eq(['a' => 1, 'b' => [2]], $r['arr']);
        T::eq(null, $r['expired']);
        T::eq(true, $r['readd'], 'an EXPIRED entry can be added again');
        T::eq(1, $r['incr_after_expiry'], 'the window restarts after expiry');
        T::eq(null, $r['deleted']);
        T::ok($r['gc']);
        T::eq(0, $r['count'], 'gc removed everything that expired');
        T::eq(0, $r['raw_keys_in_clear'], 'keys are hashed in the table');
    });
});

T::test('DB store atomicity ACROSS PROCESSES: exactly one winner per add(), every incr() returns a distinct exact value (no lost update)', function () {
    tw_site([], function (WpSite $s) {
        $worker = 'Pow_Shield_Settings::boot(); $st = new Pow_Shield_Store("db"); $won = []; $vals = [];
            for ($i = 0; $i < 15; $i++) { if ($st->add("race:" . $i, getmypid(), 600)) { $won[] = $i; } }
            for ($i = 0; $i < 40; $i++) { $vals[] = $st->incr("ctr", 600); }
            return ["won" => $won, "vals" => $vals];';
        $res = $s->wpMany(array_fill(0, 6, $worker));
        $won = [];
        $vals = [];
        foreach ($res as $r) {
            foreach ($r['won'] as $k) {
                $won[$k] = ($won[$k] ?? 0) + 1;
            }
            $vals = array_merge($vals, $r['vals']);
        }
        T::eq(15, count($won), 'every contested key was won by somebody');
        foreach ($won as $k => $n) {
            T::eq(1, $n, "race:$k won exactly once (single-use jti semantics)");
        }
        sort($vals);
        T::eq(range(1, 240), $vals, '6 processes x 40 increments returned 1..240 with no duplicate and no gap');
    });
});

T::test('cache-mode store (wp_cache_add / wp_cache_incr) has the same semantics', function () {
    tw_site([], function (WpSite $s) {
        $r = $s->wp('Pow_Shield_Settings::boot(); $st = new Pow_Shield_Store("cache");
            return ["a" => [$st->add("x", 1, 60), $st->add("x", 2, 60)], "g" => $st->get("x"), "i" => [$st->incr("n", 60), $st->incr("n", 60, 3)], "n" => $st->get("n"),
                    "d" => (function () use ($st) { $st->delete("x"); return $st->get("x"); })(), "gc" => $st->gc()];');
        T::eq([true, false], $r['a']);
        T::eq(1, $r['g']);
        T::eq([1, 4], $r['i']);
        T::eq(4, $r['n']);
        T::eq(null, $r['d']);
        T::eq(0, $r['gc']);
    });
});

T::test('uninstall removes options, the state table, the legacy data and the log directory', function () {
    tw_site([], function (WpSite $s) {
        $r = $s->wp('Pow_Shield_Settings::boot(); global $wpdb;
            update_option("pow_shield_options", ["enabled" => true]); $dir = Pow_Shield_Settings::log_dir(); file_put_contents($dir . "/decisions-20250101.jsonl", "{}");
            $before = [(bool)get_option("pow_shield_secret"), (bool)$wpdb->get_var("SHOW TABLES LIKE \"" . Pow_Shield_Store::table() . "\""), is_dir($dir)];
            define("WP_UNINSTALL_PLUGIN", true); require POW_SHIELD_DIR . "uninstall.php";
            $after = [(bool)get_option("pow_shield_secret"), (bool)get_option("pow_shield_options"), (bool)get_option("pow_shield_settings"), (bool)$wpdb->get_var("SHOW TABLES LIKE \"" . Pow_Shield_Store::table() . "\""), is_dir($dir)];
            return ["before" => $before, "after" => $after];');
        T::eq([true, true, true], $r['before']);
        T::eq([false, false, false, false, false], $r['after']);
    });
});
