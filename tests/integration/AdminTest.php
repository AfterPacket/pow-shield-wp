<?php
declare(strict_types=1);

T::suite('Admin settings page (real WordPress)');

T::test('settings page: administrators only, saves through the settings API, escapes output, secret rotation needs a nonce', function () {
    tw_site([], function (WpSite $s) {
        $admin = new Client($s->port, '198.51.100.7');
        $r = tg_login($admin, 'admin', WpSite::ADMIN_PASS);
        T::eq(302, $r['status'], substr($r['body'], 0, 200));
        $page = $admin->get('/wp-admin/options-general.php?page=pow-shield');
        T::eq(200, $page['status'], substr(strip_tags($page['body']), 0, 300) . $s->debugLog());
        T::contains('PoW Shield', $page['body']);
        T::contains('v3.0.0-main', $page['body']);
        T::contains('Signing secret', $page['body']);
        T::contains('State store', $page['body']);
        T::contains('pow_shield_settings[AB_COOKIE_TTL]', $page['body']);
        T::contains('pow_shield_settings[AB_WP_ALLOW_XMLRPC]', $page['body']);

        preg_match('/name="_wpnonce" value="([^"]+)"/', $page['body'], $n);
        T::ok(isset($n[1]), 'settings nonce present');
        $save = $admin->post('/wp-admin/options.php', [
            'option_page' => 'pow_shield_settings_group', 'action' => 'update', '_wpnonce' => $n[1],
            '_wp_http_referer' => '/wp-admin/options-general.php?page=pow-shield',
            'pow_shield_settings' => ['enabled' => '1', 'AB_COOKIE_TTL' => '3600', 'AB_WP_MODE_REST' => 'monitor', 'AB_EXCLUDE_PATHS' => "/hooks\n<script>alert(1)</script>", 'AB_WP_EXEMPT_FEEDS' => '1', 'AB_HONEYPOT_BLOCK_IP' => '1', 'AB_SHOW_VERSION' => '1'],
        ]);
        T::eq(302, $save['status'], 'saved (redirect back): ' . substr(strip_tags($save['body']), 0, 200));
        $saved = $s->wp('Pow_Shield_Settings::boot(); return Pow_Shield_Settings::saved();');
        T::eq('3600', $saved['AB_COOKIE_TTL']);
        T::eq('monitor', $saved['AB_WP_MODE_REST']);
        T::notContains('<script', $saved['AB_EXCLUDE_PATHS'], 'stored sanitised');
        T::ok(!isset($saved['AB_SHOW_VERSION']) && !isset($saved['AB_WP_EXEMPT_FEEDS']), 'defaults are not stored: ' . json_encode($saved));
        $again = $admin->get('/wp-admin/options-general.php?page=pow-shield');
        T::contains('value="3600"', $again['body']);
        T::notContains('<script>alert(1)', $again['body'], 'output is escaped');

        // rotation: no nonce => refused; with the nonce from the page => done
        $noNonce = $admin->post('/wp-admin/admin-post.php', ['action' => 'pow_shield_rotate_secret']);
        T::ok(in_array($noNonce['status'], [403, 200], true) && strpos($noNonce['body'], 'link you followed has expired') !== false, 'CSRF protected: ' . $noNonce['status']);
        preg_match('/value="pow_shield_rotate_secret">\s*<input[^>]*value="([^"]+)"/s', $page['body'], $rn);
        T::ok(isset($rn[1]), 'rotation nonce present');
        $rot = $admin->post('/wp-admin/admin-post.php', ['action' => 'pow_shield_rotate_secret', '_wpnonce' => $rn[1], '_wp_http_referer' => '/wp-admin/options-general.php?page=pow-shield']);
        T::eq(302, $rot['status']);
        T::contains('rotated=1', $rot['headers']['location'][0] ?? '');
        T::eq(true, $s->wp('return strlen((string)get_option("pow_shield_secret_prev")) === 64;'), 'the previous secret is kept');

        // a subscriber cannot see or post the settings
        $alice = new Client($s->port, '198.51.100.8');
        tg_login($alice, 'alice', 'AlicePass-456!');
        T::ok(tg_logged_in($alice));
        T::eq(403, $alice->get('/wp-admin/options-general.php?page=pow-shield')['status']);
        $deny = $alice->post('/wp-admin/options.php', ['option_page' => 'pow_shield_settings_group', 'action' => 'update', '_wpnonce' => $n[1], 'pow_shield_settings' => ['enabled' => '0']]);
        T::ok($deny['status'] >= 400, 'a subscriber cannot disable the plugin: ' . $deny['status']);
        T::ok(!isset($s->wp('Pow_Shield_Settings::boot(); return Pow_Shield_Settings::saved();')['enabled']), 'still enabled');
    });
});

T::test('disabling the plugin in the settings really disables the gate; re-enabling restores it', function () {
    tw_site([], function (WpSite $s) {
        $c = new Client($s->port);
        T::ok(tg_challenge($c->get('/hello-pow/')));
        $s->wp('Pow_Shield_Settings::boot(); Pow_Shield_Settings::update(["enabled" => "0"]); return true;');
        T::ok(!tg_challenge($c->get('/hello-pow/')), 'disabled: no challenge');
        $c->accept = '*/*';
        T::eq(200, $c->get('/wp-json/wp/v2/posts')['status']);
        $s->wp('Pow_Shield_Settings::boot(); Pow_Shield_Settings::update(["enabled" => "1"]); return true;');
        T::ok(tg_challenge((new Client($s->port))->get('/hello-pow/')));
    });
});
