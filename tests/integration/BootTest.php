<?php
declare(strict_types=1);

T::suite('WordPress boot');

/** Run $fn with a fresh real WordPress site; always destroys it. */
function tw_site(array $constants, callable $fn, array $options = [], array $server = ['kind' => 'php']): void
{
    if (($why = WpEnv::skipReason()) !== null) {
        T::skip($why);
    }
    if (($server['kind'] ?? 'php') === 'nginx' && WpSite::nginxBinaries() === null) {
        T::skip('nginx / php-cgi not found (set AB_TEST_NGINX=/path/to/nginx; php-cgi must sit next to php)');
    }
    $site = new WpSite($constants, $options, $server);
    try {
        $fn($site);
    } finally {
        $site->destroy();
    }
}

function tw_is_challenge(array $res): bool
{
    return $res['status'] === 200 && strpos($res['body'], 'pow_shield_verify') !== false;
}

T::test('a real WordPress site with the plugin boots; visitors get the challenge; robots.txt stays reachable', function () {
    tw_site([], function (WpSite $s) {
        $c = new Client($s->port);
        $r = $c->get('/');
        T::eq(200, $r['status'], substr($r['body'], 0, 300) . $s->debugLog());
        T::ok(tw_is_challenge($r), 'challenge page on the front page');
        T::contains('PoW Shield v3.0.0-main', $r['body'], 'plugin version in the challenge footer');
        T::eq(200, $c->get('/robots.txt')['status']);
        T::notContains('pow_shield_verify', $c->get('/robots.txt')['body']);
    });
});
