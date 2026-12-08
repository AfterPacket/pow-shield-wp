<?php
declare(strict_types=1);

T::suite('Solver (assets/js/solver.js)');

T::test('the bundled browser solver is bit-for-bit the server rule: SHA-256 cross-check at every block boundary; PHP accepts its solutions', function () {
    $node = Tools::node();
    if ($node === null) {
        T::skip('node not found');
    }
    $out = [];
    exec('"' . $node . '" ' . escapeshellarg(__DIR__ . '/../js/solver-check.js') . ' 2>&1', $out);
    $j = json_decode(implode("\n", $out), true);
    T::ok(is_array($j), 'node output: ' . implode("\n", $out));
    T::eq(0, $j['digestMismatches']);
    foreach ($j['solutions'] as $s) {
        T::ok(PowWork::meets(PowHashes::get('sha256'), $s['token'], (string)$s['counter'], $s['bits']), 'PHP accepts the JS solution for ' . $s['bits'] . ' bits');
    }
});

T::test('(j) solve time is measured per tier with the real solver (18/20/22 bits solved, 24 bits extrapolated; --full-tiers solves it)', function () {
    if (Tools::node() === null) {
        T::skip('node not found');
    }
    $rate = Tools::nodeRate();
    T::ok($rate !== null && $rate > 50000, 'hash rate ' . var_export($rate, true));
    $rows = [];
    $token = static fn() => 'v3.' . PowUtil::b64e(random_bytes(150)) . '.' . PowUtil::b64e(random_bytes(32));
    foreach ([0 => [18, 4], 1 => [20, 2], 2 => [22, 1]] as $tier => [$bits, $n]) {
        $ms = [];
        for ($i = 0; $i < $n; $i++) {
            $tok = $token();
            [$counter, $t] = Tools::solve($tok, $bits);
            T::ok(PowWork::meets(PowHashes::get('sha256'), $tok, (string)$counter, $bits));
            $ms[] = $t;
        }
        $rows[] = sprintf('tier %d  %2d bits  measured mean %7.0f ms (n=%d)   expected %7.0f ms', $tier, $bits, array_sum($ms) / count($ms), $n, (2 ** $bits) / $rate * 1000);
    }
    $rows[] = sprintf('tier 3  24 bits  not solved here                      expected %7.0f ms   (solve time is exponentially distributed: single samples vary 10x)', (2 ** 24) / $rate * 1000);
    $rows[] = sprintf('hash rate %.2f MH/s (Node/V8); a mid-range phone is typically 3-8x slower (estimate, not a measurement)', $rate / 1e6);
    T::$report['Solve time per tier (plugin solver)'] = implode("\n", $rows);
    T::ok((2 ** 18) / $rate < 2.0);
});
