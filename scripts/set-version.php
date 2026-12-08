#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Keeps the PLUGIN version in sync everywhere it is printed.
 *
 *   php scripts/set-version.php --check     verify every location equals ./VERSION (exit 1 on drift)
 *   php scripts/set-version.php 2.1.0       write the new version everywhere
 *   php scripts/set-version.php --list
 *
 * Never creates a git tag or a release; add the CHANGELOG heading `## [X.Y.Z]` yourself.
 * (The bundled core library has its own version: includes/lib/SOURCE.)
 */
if (PHP_SAPI !== 'cli') {
    exit(1);
}
$root = dirname(__DIR__);
/** file => [regex with ONE capture group around the version, badge-escape] */
$locations = [
    'pow-shield.php'  => ['/^ \* Version:\s+(\S+)/m', false],
    'pow-shield.php#const' => ['/define\(\'POW_SHIELD_VERSION\', \'([^\']+)\'\)/', false],
    'readme.txt'      => ['/^Stable tag:\s*(\S+)/m', false],
    'README.md'       => ['/badge\/version-([0-9A-Za-z.\-]+?)-orange/', true],
];
$version = trim((string)@file_get_contents($root . '/VERSION'));
$mode = $argv[1] ?? '--check';
if ($mode === '--list') {
    echo implode("\n", array_keys($locations)), "\n";
    exit(0);
}
$semver = '/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?$/';
$bad = 0;
if ($mode === '--check') {
    if (!preg_match($semver, $version)) {
        fwrite(STDERR, "VERSION is not semantic: '$version'\n");
        exit(1);
    }
    foreach ($locations as $key => [$re, $badge]) {
        $f = explode('#', $key)[0];
        if (!preg_match($re, (string)@file_get_contents($root . '/' . $f), $m)) {
            fwrite(STDERR, "MISSING  $key\n");
            $bad++;
            continue;
        }
        $found = $badge ? str_replace('--', '-', $m[1]) : $m[1];
        if ($found !== $version) {
            fwrite(STDERR, "DRIFT    $key has $found, VERSION is $version\n");
            $bad++;
        }
    }
    if (strpos((string)@file_get_contents($root . '/CHANGELOG.md'), '## [' . $version . ']') === false) {
        fwrite(STDERR, "CHANGELOG.md has no heading '## [$version]'\n");
        $bad++;
    }
    echo $bad === 0 ? "version $version is consistent in " . count($locations) . " locations + CHANGELOG\n" : '';
    exit($bad === 0 ? 0 : 1);
}
if (!preg_match($semver, $mode)) {
    fwrite(STDERR, "usage: set-version.php --check | --list | MAJOR.MINOR.PATCH[-pre]\n");
    exit(2);
}
file_put_contents($root . '/VERSION', $mode . "\n");
foreach ($locations as $key => [$re, $badge]) {
    $f = explode('#', $key)[0];
    $s = (string)file_get_contents($root . '/' . $f);
    $new = $badge ? str_replace('-', '--', $mode) : $mode;
    $out = preg_replace_callback($re, static fn(array $m): string => str_replace($m[1], $new, $m[0]), $s, 1, $n);
    if ($n < 1) {
        fwrite(STDERR, "no marker for $key\n");
        $bad++;
        continue;
    }
    file_put_contents($root . '/' . $f, $out);
    echo "updated $key\n";
}
echo "VERSION -> $mode.  Add a '## [$mode]' heading to CHANGELOG.md and run --check.\n";
exit($bad === 0 ? 0 : 1);
