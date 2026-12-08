#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Vendors the pow-shield-php core library into this plugin (no Composer, no runtime dependency).
 *
 *   php scripts/sync-lib.php /path/to/pow-shield-php
 *
 * Copies   __ab/lib/*          -> includes/lib/
 *          __ab/solver.js      -> assets/js/solver.js
 *          __ab/action.js      -> assets/js/action.js
 * and records the source commit in includes/lib/SOURCE.  The ONLY transformation applied to PHP files is a WordPress
 * direct-access guard inserted after `declare(strict_types=1);`:
 *
 *     defined('ABSPATH') || exit;
 *
 * Never edit includes/lib by hand: fix it upstream (pow-shield-php) and sync again.
 */
$src = rtrim($argv[1] ?? '', '/\\');
$dst = dirname(__DIR__);
if ($src === '' || !is_file($src . '/__ab/lib/bootstrap.php')) {
    fwrite(STDERR, "usage: php scripts/sync-lib.php /path/to/pow-shield-php\n");
    exit(2);
}
$libDir = $dst . '/includes/lib';
@mkdir($libDir, 0775, true);
foreach (glob($libDir . '/*') ?: [] as $f) {
    if (is_file($f)) {
        unlink($f);
    }
}
$n = 0;
foreach (scandir($src . '/__ab/lib') ?: [] as $f) {
    if ($f === '.' || $f === '..' || is_dir($src . '/__ab/lib/' . $f)) {
        continue;
    }
    $body = (string)file_get_contents($src . '/__ab/lib/' . $f);
    if (substr($f, -4) === '.php') {
        $guard = "defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)\n";
        if (strpos($body, "declare(strict_types=1);\n") !== false) {
            $body = preg_replace('/declare\(strict_types=1\);\n/', "declare(strict_types=1);\n\n" . $guard, $body, 1) ?? $body;
        } else {
            $body = preg_replace('/^<\?php\s*\n/', "<?php\n" . $guard, $body, 1) ?? $body;     // challenge.tpl.php has no declare()
        }
    }
    file_put_contents($libDir . '/' . $f, str_replace("\r\n", "\n", $body));
    $n++;
}
copy($src . '/__ab/solver.js', $dst . '/assets/js/solver.js');
copy($src . '/__ab/action.js', $dst . '/assets/js/action.js');

$commit = trim((string)@shell_exec('git -C ' . escapeshellarg($src) . ' rev-parse HEAD 2>&1'));
$subject = trim((string)@shell_exec('git -C ' . escapeshellarg($src) . ' log -1 --format=%s 2>&1'));
$ver = trim((string)@file_get_contents($src . '/VERSION'));
file_put_contents($libDir . '/SOURCE', "pow-shield-php $ver\ncommit $commit\n$subject\n");
echo "synced $n files from $src (pow-shield-php $ver @ " . substr($commit, 0, 10) . ")\n";
