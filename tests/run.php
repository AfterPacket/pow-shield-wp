<?php
declare(strict_types=1);

/**
 * PoW Shield for WordPress - test runner (plain PHP CLI, no Composer).
 *
 *   php tests/run.php                       everything (needs WordPress + MariaDB for the integration suite)
 *   php tests/run.php --suite=unit          tests that need no WordPress
 *   php tests/run.php --suite=integration   a REAL WordPress site per scenario (php -S + MariaDB, loopback only)
 *   php tests/run.php --filter=login        only tests whose name contains "login"
 *
 * Environment for the integration suite (missing pieces make those tests SKIP):
 *   AB_TEST_WP_DIR=/path/to/wordpress                         extracted wordpress.org/latest.zip
 *   AB_TEST_DB_HOST=127.0.0.1 AB_TEST_DB_PORT=3306 AB_TEST_DB_USER=root AB_TEST_DB_PASS=
 */
if (PHP_SAPI !== 'cli') {
    exit("CLI only\n");
}
error_reporting(E_ALL);
set_error_handler(static function (int $no, string $str, string $file, int $line): bool {
    if (!(error_reporting() & $no)) {
        return false;
    }
    throw new ErrorException($str, 0, $no, $file, $line);
});

$root = dirname(__DIR__);
define('ABSPATH', sys_get_temp_dir() . DIRECTORY_SEPARATOR);          // the vendored library refuses to load without it
require $root . '/includes/lib/bootstrap.php';
require __DIR__ . '/lib/T.php';
require __DIR__ . '/lib/Http.php';
require __DIR__ . '/lib/Tools.php';
require __DIR__ . '/lib/WpSite.php';

$opts = getopt('', ['suite::', 'filter::']);
$suite = (string)($opts['suite'] ?? 'all');
$filter = isset($opts['filter']) ? (string)$opts['filter'] : null;

T::$secret = bin2hex(random_bytes(32));
echo "pow-shield-wp tests  (PHP " . PHP_VERSION . ", suite=$suite)\n";
$skip = WpEnv::skipReason();
echo $skip === null ? "WordPress test environment: OK\n\n" : "WordPress test environment: unavailable - $skip (integration tests will be skipped)\n\n";

if ($suite === 'all' || $suite === 'unit') {
    foreach (glob(__DIR__ . '/unit/*Test.php') ?: [] as $f) {
        require $f;
    }
}
if ($suite === 'all' || $suite === 'integration') {
    foreach (glob(__DIR__ . '/integration/*Test.php') ?: [] as $f) {
        require $f;
    }
}
exit(T::run($filter));
