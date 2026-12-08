<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/** pow-shield-php library bootstrap - version: see PowVersion::VERSION */
if (defined('AB_POW_BOOT')) {
    return;
}
define('AB_POW_BOOT', 1);

$__ab_lib = __DIR__;
foreach (['Version', 'Util', 'Config', 'Keys', 'Crypto', 'Store', 'State', 'Path', 'Net', 'Tls', 'Request', 'Log', 'Bind', 'Risk', 'Revoke', 'Pass', 'Challenge', 'Verify', 'Action', 'Detect', 'Gate'] as $__ab_f) {
    require_once $__ab_lib . '/' . $__ab_f . '.php';
}

// Optional extensions (e.g. a post-quantum ML-DSA-65 PowSigner).  Files are only
// loaded when they exist; nothing here is required.
foreach (glob(dirname($__ab_lib) . '/ext/*.php') ?: [] as $__ab_ext) {
    require_once $__ab_ext;
}
unset($__ab_lib, $__ab_f, $__ab_ext);

/**
 * Shared prologue for every /__ab endpoint: refuses to run with a missing or
 * weak secret.  Prints a generic message (no details to clients).
 */
function pow_boot_or_die(): void
{
    $err = PowKeys::readiness();
    if ($err !== null) {
        error_log('pow-shield: ' . $err);
        PowLog::event('config', 'bad-secret');
        http_response_code(500);
        header('Content-Type: text/plain; charset=utf-8');
        header('Cache-Control: no-store');
        echo 'PoW misconfigured.';
        exit;
    }
}
