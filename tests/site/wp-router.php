<?php
/**
 * php -S router for WordPress: real files (wp-login.php, wp-admin/*.php, wp-content assets) are served as-is,
 * everything else goes to index.php (pretty permalinks), like Apache's mod_rewrite / nginx try_files.
 */
$path = rawurldecode((string)(parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/'));
$file = __DIR__ . $path;
if ($path !== '/' && (is_file($file) || is_dir($file))) {
    return false;
}
$_SERVER['SCRIPT_NAME'] = '/index.php';
$_SERVER['SCRIPT_FILENAME'] = __DIR__ . '/index.php';
$_SERVER['PHP_SELF'] = '/index.php';
require __DIR__ . '/index.php';
