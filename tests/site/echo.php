<?php
/**
 * Test helper (copied into the WordPress root as pow-test-echo.php): what do plugins SEE after wp_magic_quotes()?
 * WP_INSTALLING makes WordPress skip every plugin (so no gate runs here); wp_magic_quotes() has already run when wp-load.php returns.
 * (SHORTINIT is not usable: since WordPress 6.x it stops BEFORE wp_magic_quotes().)
 */
define('WP_INSTALLING', true);
require __DIR__ . '/wp-load.php';
header('Content-Type: application/json');
echo json_encode(['ua' => $_SERVER['HTTP_USER_AGENT'] ?? null, 'cookie' => $_COOKIE['x'] ?? null, 'uri' => $_SERVER['REQUEST_URI'] ?? null]);
