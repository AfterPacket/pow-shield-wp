<?php
/**
 * CLI: install WordPress into the test database, add content and users, activate PoW Shield and apply the test options.
 * Runs from the WordPress root (copied there as pow-test-install.php by tests/lib/WpSite.php).
 */
define('WP_INSTALLING', true);
require __DIR__ . '/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/upgrade.php';
require_once ABSPATH . 'wp-admin/includes/plugin.php';

$r = wp_install('PoW Test Site', 'admin', 'admin@example.test', true, '', 'AdminPass-123!', 'en_US');
if (is_wp_error($r)) {
    fwrite(STDERR, $r->get_error_message());
    exit(1);
}
update_option('permalink_structure', '/%postname%/');
update_option('users_can_register', 1);
update_option('default_role', 'subscriber');
update_option('default_comment_status', 'open');
update_option('comment_moderation', 0);
update_option('comment_previously_approved', 0);
update_option('require_name_email', 0);
update_option('comment_registration', 0);
update_option('comment_max_links', 99);
update_option('blogdescription', 'PoW Shield test site');

foreach (['alice' => 'AlicePass-456!', 'bob' => 'BobPass-789!'] as $login => $pw) {
    if (!username_exists($login)) {
        wp_create_user($login, $pw, $login . '@example.test');
    }
}
$post = wp_insert_post(['post_title' => 'Hello PoW', 'post_name' => 'hello-pow', 'post_content' => 'Hello world. Searchable-unicorn-text.', 'post_status' => 'publish', 'comment_status' => 'open']);
wp_insert_post(['post_title' => 'About', 'post_name' => 'about', 'post_type' => 'page', 'post_status' => 'publish', 'post_content' => 'About page']);

// activate the plugin in a fresh process-state: run its activation routine exactly as WordPress does
update_option('active_plugins', ['pow-shield/pow-shield.php']);
ob_start();
$res = activate_plugin('pow-shield/pow-shield.php');
ob_end_clean();
if (is_wp_error($res)) {
    fwrite(STDERR, 'activation failed: ' . $res->get_error_message());
    exit(1);
}
$opts = json_decode((string)getenv('WPT_OPTIONS'), true);
if (is_array($opts) && $opts) {
    Pow_Shield_Settings::update($opts);
}
echo "installed post=$post\n";
