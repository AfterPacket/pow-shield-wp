<?php
/**
 * Removes everything PoW Shield stored: options, the state table, the decision-log directory and the legacy 1.x data.
 */
if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

global $wpdb;

foreach (['pow_shield_settings', 'pow_shield_options', 'pow_shield_secret', 'pow_shield_secret_prev', 'pow_shield_db_version', 'pow_shield_upgrade_notice'] as $opt) {
    delete_option($opt);
}
$wpdb->query('DROP TABLE IF EXISTS ' . $wpdb->prefix . 'pow_shield_state');

// 1.x transients (prefix pows_)
$wpdb->query("DELETE FROM {$wpdb->options} WHERE option_name LIKE '\\_transient\\_pows\\_%' OR option_name LIKE '\\_transient\\_timeout\\_pows\\_%'");

// decision logs: wp-content/pow-shield-logs-<hash>
foreach (glob(rtrim(WP_CONTENT_DIR, '/\\') . '/pow-shield-logs-*') ?: [] as $dir) {
    if (is_dir($dir)) {
        foreach (scandir($dir) ?: [] as $f) {
            if ($f !== '.' && $f !== '..' && is_file($dir . '/' . $f)) {
                @unlink($dir . '/' . $f);
            }
        }
        @rmdir($dir);
    }
}
wp_clear_scheduled_hook('pow_shield_gc');
