<?php
/**
 * Plugin Name: PoW Shield
 * Plugin URI:  https://github.com/AfterPacket/pow-shield-wp
 * Description: Proof-of-Work gateway for WordPress: no CAPTCHA, no third-party services.  Authoritative pass-cookie verification, single-use challenges, network/TLS binding, per-request PoW for login/registration/reset/comments/search, honeypots and behavioural detection.
 * Version:     3.0.0-main
 * Author:      AfterPacket
 * Author URI:  https://github.com/AfterPacket
 * License:     GPL-3.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-3.0.html
 * Text Domain: pow-shield
 * Requires at least: 5.9
 * Requires PHP: 8.0
 */

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

// Product version of the PLUGIN (shown on the challenge page).  The bundled core library has its own version: includes/lib/SOURCE.
// Keep in sync: the "Version:" header above, readme.txt "Stable tag", README badge, CHANGELOG (php scripts/set-version.php --check).
define('POW_SHIELD_VERSION', '3.0.0-main');
define('POW_SHIELD_FILE', __FILE__);
define('POW_SHIELD_DIR', plugin_dir_path(__FILE__));
define('POW_SHIELD_URL', plugin_dir_url(__FILE__));

require_once POW_SHIELD_DIR . 'includes/class-pow-settings.php';
require_once POW_SHIELD_DIR . 'includes/class-pow-core.php';
require_once POW_SHIELD_DIR . 'includes/class-pow-actions.php';
require_once POW_SHIELD_DIR . 'includes/class-pow-detect.php';
require_once POW_SHIELD_DIR . 'includes/class-pow-admin.php';

add_action('plugins_loaded', ['Pow_Shield_Core', 'init'], 1);
add_action('plugins_loaded', ['Pow_Shield_Admin', 'init'], 5);
add_action('plugins_loaded', 'pow_shield_maybe_upgrade', 2);
add_action('pow_shield_gc', 'pow_shield_run_gc');

register_activation_hook(__FILE__, 'pow_shield_activate');
register_deactivation_hook(__FILE__, 'pow_shield_deactivate');

function pow_shield_activate(): void
{
    pow_shield_install();
}

function pow_shield_deactivate(): void
{
    wp_clear_scheduled_hook('pow_shield_gc');
}

/** Table, secret, settings migration, cron.  Safe to call repeatedly. */
function pow_shield_install(): void
{
    Pow_Shield_Settings::boot();
    Pow_Shield_Store::install();
    Pow_Shield_Settings::secret();                       // creates a 256-bit secret when none exists (or the stored one is weak)
    Pow_Shield_Settings::migrate_legacy();               // 1.x -> 2.x options (the new coverage starts in "monitor" on upgraded sites)
    if (get_option(Pow_Shield_Settings::OPTION, null) === null) {
        add_option(Pow_Shield_Settings::OPTION, ['_v' => '2'], '', false);
    }
    if (!wp_next_scheduled('pow_shield_gc')) {
        wp_schedule_event(time() + 300, 'daily', 'pow_shield_gc');
    }
}

function pow_shield_maybe_upgrade(): void
{
    if ((string)get_option(Pow_Shield_Settings::DB_VERSION_OPTION, '') !== Pow_Shield_Settings::DB_VERSION) {
        pow_shield_install();
    }
}

function pow_shield_run_gc(): void
{
    Pow_Shield_Settings::boot();
    try {
        PowStores::get()->gc();
        PowLog::prune(PowLog::dir());
    } catch (Throwable $e) {
        // housekeeping only
    }
}
