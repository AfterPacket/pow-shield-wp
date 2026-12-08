<?php
declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Settings → PoW Shield.  The form is generated from Pow_Shield_Settings::schema(), so every library setting has exactly one
 * definition (label, help, type, default, limits).
 */
final class Pow_Shield_Admin
{
    private const GROUP = 'pow_shield_settings_group';

    public static function init(): void
    {
        if (!is_admin()) {
            return;
        }
        add_action('admin_menu', [__CLASS__, 'add_menu']);
        add_action('admin_init', [__CLASS__, 'register_settings']);
        add_action('admin_post_pow_shield_rotate_secret', [__CLASS__, 'rotate_secret']);
        add_action('admin_post_pow_shield_enforce_all', [__CLASS__, 'enforce_all']);
        add_action('admin_post_pow_shield_cloudflare', [__CLASS__, 'use_cloudflare']);
        add_action('admin_notices', [__CLASS__, 'notices']);
    }

    public static function add_menu(): void
    {
        add_options_page('PoW Shield Settings', 'PoW Shield', 'manage_options', 'pow-shield', [__CLASS__, 'render']);
    }

    public static function register_settings(): void
    {
        register_setting(self::GROUP, Pow_Shield_Settings::OPTION, [
            'type' => 'array',
            'sanitize_callback' => ['Pow_Shield_Settings', 'sanitize'],
            'default' => [],
        ]);
    }

    public static function rotate_secret(): void
    {
        check_admin_referer('pow_shield_rotate_secret');
        if (!current_user_can('manage_options')) {
            wp_die('Unauthorized', 403);
        }
        Pow_Shield_Settings::boot();
        Pow_Shield_Settings::rotate_secret();
        wp_safe_redirect(admin_url('options-general.php?page=pow-shield&rotated=1'));
        exit;
    }

    public static function enforce_all(): void
    {
        check_admin_referer('pow_shield_enforce_all');
        if (!current_user_can('manage_options')) {
            wp_die('Unauthorized', 403);
        }
        $changes = [];
        foreach (['PAGES', 'LOGIN', 'POST', 'REST', 'AJAX', 'XMLRPC', 'ADMIN'] as $c) {
            $changes['AB_WP_MODE_' . $c] = 'enforce';
        }
        Pow_Shield_Settings::update($changes);
        delete_option('pow_shield_upgrade_notice');
        wp_safe_redirect(admin_url('options-general.php?page=pow-shield&enforced=1'));
        exit;
    }

    /** @return list<string> the bundled Cloudflare ranges */
    public static function cloudflare_ranges(): array
    {
        $out = [];
        foreach (@file(POW_SHIELD_DIR . 'includes/cloudflare-ranges.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $l) {
            $l = trim($l);
            if ($l !== '' && $l[0] !== '#') {
                $out[] = $l;
            }
        }
        return $out;
    }

    /** True when this (admin) request came through Cloudflare but no trusted proxy / client-IP header is configured. */
    public static function cloudflare_unconfigured(): bool
    {
        return !empty($_SERVER['HTTP_CF_CONNECTING_IP'])
            && Pow_Shield_Settings::effective('AB_TRUSTED_PROXIES') === ''
            && Pow_Shield_Settings::effective('AB_REALIP_HEADER') === '';
    }

    public static function use_cloudflare(): void
    {
        check_admin_referer('pow_shield_cloudflare');
        if (!current_user_can('manage_options')) {
            wp_die('Unauthorized', 403);
        }
        Pow_Shield_Settings::update(['AB_TRUSTED_PROXIES' => implode(',', self::cloudflare_ranges()), 'AB_REALIP_HEADER' => 'CF-Connecting-IP']);
        wp_safe_redirect(admin_url('options-general.php?page=pow-shield&cloudflare=1'));
        exit;
    }

    public static function notices(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        if (Pow_Shield_Settings::weak_constant_secret()) {
            echo '<div class="notice notice-error"><p><strong>PoW Shield:</strong> the <code>POW_SHIELD_SECRET</code> constant in <code>wp-config.php</code> is too weak (a signing secret needs at least 256 bits: <code>openssl rand -base64 48</code>) and is being <strong>ignored</strong>; a generated secret from the database is used instead.</p></div>';
        }
        if (self::cloudflare_unconfigured()) {
            echo '<div class="notice notice-warning"><p><strong>PoW Shield:</strong> this request came through Cloudflare, but no trusted proxies are configured.  Every visitor behind the same Cloudflare edge address is treated as <em>one client</em> (shared rate limits, shared risk).</p>'
                . '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '"><p><input type="hidden" name="action" value="pow_shield_cloudflare">' . wp_nonce_field('pow_shield_cloudflare', '_wpnonce', true, false)
                . '<button type="submit" class="button button-secondary">Use Cloudflare\'s ranges and the CF-Connecting-IP header</button></p></form></div>';
        }
        $n = get_option('pow_shield_upgrade_notice');
        $screen = function_exists('get_current_screen') ? get_current_screen() : null;
        if (is_array($n) && $screen && $screen->id !== 'settings_page_pow-shield') {
            echo '<div class="notice notice-warning"><p><strong>PoW Shield 2.0:</strong> new protection for POST requests, the REST API, admin-ajax and XML-RPC starts in <em>monitor</em> mode on this upgraded site (nothing is blocked yet).  Review the decision log, then <a href="' . esc_url(admin_url('options-general.php?page=pow-shield')) . '">switch to enforce</a>.</p></div>';
        }
    }

    private static function input(string $name, array $def, string $value, bool $locked): void
    {
        [, $type, , , , $extra] = array_pad($def, 6, []);
        $field = esc_attr(Pow_Shield_Settings::OPTION . '[' . $name . ']');
        $id = esc_attr('ps_' . strtolower($name));
        $dis = $locked ? ' disabled' : '';
        switch ($type) {
            case 'bool':
                echo '<label><input type="checkbox" id="' . $id . '" name="' . $field . '" value="1"' . checked($value === '1', true, false) . $dis . '> Enabled</label>';
                break;
            case 'int':
                echo '<input type="number" class="small-text" id="' . $id . '" name="' . $field . '" value="' . esc_attr($value) . '" min="' . (int)$extra[0] . '" max="' . (int)$extra[1] . '"' . $dis . '>';
                break;
            case 'mode':
            case 'select':
                $opts = $type === 'mode' ? ['off', 'monitor', 'enforce'] : $extra;
                echo '<select id="' . $id . '" name="' . $field . '"' . $dis . '>';
                foreach ($opts as $o) {
                    echo '<option value="' . esc_attr($o) . '"' . selected($value, $o, false) . '>' . esc_html($o) . '</option>';
                }
                echo '</select>';
                break;
            case 'list':
                echo '<textarea id="' . $id . '" name="' . $field . '" rows="4" cols="50" class="large-text code"' . $dis . '>' . esc_textarea(implode("\n", array_filter(explode(',', $value)))) . '</textarea>';
                break;
            default:
                echo '<input type="text" class="regular-text code" id="' . $id . '" name="' . $field . '" value="' . esc_attr($value) . '"' . $dis . '>';
        }
        if ($locked) {
            echo ' <em>(set in wp-config.php)</em>';
        }
    }

    public static function render(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        Pow_Shield_Settings::boot();
        $schema = Pow_Shield_Settings::schema();
        $store = PowStores::get();
        $storeName = $store instanceof Pow_Shield_Store ? 'database/object cache (' . $store->mode() . ')' : (PowApcuStore::available() && $store instanceof PowApcuStore ? 'APCu' : get_class($store));
        $secret = Pow_Shield_Settings::secret();
        $source = @file_get_contents(POW_SHIELD_DIR . 'includes/lib/SOURCE');
        $monitor = [];
        foreach (['PAGES', 'LOGIN', 'POST', 'REST', 'AJAX', 'XMLRPC', 'ADMIN'] as $c) {
            if (Pow_Shield_Settings::class_mode(strtolower($c)) !== 'enforce') {
                $monitor[] = strtolower($c) . '=' . Pow_Shield_Settings::class_mode(strtolower($c));
            }
        }
        $notice = get_option('pow_shield_upgrade_notice');
        ?>
        <div class="wrap">
          <h1>&#x26A1; PoW Shield <small style="font-weight:normal;color:#666">v<?php echo esc_html(POW_SHIELD_VERSION); ?></small></h1>
          <p>Proof-of-work gateway: no CAPTCHA, no third-party services, no tracking.  Honest limit: it raises the <em>cost</em> of automation, it cannot stop an agent that drives a real browser.</p>

          <?php if (isset($_GET['rotated'])) : ?>
            <div class="notice notice-success is-dismissible"><p><strong>Secret rotated.</strong> The previous secret stays valid for one rotation so existing passes keep working until they expire.</p></div>
          <?php endif; ?>
          <?php if (isset($_GET['cloudflare'])) : ?>
            <div class="notice notice-success is-dismissible"><p><strong>Cloudflare ranges saved.</strong> The <code>CF-Connecting-IP</code> header is now believed only from those ranges.  Also firewall your origin to Cloudflare so nobody can bypass it.</p></div>
          <?php endif; ?>
          <?php if (isset($_GET['enforced'])) : ?>
            <div class="notice notice-success is-dismissible"><p><strong>All gate classes are now enforced.</strong></p></div>
          <?php endif; ?>

          <h2>Status</h2>
          <table class="widefat striped" style="max-width:820px"><tbody>
            <tr><td>Plugin / core library</td><td><?php echo esc_html('PoW Shield ' . POW_SHIELD_VERSION . ' &middot; ' . trim((string)strtok((string)$source, "\n"))); ?></td></tr>
            <tr><td>Signing secret</td><td><?php echo PowKeys::secretError($secret) === null ? '&#x2705; OK (&ge; 256 bits, HKDF-SHA256 sub-keys, HMAC-SHA-256 only)' : '&#x274C; ' . esc_html((string)PowKeys::secretError($secret)); ?></td></tr>
            <tr><td>State store</td><td><?php echo esc_html($storeName); ?><?php echo ($store instanceof Pow_Shield_Store && $store->mode() === 'db') ? ' &middot; rows: ' . (int)$store->count() : ''; ?></td></tr>
            <tr><td>Decision log</td><td><code><?php echo esc_html(PowLog::dir()); ?></code> (JSON Lines, hashed IPs, <?php echo (int)PowConfig::int('AB_LOG_RETENTION_DAYS', 7, 1, 365); ?> days)</td></tr>
            <tr><td>Gate</td><td><?php echo $monitor ? '&#x26A0;&#xFE0F; not everything is enforced: <code>' . esc_html(implode(', ', $monitor)) . '</code>' : '&#x2705; all classes enforced'; ?></td></tr>
          </tbody></table>
          <?php if ($monitor) : ?>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin:10px 0">
              <input type="hidden" name="action" value="pow_shield_enforce_all">
              <?php wp_nonce_field('pow_shield_enforce_all'); ?>
              <button type="submit" class="button button-primary">Switch every gate class to enforce</button>
              <span class="description">Do this after you have reviewed the decision log in monitor mode (entries <code>"ev":"gate"</code> with <code>"dec":"challenge"</code>).</span>
            </form>
          <?php endif; ?>
          <?php if (is_array($notice) && !empty($notice['dropped'])) : ?>
            <div class="notice notice-warning inline"><p>Upgrade: these 1.x &ldquo;excluded paths&rdquo; were substring fragments and were <strong>not</strong> carried over (they matched anywhere in the URL, including the query string): <code><?php echo esc_html(implode(', ', array_map('strval', $notice['dropped']))); ?></code>.  Add path <em>prefixes</em> below if you still need them.</p></div>
          <?php endif; ?>

          <form method="post" action="options.php">
            <?php settings_fields(self::GROUP); ?>
            <h2>General</h2>
            <table class="form-table" role="presentation">
              <tr><th scope="row">Enable PoW Shield</th><td><label><input type="checkbox" name="<?php echo esc_attr(Pow_Shield_Settings::OPTION); ?>[enabled]" value="1" <?php checked(Pow_Shield_Settings::enabled()); ?>> Gate visitors without a valid pass cookie</label></td></tr>
            </table>
            <?php foreach (Pow_Shield_Settings::sections() as $sid => $title) : ?>
              <h2><?php echo esc_html($title); ?></h2>
              <table class="form-table" role="presentation">
                <?php foreach ($schema as $name => $def) : if ($def[0] !== $sid) { continue; } ?>
                  <tr>
                    <th scope="row"><label for="ps_<?php echo esc_attr(strtolower($name)); ?>"><?php echo esc_html($def[3]); ?></label></th>
                    <td>
                      <?php self::input($name, $def, Pow_Shield_Settings::effective($name), Pow_Shield_Settings::locked($name)); ?>
                      <?php if ($def[4] !== '') : ?><p class="description"><?php echo esc_html($def[4]); ?> <code><?php echo esc_html($name); ?></code></p><?php endif; ?>
                    </td>
                  </tr>
                <?php endforeach; ?>
              </table>
            <?php endforeach; ?>
            <?php submit_button('Save Settings'); ?>
          </form>

          <hr>
          <h2>Secret management</h2>
          <p>Define the secret in <code>wp-config.php</code> for production (&ge; 256 bits; weak or placeholder values are ignored):</p>
          <pre style="background:#f6f7f7;padding:10px;border-radius:4px;overflow:auto">define( 'POW_SHIELD_SECRET', 'output-of: openssl rand -base64 48' );
define( 'POW_SHIELD_SECRET_PREV', 'the previous secret (optional, accepted for overlap)' );</pre>
          <?php if (defined('POW_SHIELD_SECRET') && !Pow_Shield_Settings::weak_constant_secret()) : ?>
            <p><strong><code>POW_SHIELD_SECRET</code></strong> is defined in <code>wp-config.php</code>; the database secret is not used.</p>
          <?php else : ?>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
              <input type="hidden" name="action" value="pow_shield_rotate_secret">
              <?php wp_nonce_field('pow_shield_rotate_secret'); ?>
              <button type="submit" class="button button-secondary" onclick="return confirm('Rotate the secret? Existing passes keep working until they expire (the previous secret is kept for one rotation).')">&#x1F504; Rotate secret</button>
            </form>
          <?php endif; ?>
          <p class="description">Every setting can also be a constant of the same name in <code>wp-config.php</code>, e.g. <code>define('AB_BITS_T0', 18);</code> (locks the field).  Reference: <code>docs/CONFIG.md</code>.</p>
        </div>
        <?php
    }
}
