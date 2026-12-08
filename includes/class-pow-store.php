<?php
declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

/**
 * PowStore for WordPress.  Three back ends, all with ATOMIC add() / incr():
 *
 *  cache  a persistent object cache (Redis / Memcached drop-in):  wp_cache_add() / wp_cache_incr()
 *  apcu   APCu (apcu_add / apcu_inc), shared by the PHP workers of one host
 *  db     the table {prefix}pow_shield_state with a PRIMARY KEY on the hashed key:
 *           add()  = DELETE expired + INSERT IGNORE            -> exactly one inserter wins (rows_affected = 1)
 *           incr() = INSERT ... ON DUPLICATE KEY UPDATE n = LAST_INSERT_ID(n + 1)   -> one statement, exact post-increment value
 *
 * Every entry has a TTL.  The table is bounded: expired rows are deleted on gc() (daily cron + about 1 request in 500) and a hard row
 * cap evicts the earliest-expiring rows.  Keys are hashed (sha256, 32 hex) so no address / cookie id / account is stored in clear
 * (the callers already pass HMAC'd identifiers).
 */
final class Pow_Shield_Store implements PowStore
{
    private const GROUP = 'pow_shield';
    private const MAX_ROWS = 200000;

    private string $mode;

    public function __construct(string $mode)
    {
        $this->mode = $mode;
    }

    public function mode(): string
    {
        return $this->mode;
    }

    /** Best available store for this site. */
    public static function create(string $preference = 'auto'): PowStore
    {
        $cache = function_exists('wp_using_ext_object_cache') && wp_using_ext_object_cache();
        $apcu = PowApcuStore::available();
        if ($preference === 'db') {
            $mode = 'db';
        } elseif ($preference === 'cache' && $cache) {
            $mode = 'cache';
        } elseif ($preference === 'apcu' && $apcu) {
            $mode = 'apcu';
        } else {
            $mode = $cache ? 'cache' : ($apcu ? 'apcu' : 'db');
        }
        if ($mode === 'apcu') {
            return new PowApcuStore('powwp' . substr(md5(ABSPATH . (string)get_option('home')), 0, 8) . ':');
        }
        return new self($mode);
    }

    public static function table(): string
    {
        global $wpdb;
        return $wpdb->prefix . 'pow_shield_state';
    }

    /** Create / upgrade the table (activation, plugin update). */
    public static function install(): void
    {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $t = self::table();
        $charset = $wpdb->get_charset_collate();
        dbDelta("CREATE TABLE {$t} (
            k CHAR(32) NOT NULL,
            n BIGINT NOT NULL DEFAULT 0,
            v LONGTEXT NULL,
            exp INT UNSIGNED NOT NULL,
            PRIMARY KEY  (k),
            KEY exp (exp)
        ) {$charset};");
        update_option(Pow_Shield_Settings::DB_VERSION_OPTION, Pow_Shield_Settings::DB_VERSION, false);
    }

    public static function drop(): void
    {
        global $wpdb;
        $wpdb->query('DROP TABLE IF EXISTS ' . self::table());
        delete_option(Pow_Shield_Settings::DB_VERSION_OPTION);
    }

    /* ------------------------------------------------------------------ PowStore */

    private function ck(string $key): string
    {
        return substr(hash('sha256', $key), 0, 32);
    }

    private function fail(string $what): PowStoreException
    {
        global $wpdb;
        return new PowStoreException($what . (isset($wpdb) && $wpdb->last_error !== '' ? ': ' . substr($wpdb->last_error, 0, 120) : ''));
    }

    public function get(string $key)
    {
        $k = $this->ck($key);
        if ($this->mode === 'cache') {
            $found = false;
            $v = wp_cache_get($k, self::GROUP, false, $found);
            return $found && $v !== false ? $v : null;
        }
        global $wpdb;
        $row = $wpdb->get_row($wpdb->prepare('SELECT n, v FROM ' . self::table() . ' WHERE k = %s AND exp > %d', $k, PowTime::now()), ARRAY_A);
        if (!is_array($row)) {
            return null;
        }
        if ($row['v'] === null) {
            return (int)$row['n'];
        }
        $d = json_decode((string)$row['v'], true);
        return $d;
    }

    public function set(string $key, $value, int $ttl): void
    {
        $k = $this->ck($key);
        $ttl = max(1, $ttl);
        if ($this->mode === 'cache') {
            wp_cache_set($k, $value, self::GROUP, $ttl);
            return;
        }
        global $wpdb;
        $r = $wpdb->query($wpdb->prepare(
            'INSERT INTO ' . self::table() . ' (k, n, v, exp) VALUES (%s, 0, %s, %d) ON DUPLICATE KEY UPDATE n = 0, v = VALUES(v), exp = VALUES(exp)',
            $k,
            (string)wp_json_encode($value),
            PowTime::now() + $ttl
        ));
        if ($r === false) {
            throw $this->fail('set failed');
        }
    }

    public function add(string $key, $value, int $ttl): bool
    {
        $k = $this->ck($key);
        $ttl = max(1, $ttl);
        if ($this->mode === 'cache') {
            return (bool)wp_cache_add($k, $value, self::GROUP, $ttl);
        }
        global $wpdb;
        $t = self::table();
        $now = PowTime::now();
        $wpdb->query($wpdb->prepare("DELETE FROM {$t} WHERE k = %s AND exp <= %d", $k, $now));       // free an EXPIRED entry
        $r = $wpdb->query($wpdb->prepare(
            "INSERT IGNORE INTO {$t} (k, n, v, exp) VALUES (%s, 0, %s, %d)",
            $k,
            (string)wp_json_encode($value),
            $now + $ttl
        ));
        if ($r === false) {
            throw $this->fail('add failed');
        }
        return (int)$r === 1;           // the PRIMARY KEY makes this atomic: exactly one concurrent inserter gets 1
    }

    public function incr(string $key, int $ttl, int $by = 1): int
    {
        $k = $this->ck($key);
        $ttl = max(1, $ttl);
        if ($this->mode === 'cache') {
            wp_cache_add($k, 0, self::GROUP, $ttl);        // no-op when it exists; TTL is NOT extended
            $n = wp_cache_incr($k, $by, self::GROUP);
            if ($n === false) {
                throw $this->fail('cache incr failed');
            }
            return (int)$n;
        }
        global $wpdb;
        $t = self::table();
        $now = PowTime::now();
        // One statement.  LAST_INSERT_ID(expr) makes the post-increment value readable on this connection without a race.
        // Assignments run left to right, so `exp` (which they all test) is assigned LAST.
        $r = $wpdb->query($wpdb->prepare(
            "INSERT INTO {$t} (k, n, v, exp) VALUES (%s, LAST_INSERT_ID(%d), NULL, %d)
             ON DUPLICATE KEY UPDATE
               n   = LAST_INSERT_ID(IF(exp <= %d, %d, n + %d)),
               v   = IF(exp <= %d, NULL, v),
               exp = IF(exp <= %d, %d, exp)",
            $k,
            $by,
            $now + $ttl,
            $now,
            $by,
            $by,
            $now,
            $now,
            $now + $ttl
        ));
        if ($r === false) {
            throw $this->fail('incr failed');
        }
        return (int)$wpdb->get_var('SELECT LAST_INSERT_ID()');
    }

    public function delete(string $key): void
    {
        $k = $this->ck($key);
        if ($this->mode === 'cache') {
            wp_cache_delete($k, self::GROUP);
            return;
        }
        global $wpdb;
        $wpdb->query($wpdb->prepare('DELETE FROM ' . self::table() . ' WHERE k = %s', $k));
    }

    public function gc(): int
    {
        if ($this->mode === 'cache') {
            return 0;                   // the cache expires entries itself
        }
        global $wpdb;
        $t = self::table();
        $removed = (int)$wpdb->query($wpdb->prepare("DELETE FROM {$t} WHERE exp <= %d LIMIT 5000", PowTime::now()));
        $rows = (int)$wpdb->get_var("SELECT COUNT(*) FROM {$t}");
        if ($rows > self::MAX_ROWS) {                       // hard bound under an extreme flood: evict the earliest-expiring rows
            $removed += (int)$wpdb->query($wpdb->prepare("DELETE FROM {$t} ORDER BY exp ASC LIMIT %d", $rows - self::MAX_ROWS + 1000));
        }
        return $removed;
    }

    /** Diagnostics (admin status panel, tests). */
    public function count(): int
    {
        if ($this->mode === 'cache') {
            return -1;
        }
        global $wpdb;
        return (int)$wpdb->get_var('SELECT COUNT(*) FROM ' . self::table());
    }
}
