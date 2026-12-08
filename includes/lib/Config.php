<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/**
 * Configuration reader.
 *
 * Sources (first hit wins):  test overrides -> process env (getenv, which is
 * where php-fpm `env[]`, nginx `fastcgi_param`, systemd and mod_php put things)
 * -> $_SERVER (Apache `SetEnv`).  Only AB_* names are ever read.
 *
 * Every enforcement feature has a mode:  off | monitor | enforce
 *   off      feature disabled
 *   monitor  evaluate and write a decision-log entry, never change the response
 *   enforce  act on the decision
 */
final class PowConfig
{
    /** @var array<string,string> */
    private static array $over = [];

    /** @var (callable(string):?string)|null embedder hook (WordPress plugin: settings page / wp-config constants) */
    private static $resolver = null;

    /**
     * Last-resort source consulted AFTER overrides, the process environment and $_SERVER.  An embedding application (the
     * WordPress plugin) uses it to feed settings from its own storage.  The callable receives the AB_* name and returns a
     * string or null.
     *
     * @param (callable(string):?string)|null $fn
     */
    public static function resolver(?callable $fn): void
    {
        self::$resolver = $fn;
    }

    /** @param array<string,string|int|bool> $o */
    public static function override(array $o): void
    {
        self::$over = $o;
    }

    public static function get(string $name, string $default = ''): string
    {
        if (array_key_exists($name, self::$over)) {
            return (string)self::$over[$name];
        }
        $v = getenv($name);
        if (is_string($v) && $v !== '') {
            return $v;
        }
        foreach ([$name, 'REDIRECT_' . $name] as $k) {
            if (isset($_SERVER[$k]) && is_string($_SERVER[$k]) && $_SERVER[$k] !== '') {
                return $_SERVER[$k];
            }
        }
        if (self::$resolver !== null) {
            $v = (self::$resolver)($name);
            if (is_string($v) && $v !== '') {
                return $v;
            }
        }
        return $default;
    }

    public static function int(string $name, int $default, int $min = PHP_INT_MIN, int $max = PHP_INT_MAX): int
    {
        $v = trim(self::get($name, ''));
        $i = ($v !== '' && preg_match('/^-?\d{1,12}$/D', $v)) ? (int)$v : $default;
        return max($min, min($max, $i));
    }

    public static function bool(string $name, bool $default): bool
    {
        $v = strtolower(trim(self::get($name, '')));
        if ($v === '') {
            return $default;
        }
        return in_array($v, ['1', 'true', 'yes', 'on'], true);
    }

    /** @return string 'off'|'monitor'|'enforce' */
    public static function mode(string $name, string $default): string
    {
        $v = strtolower(trim(self::get($name, '')));
        return in_array($v, ['off', 'monitor', 'enforce'], true) ? $v : $default;
    }

    /** @return list<string> comma / whitespace separated list */
    public static function list(string $name, string $default = ''): array
    {
        $raw = self::get($name, $default);
        $out = [];
        foreach (preg_split('/[\s,]+/', $raw) ?: [] as $p) {
            if ($p !== '') {
                $out[] = $p;
            }
        }
        return $out;
    }
}
