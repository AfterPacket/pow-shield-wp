<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/**
 * URL path canonicalisation for exclusion / decoy / bot-path decisions.
 *
 * Rules (this is what the old substring matching on the full REQUEST_URI got wrong):
 *   1. only the PATH is looked at - the query string and fragment are cut off
 *      first and are never inspected, so `/?x=/wp-json/` is just `/`
 *   2. percent-decode exactly ONCE (so `%252e%252e` stays literal `%2e%2e`)
 *   3. backslashes are treated as separators
 *   4. empty segments are collapsed (`//a///b` -> `/a/b`)
 *   5. `.` and `..` segments are resolved (never above the root)
 *   6. ASCII case-folding
 *   7. matching happens on whole segments: `/status` matches `/status` and
 *      `/status/x` but not `/statusx`, `/x/status`, or `/status.php`
 *   8. NUL / control characters => the path is rejected (null) and therefore
 *      never matches an exclusion
 */
final class PowPath
{
    /** Canonical lower-case path starting with "/", or null for hostile input. */
    public static function normalize(string $uri): ?string
    {
        if (strlen($uri) > 8192) {
            return null;
        }
        // absolute-form request target: "http://host/path?x" -> "/path?x"
        if (preg_match('#^[A-Za-z][A-Za-z0-9+.\-]*://[^/?\#]*#', $uri, $m)) {
            $uri = substr($uri, strlen($m[0]));
        }
        $path = substr($uri, 0, strcspn($uri, '?#'));
        if ($path === '') {
            $path = '/';
        }
        $dec = rawurldecode($path);                 // exactly once
        if (preg_match('/[\x00-\x1F\x7F]/', $dec)) {
            return null;
        }
        $dec = str_replace('\\', '/', $dec);
        $segs = [];
        foreach (explode('/', $dec) as $s) {
            if ($s === '' || $s === '.') {
                continue;
            }
            if ($s === '..') {
                array_pop($segs);
                continue;
            }
            $segs[] = strtolower($s);
        }
        return '/' . implode('/', $segs);
    }

    /** True when canonical $path equals $prefix or lies below it (segment boundary). */
    public static function under(string $path, string $prefix): bool
    {
        if ($prefix === '/' || $prefix === '') {
            return false;           // "/" would exclude everything: refuse
        }
        return $path === $prefix || strncmp($path, $prefix . '/', strlen($prefix) + 1) === 0;
    }

    /**
     * @param list<string> $prefixes operator supplied exclusion prefixes (any spelling)
     */
    public static function isExcluded(string $uri, array $prefixes): bool
    {
        $p = self::normalize($uri);
        if ($p === null) {
            return false;
        }
        foreach ($prefixes as $raw) {
            $c = self::normalize($raw);
            if ($c !== null && self::under($p, $c)) {
                return true;
            }
        }
        return false;
    }

    /** @param list<string> $list */
    public static function matchesAny(?string $canon, array $list): bool
    {
        if ($canon === null) {
            return false;
        }
        foreach ($list as $raw) {
            $c = self::normalize($raw);
            if ($c !== null && self::under($canon, $c)) {
                return true;
            }
        }
        return false;
    }

    /** Segment-aware replacement for the old substring based pow_hits_bot_paths(). */
    public static function hitsBotPath(?string $canon): bool
    {
        return self::matchesAny($canon, PowConfig::list(
            'AB_BOT_PATHS',
            '/.env,/wp-login.php,/xmlrpc.php,/admin,/phpmyadmin,/.git,/server-status'
        ));
    }
}
