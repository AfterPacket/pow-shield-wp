<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/**
 * Privacy preserving structured decision log (JSON Lines).
 *
 * What is written:  UTC timestamp, event, reason code, mode, canonical path
 *                   (no query string), HMAC-hashed IP and cookie id.
 * What is NOT:      raw IPs, raw User-Agents, cookies, query strings, usernames.
 * Hashing:          HMAC-SHA-256 with an HKDF sub-key that includes the UTC date
 *                   ("logsalt|YYYY-MM-DD"), so hashes rotate daily and cannot be
 *                   correlated across days (or reversed without the secret).
 * Retention:        files older than AB_LOG_RETENTION_DAYS (default 7) are deleted.
 * Level:            AB_LOG_LEVEL = off | decisions (default; everything except
 *                   plain "allow") | all
 */
final class PowLog
{
    public static function dir(): string
    {
        $d = PowConfig::get('AB_LOG_DIR');
        if ($d !== '') {
            return rtrim($d, '/\\');
        }
        $state = PowConfig::get('AB_STATE_DIR', rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'ab_pow_state_v3');
        return rtrim($state, '/\\') . DIRECTORY_SEPARATOR . 'log';
    }

    /** Daily-rotating keyed hash, 64 bits hex.  Empty string when no usable secret. */
    public static function hash(string $v, ?int $ts = null): string
    {
        $secrets = PowKeys::secrets();
        if (!$secrets || $v === '') {
            return '';
        }
        $secret = reset($secrets);
        $day = gmdate('Y-m-d', $ts ?? PowTime::now());
        return substr(hash_hmac('sha256', $v, PowKeys::subkey('logsalt|' . $day, $secret)), 0, 16);
    }

    /**
     * @param array<string,scalar|null> $f extra fields; key "cid" is hashed, key "ip" is hashed
     */
    public static function event(string $ev, string $why, array $f = [], ?PowRequest $r = null): void
    {
        $level = strtolower(PowConfig::get('AB_LOG_LEVEL', 'decisions'));
        if ($level === 'off' || ($ev === 'allow' && $level !== 'all')) {
            return;
        }
        $rec = ['ts' => gmdate('Y-m-d\TH:i:s\Z', PowTime::now()), 'ev' => $ev, 'why' => $why];
        if ($r !== null) {
            $rec['ipp'] = self::hash($r->ip);
            $rec['path'] = $r->path === null ? '?' : substr($r->path, 0, 120);
        }
        foreach ($f as $k => $v) {
            if (!is_string($k) || !preg_match('/^[a-z0-9_]{1,24}$/D', $k) || $v === null || !is_scalar($v)) {
                continue;
            }
            if ($k === 'cid' || $k === 'ip') {
                if ((string)$v === '') {
                    continue;
                }
                $rec[$k === 'cid' ? 'cidh' : 'ipp'] = self::hash((string)$v);
                continue;
            }
            $rec[$k] = is_string($v) ? substr(preg_replace('/[^\x20-\x7E]/', '?', $v) ?? '', 0, 80) : $v;
        }
        $dir = self::dir();
        try {
            if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
                return;
            }
            $file = $dir . DIRECTORY_SEPARATOR . 'decisions-' . gmdate('Ymd', PowTime::now()) . '.jsonl';
            @file_put_contents($file, PowUtil::json($rec) . "\n", FILE_APPEND | LOCK_EX);
            if (random_int(1, 200) === 1) {
                self::prune($dir);
            }
        } catch (Throwable $e) {
            // logging must never break a request
        }
    }

    public static function prune(string $dir): void
    {
        $keep = PowConfig::int('AB_LOG_RETENTION_DAYS', 7, 1, 365);
        $cut = gmdate('Ymd', PowTime::now() - $keep * 86400);
        foreach (glob($dir . DIRECTORY_SEPARATOR . 'decisions-*.jsonl') ?: [] as $f) {
            if (preg_match('/decisions-(\d{8})\.jsonl$/', $f, $m) && $m[1] < $cut) {
                @unlink($f);
            }
        }
    }

    /** Read today's records (tests / diagnostics). @return list<array<string,mixed>> */
    public static function readDay(?string $dir = null, ?int $ts = null): array
    {
        $file = ($dir ?? self::dir()) . DIRECTORY_SEPARATOR . 'decisions-' . gmdate('Ymd', $ts ?? PowTime::now()) . '.jsonl';
        $out = [];
        foreach (@file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            $v = json_decode($line, true);
            if (is_array($v)) {
                $out[] = $v;
            }
        }
        return $out;
    }
}
