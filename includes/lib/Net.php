<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/** IP helpers: validation, CIDR matching, prefix masking and trusted-proxy resolution. */
final class PowNet
{
    private static ?array $tpCache = null;
    private static string $tpKey = '';

    /** Canonical text form, IPv4-mapped IPv6 folded to IPv4; null when invalid. */
    public static function normalizeIp(string $ip): ?string
    {
        $ip = trim($ip);
        if ($ip === '' || strlen($ip) > 45 || strpbrk($ip, "%/ \t\r\n") !== false) {
            return null;
        }
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return null;
        }
        $bin = self::unmap($bin);
        $t = @inet_ntop($bin);
        return $t === false ? null : $t;
    }

    private static function unmap(string $bin): string
    {
        if (strlen($bin) === 16 && substr($bin, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
            return substr($bin, 12);
        }
        return $bin;
    }

    /**
     * Network prefix of an address as a stable byte string ("4"|"6" tag + masked bytes).
     * Defaults: /24 for IPv4, /56 for IPv6 (AB_BIND_V4_BITS / AB_BIND_V6_BITS).
     */
    public static function prefix(string $ip, ?int $v4 = null, ?int $v6 = null): string
    {
        $v4 = $v4 ?? PowConfig::int('AB_BIND_V4_BITS', 24, 8, 32);
        $v6 = $v6 ?? PowConfig::int('AB_BIND_V6_BITS', 56, 16, 128);
        $n = self::normalizeIp($ip);
        if ($n === null) {
            return '0';
        }
        $bin = (string)inet_pton($n);
        $four = strlen($bin) === 4;
        $bits = min($four ? $v4 : $v6, strlen($bin) * 8);
        $out = '';
        for ($i = 0, $len = strlen($bin); $i < $len; $i++) {
            if ($bits >= 8) {
                $out .= $bin[$i];
                $bits -= 8;
            } elseif ($bits > 0) {
                $out .= chr(ord($bin[$i]) & ((0xFF << (8 - $bits)) & 0xFF));
                $bits = 0;
            } else {
                $out .= "\0";
            }
        }
        return ($four ? '4' : '6') . $out;
    }

    public static function inCidr(string $ip, string $cidr): bool
    {
        $parts = explode('/', $cidr, 2);
        $a = self::normalizeIp($ip);
        $b = self::normalizeIp($parts[0]);
        if ($a === null || $b === null) {
            return false;
        }
        $ab = (string)inet_pton($a);
        $bb = (string)inet_pton($b);
        if (strlen($ab) !== strlen($bb)) {
            return false;
        }
        $max = strlen($bb) * 8;
        if (isset($parts[1])) {
            if (!preg_match('/^\d{1,3}$/D', $parts[1])) {
                return false;
            }
            $len = (int)$parts[1];
            // a "/24" written for an IPv4-mapped IPv6 address is not supported; keep it strict
            if ($len > $max) {
                return false;
            }
        } else {
            $len = $max;
        }
        $full = intdiv($len, 8);
        if (substr($ab, 0, $full) !== substr($bb, 0, $full)) {
            return false;
        }
        $rem = $len % 8;
        if ($rem === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $rem)) & 0xFF;
        return (ord($ab[$full]) & $mask) === (ord($bb[$full]) & $mask);
    }

    /** @return list<string> trusted proxy CIDRs (AB_TRUSTED_PROXIES + AB_TRUSTED_PROXIES_FILE) */
    public static function trustedProxies(): array
    {
        $inline = PowConfig::get('AB_TRUSTED_PROXIES');
        $file = PowConfig::get('AB_TRUSTED_PROXIES_FILE');
        $mt = ($file !== '' && is_file($file)) ? (int)@filemtime($file) : 0;
        $key = $inline . '|' . $file . '|' . $mt;
        if (self::$tpCache !== null && self::$tpKey === $key) {
            return self::$tpCache;
        }
        $out = PowConfig::list('AB_TRUSTED_PROXIES');
        if ($mt > 0) {
            foreach (@file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
                $line = trim($line);
                if ($line !== '' && $line[0] !== '#') {
                    $out[] = $line;
                }
            }
        }
        self::$tpKey = $key;
        return self::$tpCache = $out;
    }

    public static function isTrusted(string $ip): bool
    {
        foreach (self::trustedProxies() as $c) {
            if (self::inCidr($ip, $c)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Real client address.  REMOTE_ADDR is used as-is (this is the mod_remoteip /
     * nginx realip restored value when those are configured).  A forwarded header
     * (AB_REALIP_HEADER, e.g. CF-Connecting-IP) is honoured ONLY when the TCP peer
     * is a trusted proxy; otherwise it is ignored, so it cannot be spoofed.
     *
     * @param array<string,string> $headers lower-case header map
     */
    public static function clientIp(string $peer, array $headers): string
    {
        $hdr = strtolower(PowConfig::get('AB_REALIP_HEADER'));
        if ($hdr === '' || !self::isTrusted($peer)) {
            return $peer;
        }
        $v = $headers[$hdr] ?? '';
        if ($v === '') {
            return $peer;
        }
        if ($hdr === 'x-forwarded-for') {
            $list = array_map('trim', explode(',', $v));
            for ($i = count($list) - 1; $i >= 0; $i--) {
                $c = self::normalizeIp($list[$i]);
                if ($c === null) {
                    return $peer;
                }
                if (!self::isTrusted($c)) {
                    return $c;
                }
            }
            return $peer;
        }
        $c = self::normalizeIp(trim(explode(',', $v)[0]));
        return $c ?? $peer;
    }
}
