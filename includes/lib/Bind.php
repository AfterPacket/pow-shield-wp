<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/**
 * Identity binding of tokens and pass cookies.
 *
 * ua   SHA-256(User-Agent) truncated to 128 bits (not secret; a consistency check)
 * ipb  HMAC-SHA-256 tag (HKDF sub-key "ipb") over the client's network PREFIX
 *      (/24 IPv4, /56 IPv6 by default, AB_BIND_V4_BITS / AB_BIND_V6_BITS).
 *      The cookie never contains an address, only a keyed tag.
 */
final class PowBind
{
    public static function uah(PowRequest $r): string
    {
        return PowUtil::b64e(substr(hash('sha256', $r->ua, true), 0, 16));
    }

    public static function ipb(string $ip): string
    {
        return PowKeys::mac('ipb', PowNet::prefix($ip), 12);
    }

    /** True when `$claim` equals the tag of `$ip`'s prefix under ANY configured secret (rotation-safe). */
    public static function ipMatches(string $claim, string $ip): bool
    {
        if ($claim === '') {
            return false;
        }
        $ok = false;
        foreach (PowKeys::macs('ipb', PowNet::prefix($ip), 12) as $tag) {
            if (hash_equals($tag, $claim)) {
                $ok = true;
            }
        }
        return $ok;
    }

    /** @return list<string> tags of `$data` under every configured secret (rotation safe) */
    private static function tlsTags(string $data): array
    {
        return PowKeys::macs('tlsb', $data, 9);
    }

    /**
     * Cookie claims that bind a pass to a TLS fingerprint.  Raw fingerprints are never stored, only keyed tags.
     *
     * @param array<string,string>|null $fp
     * @return array<string,string>
     */
    public static function tlsClaims(?array $fp): array
    {
        if ($fp === null) {
            return [];
        }
        if ($fp['kind'] === 'ja4') {
            return [
                'fk' => 'ja4',
                'fb' => PowKeys::mac('tlsb', 'b:' . $fp['b'], 9),
                'fc' => PowKeys::mac('tlsb', 'c:' . $fp['c'], 9),
                'ft' => $fp['a'][0],
            ];
        }
        return ['fk' => 'ja3', 'fb' => PowKeys::mac('tlsb', 'h:' . $fp['h'], 9)];
    }

    private static function anyTag(string $claim, string $data): bool
    {
        $ok = false;
        foreach (self::tlsTags($data) as $t) {
            if (hash_equals($t, $claim)) {
                $ok = true;
            }
        }
        return $ok;
    }

    /**
     * Compare the fingerprint of this request with the one bound into the cookie.
     *
     * @param array<string,mixed>       $claims cookie payload
     * @param array<string,string>|null $fp
     * @return string 'match' | 'mismatch' | 'soft' (JA3 only) | 'none' (no fingerprint on one side: never a failure)
     */
    public static function tlsCompare(array $claims, ?array $fp): string
    {
        $kind = $claims['fk'] ?? null;
        if ($fp === null || !is_string($kind) || $kind !== $fp['kind']) {
            return 'none';
        }
        $fb = (string)($claims['fb'] ?? '');
        if ($kind === 'ja3') {
            if (self::anyTag($fb, 'h:' . $fp['h'])) {
                return 'match';
            }
            return PowConfig::bool('AB_TLS_JA3_ENFORCE', false) ? 'mismatch' : 'soft';
        }
        if (!self::anyTag($fb, 'b:' . $fp['b'])) {
            return 'mismatch';                                  // cipher-suite hash differs: a different TLS stack
        }
        if (($claims['ft'] ?? '') === $fp['a'][0] && !self::anyTag((string)($claims['fc'] ?? ''), 'c:' . $fp['c'])) {
            return 'mismatch';                                  // same transport but a different extension hash
        }
        return 'match';                                         // h2 <-> h3 flips, ALPN/extension-count churn in `a`
    }

    /** Stable identifier of the client's network prefix for penalty/state keys. */
    public static function prefixId(string $ip): string
    {
        return bin2hex(PowNet::prefix($ip));
    }
}
