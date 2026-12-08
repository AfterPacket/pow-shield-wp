<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/**
 * The pass cookie (`abp`).
 *
 *   v3.<b64url(payload)>.<b64url(HMAC-SHA256(sub-key "pass", "v3."||payload))>
 *   payload: v, alg, typ="pass", kid, iat, exp, cid (128-bit CSPRNG), uah, ipb, tr (tier solved),
 *            and, when a trusted TLS fingerprint is available: fk (ja4|ja3), fb, fc, ft (keyed tags, never raw fingerprints)
 */
final class PowPass
{
    public static function cookieName(): string
    {
        $n = PowConfig::get('AB_COOKIE_NAME', 'abp');
        return preg_match('/^[A-Za-z0-9_]{1,32}$/D', $n) ? $n : 'abp';
    }

    public static function ttl(): int
    {
        return PowConfig::int('AB_COOKIE_TTL', 21600, 300, 7 * 86400);
    }

    public static function mint(PowRequest $r, string $cid, int $tier): string
    {
        return PowToken::issue('pass', array_merge([
            'cid' => $cid,
            'uah' => PowBind::uah($r),
            'ipb' => PowBind::ipb($r->ip),
            'tr'  => $tier,
        ], PowBind::tlsClaims($r->fp)), self::ttl());
    }

    public static function send(string $value, PowRequest $r): void
    {
        $secure = PowConfig::get('AB_COOKIE_SECURE', 'auto');
        $isSecure = $secure === 'auto' ? true : in_array(strtolower($secure), ['1', 'true', 'yes', 'on'], true);
        $opts = [
            'expires'  => PowTime::now() + self::ttl(),
            'path'     => '/',
            'secure'   => $isSecure,
            'httponly' => true,
            'samesite' => 'Lax',
        ];
        // AB_COOKIE_DOMAIN (".example.com") makes the pass valid for www and non-www alike; host-only by default
        $domain = PowConfig::get('AB_COOKIE_DOMAIN');
        if ($domain !== '' && preg_match('/^\.?[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/D', $domain) === 1) {
            $opts['domain'] = $domain;
        }
        setcookie(self::cookieName(), $value, $opts);
    }
}
