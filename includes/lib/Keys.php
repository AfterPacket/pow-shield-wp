<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/**
 * Secret handling and HKDF-SHA256 sub-key derivation.
 *
 * A single operator secret (AB_POW_SECRET, >= 256 bits) is never used directly.
 * Each purpose gets its own 256-bit sub-key via HKDF-SHA256 (RFC 5869):
 *
 *     subkey = HKDF-SHA256(ikm = secret, L = 32, info = "pow-shield/v3/" || purpose)
 *
 * purposes: chal (challenge tokens) | pass (pass cookies) | act (per-action
 * challenges) | bcn (beacon tokens) | nonce (MACs over ids/addresses used in
 * state keys) | ipb / tlsb (identity-binding tags) | acct (account hashing) |
 * logsalt|YYYY-MM-DD (daily log salt)
 *
 * Only symmetric primitives are used (HMAC-SHA-256).  Grover's algorithm halves
 * the effective strength to ~128 bits, which is acceptable; there is no RSA,
 * ECDSA, DH or JWT-RS* anywhere.
 */
final class PowKeys
{
    public const MIN_ENTROPY_BITS = 256;

    /** @var array<string,string> */
    private static array $cache = [];

    /** Returns null when the secret is acceptable, otherwise a human readable reason. */
    public static function secretError(string $s): ?string
    {
        $len = strlen($s);
        if ($len === 0) {
            return 'AB_POW_SECRET is not set';
        }
        if (preg_match('/(change.?me|long_random|your.?secret|placeholder|example)/i', $s)) {
            return 'AB_POW_SECRET looks like a placeholder';
        }
        if (count(array_unique(str_split($s))) < 12) {
            return 'AB_POW_SECRET has too few distinct characters (low entropy)';
        }
        // Conservative entropy estimate: 4 bits/char for hex, otherwise at most 6 bits/char.
        $bitsPerChar = preg_match('/^[0-9a-fA-F]+$/D', $s) ? 4 : 6;
        if ($len * $bitsPerChar < self::MIN_ENTROPY_BITS) {
            return 'AB_POW_SECRET is shorter than 256 bits (use `openssl rand -hex 32` or `openssl rand -base64 48`)';
        }
        return null;
    }

    /**
     * Configured, acceptable secrets keyed by key id.  The current secret comes
     * first.  A weak AB_POW_SECRET_PREV is silently ignored (never accepted).
     *
     * @return array<string,string>
     */
    public static function secrets(): array
    {
        $out = [];
        $cur = PowConfig::get('AB_POW_SECRET');
        $kid = self::currentKid();
        if ($cur !== '' && self::secretError($cur) === null) {
            $out[$kid] = $cur;
        }
        $prev = PowConfig::get('AB_POW_SECRET_PREV');
        $kidPrev = PowConfig::get('AB_POW_KID_PREV', 'B');
        if ($prev !== '' && $prev !== $cur && self::secretError($prev) === null && !isset($out[$kidPrev]) && $kidPrev !== $kid) {
            $out[$kidPrev] = $prev;
        }
        return $out;
    }

    public static function currentKid(): string
    {
        $k = PowConfig::get('AB_POW_KID', 'A');
        return preg_match('/^[A-Za-z0-9_-]{1,16}$/D', $k) ? $k : 'A';
    }

    /** null when ready; otherwise a message for the operator log (never shown to clients). */
    public static function readiness(): ?string
    {
        return self::secretError(PowConfig::get('AB_POW_SECRET'));
    }

    public static function subkey(string $purpose, string $secret): string
    {
        $ck = $purpose . '|' . substr(hash('sha256', $secret), 0, 16);
        if (!isset(self::$cache[$ck])) {
            self::$cache[$ck] = hash_hkdf('sha256', $secret, 32, 'pow-shield/v3/' . $purpose, '');
        }
        return self::$cache[$ck];
    }

    public static function resetCache(): void
    {
        self::$cache = [];
    }

    /**
     * Truncated HMAC tag (base64url) under the *current* secret.
     * Used to build state keys / binding tags so that raw IPs, UAs and ids never
     * hit the state store.
     */
    public static function mac(string $purpose, string $data, int $bytes = 12): string
    {
        $s = self::secrets();
        $secret = $s ? reset($s) : '';
        if ($secret === '') {
            throw new RuntimeException('no usable AB_POW_SECRET');
        }
        return self::macWith($purpose, $data, $secret, $bytes);
    }

    /**
     * Same tag under every configured secret (current first).  Reads of
     * long-lived state (revocations, consumed ids) iterate this list so that
     * they survive one secret rotation; writes always use the first element.
     *
     * @return list<string>
     */
    public static function macs(string $purpose, string $data, int $bytes = 12): array
    {
        $out = [];
        foreach (self::secrets() as $secret) {
            $out[] = self::macWith($purpose, $data, $secret, $bytes);
        }
        if (!$out) {
            throw new RuntimeException('no usable AB_POW_SECRET');
        }
        return $out;
    }

    private static function macWith(string $purpose, string $data, string $secret, int $bytes): string
    {
        return PowUtil::b64e(substr(hash_hmac('sha256', $data, self::subkey($purpose, $secret), true), 0, $bytes));
    }
}
