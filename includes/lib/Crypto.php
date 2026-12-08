<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/* ---------------------------------------------------------------------------
 * Pluggable primitives (algorithm agility)
 * ------------------------------------------------------------------------- */

/** Proof-of-work hash function.  SHA-256 today; swap without touching the protocol. */
interface PowHash
{
    /** Name carried in tokens as `ph`. */
    public function name(): string;

    /** Raw binary digest. */
    public function digest(string $data): string;
}

final class Sha256PowHash implements PowHash
{
    public function name(): string
    {
        return 'sha256';
    }

    public function digest(string $data): string
    {
        return hash('sha256', $data, true);
    }
}

final class PowHashes
{
    /** @var array<string,PowHash> */
    private static array $reg = [];

    public static function register(PowHash $h): void
    {
        self::$reg[strtolower($h->name())] = $h;
    }

    /** Looks up a hash by name; honours the AB_ALLOWED_POW_HASHES allowlist. */
    public static function get(string $name): ?PowHash
    {
        self::boot();
        $name = strtolower($name);
        if (!in_array($name, array_map('strtolower', PowConfig::list('AB_ALLOWED_POW_HASHES', 'sha256')), true)) {
            return null;
        }
        return self::$reg[$name] ?? null;
    }

    private static function boot(): void
    {
        if (!isset(self::$reg['sha256'])) {
            self::register(new Sha256PowHash());
        }
    }
}

final class PowWork
{
    /** Number of leading zero bits of a raw digest. */
    public static function leadingZeroBits(string $digest): int
    {
        $bits = 0;
        $n = strlen($digest);
        for ($i = 0; $i < $n; $i++) {
            $b = ord($digest[$i]);
            if ($b === 0) {
                $bits += 8;
                continue;
            }
            for ($m = 0x80; $m > 0 && ($b & $m) === 0; $m >>= 1) {
                $bits++;
            }
            break;
        }
        return $bits;
    }

    /** PoW rule shared with the JS solver: H(token || "." || counter) has >= bits leading zero bits. */
    public static function meets(PowHash $h, string $token, string $counter, int $bits): bool
    {
        return self::leadingZeroBits($h->digest($token . '.' . $counter)) >= $bits;
    }
}

/**
 * Signature algorithm interface.
 *
 * Today only HS256 (HMAC-SHA-256 with an HKDF sub-key) ships.  A post-quantum
 * ML-DSA-65 (FIPS 204) signer can be added later WITHOUT touching the gate by
 * dropping a file into __ab/ext/ that calls
 *
 *     PowSigners::register(new MyMlDsa65Signer());
 *
 * and listing its alg name in AB_ALLOWED_ALGS (e.g. "HS256,ML-DSA-65").  This
 * project ships no ML-DSA implementation and has no hard dependency on one: an
 * unregistered or unavailable algorithm is simply rejected.
 */
interface PowSigner
{
    /** Algorithm name placed in the token `alg` field, e.g. "HS256". */
    public function alg(): string;

    /** False when the backing library/extension is missing. */
    public function isAvailable(): bool;

    /** Returns the raw signature, or null if the signer cannot sign. */
    public function sign(string $typ, string $kid, string $signingInput): ?string;

    public function verify(string $typ, string $kid, string $signingInput, string $signature): bool;
}

final class HmacSha256Signer implements PowSigner
{
    public function alg(): string
    {
        return 'HS256';
    }

    public function isAvailable(): bool
    {
        return true;
    }

    public function sign(string $typ, string $kid, string $signingInput): ?string
    {
        $secrets = PowKeys::secrets();
        if (!$secrets) {
            return null;
        }
        $secret = $secrets[$kid] ?? reset($secrets);
        return hash_hmac('sha256', $signingInput, PowKeys::subkey($typ, $secret), true);
    }

    public function verify(string $typ, string $kid, string $signingInput, string $signature): bool
    {
        $secrets = PowKeys::secrets();
        if (!$secrets) {
            return false;
        }
        // Try the named key first, then the others: install-time rotation keeps
        // static kids (A/B) while shifting the secret into AB_POW_SECRET_PREV.
        $ordered = [];
        if (isset($secrets[$kid])) {
            $ordered[] = $secrets[$kid];
        }
        foreach ($secrets as $s) {
            $ordered[] = $s;
        }
        $ok = false;
        foreach (array_unique($ordered) as $secret) {
            $calc = hash_hmac('sha256', $signingInput, PowKeys::subkey($typ, $secret), true);
            if (hash_equals($calc, $signature)) {
                $ok = true;   // no early exit: keep timing independent of which key matched
            }
        }
        return $ok;
    }
}

final class PowSigners
{
    /** @var array<string,PowSigner> */
    private static array $reg = [];

    public static function register(PowSigner $s): void
    {
        $alg = $s->alg();
        if ($alg === '' || strtolower($alg) === 'none') {
            throw new InvalidArgumentException('refusing to register alg "' . $alg . '"');
        }
        self::$reg[$alg] = $s;
    }

    /** Allowlisted algorithms (never contains "none"). @return list<string> */
    public static function allowed(): array
    {
        $out = [];
        foreach (PowConfig::list('AB_ALLOWED_ALGS', 'HS256') as $a) {
            if (strtolower($a) !== 'none') {
                $out[] = $a;
            }
        }
        return $out ?: ['HS256'];
    }

    /** Signer for `alg`, but only if allowlisted, registered and available. */
    public static function get(string $alg): ?PowSigner
    {
        self::boot();
        if ($alg === '' || strtolower($alg) === 'none' || !in_array($alg, self::allowed(), true)) {
            return null;
        }
        $s = self::$reg[$alg] ?? null;
        return ($s !== null && $s->isAvailable()) ? $s : null;
    }

    private static function boot(): void
    {
        if (!isset(self::$reg['HS256'])) {
            self::register(new HmacSha256Signer());
        }
    }
}

/* ---------------------------------------------------------------------------
 * Token format v3
 *
 *   token = "v3." b64url(payload_json) "." b64url(signature)
 *   signature = Signer(alg).sign(typ, kid, "v3." || b64url(payload_json))
 *
 * payload always contains: v=3, alg, typ, kid, iat, exp
 * typ is one of chal | pass | act | bcn.  The type is (a) in the payload and
 * (b) selects the HKDF sub-key used for the MAC, so a token minted for one
 * purpose can never validate as another.
 * ------------------------------------------------------------------------- */
final class PowToken
{
    public const VERSION = 3;
    public const MAX_LEN = 4096;
    private const TYPES = ['chal', 'pass', 'act', 'bcn'];

    /**
     * @param array<string,mixed> $claims
     * @param int|null $iat fixed issue time (default: now).  Used for tokens that must be IDENTICAL for every visitor
     *                      within a time bucket (the beacon token), so that CDN-cached pages stay correct.
     */
    public static function issue(string $typ, array $claims, int $ttl, ?string $alg = null, ?int $iat = null): string
    {
        if (!in_array($typ, self::TYPES, true)) {
            throw new InvalidArgumentException('bad token type');
        }
        $alg = $alg ?? PowConfig::get('AB_SIGN_ALG', 'HS256');
        $signer = PowSigners::get($alg);
        if ($signer === null) {
            throw new RuntimeException('signature algorithm not available/allowed: ' . $alg);
        }
        $now = $iat ?? PowTime::now();
        $payload = $claims;
        $payload['v'] = self::VERSION;
        $payload['alg'] = $alg;
        $payload['typ'] = $typ;
        $payload['kid'] = PowKeys::currentKid();
        $payload['iat'] = $now;
        $payload['exp'] = $now + max(1, $ttl);

        $input = 'v3.' . PowUtil::b64e(PowUtil::json($payload));
        $sig = $signer->sign($typ, $payload['kid'], $input);
        if ($sig === null) {
            throw new RuntimeException('signing failed (no secret?)');
        }
        return $input . '.' . PowUtil::b64e($sig);
    }

    /**
     * @param bool $allowExpired accept a correctly signed token whose `exp` has passed (to IDENTIFY a client by an expired cookie,
     *                           e.g. when a honeypot is hit); never use it to grant access
     * @return array{0:bool,1:?array<string,mixed>,2:?string}  [ok, payload, error-code]
     */
    public static function parse(string $token, string $expectTyp, ?int $now = null, bool $allowExpired = false): array
    {
        $now = $now ?? PowTime::now();
        if ($token === '' || strlen($token) > self::MAX_LEN) {
            return [false, null, 'format'];
        }
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            // v2 cookies/tokens were "v2.<p>.<s>" (3 parts) or "<p>.<s>" (2 parts)
            return [false, null, 'format'];
        }
        [$ver, $p64, $s64] = $parts;
        if ($ver !== 'v3') {
            return [false, null, ($ver === 'v2' ? 'legacy' : 'format')];
        }
        $json = PowUtil::b64d($p64);
        if ($json === null) {
            return [false, null, 'format'];
        }
        $p = PowUtil::jsonArray($json);
        if ($p === null || ($p['v'] ?? null) !== self::VERSION) {
            return [false, null, 'format'];
        }
        $alg = $p['alg'] ?? null;
        if (!is_string($alg) || $alg === '' || strtolower($alg) === 'none') {
            return [false, null, 'alg'];          // alg=none is rejected before anything else
        }
        $signer = PowSigners::get($alg);
        if ($signer === null) {
            return [false, null, 'alg'];
        }
        $sig = PowUtil::b64d($s64);
        if ($sig === null) {
            return [false, null, 'format'];
        }
        $typ = $p['typ'] ?? null;
        if (!is_string($typ) || !hash_equals($expectTyp, $typ)) {
            return [false, null, 'typ'];
        }
        $kid = $p['kid'] ?? null;
        if (!is_string($kid) || strlen($kid) > 16) {
            return [false, null, 'format'];
        }
        if (!$signer->verify($typ, $kid, 'v3.' . $p64, $sig)) {
            return [false, null, 'sig'];
        }
        $iat = $p['iat'] ?? null;
        $exp = $p['exp'] ?? null;
        if (!is_int($iat) || !is_int($exp)) {
            return [false, null, 'format'];
        }
        if ($exp < $now && !$allowExpired) {
            return [false, null, 'expired'];
        }
        if ($iat > $now + 60) {
            return [false, null, 'future'];
        }
        return [true, $p, null];
    }
}
