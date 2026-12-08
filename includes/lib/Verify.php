<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/**
 * Verification of a solved challenge, independent of the transport.
 *
 * `/__ab/pow-verify.php` (plain PHP) and the WordPress plugin (admin-ajax) are thin wrappers around PowVerify::handle():
 *
 *   secret strength -> per-IP verify rate -> input shape -> token signature, type, expiry -> UA + network-prefix binding ->
 *   single-use jti (atomic) -> proof of work -> mint the pass cookie.
 *
 * Only bad PoW / forged / replayed tokens count as failures against the sender.
 */
final class PowVerify
{
    /**
     * @param array<string,mixed> $post the request body (token, counter, next)
     * @return array{status:int,body:array<string,mixed>,cookie:?string,retry_after:int}
     *         `cookie` is the freshly minted pass-cookie VALUE (the caller sends it with PowPass::send() or its own setcookie)
     */
    public static function handle(PowRequest $r, array $post): array
    {
        $fail = static function (int $status, string $err, bool $count = false, int $retry = 0) use ($r): array {
            if ($count) {
                PowRisk::noteFailure($r->ip);
            }
            PowLog::event('verify', $err, ['counted' => $count ? 1 : 0], $r);
            return ['status' => $status, 'body' => ['ok' => false, 'error' => $err], 'cookie' => null, 'retry_after' => $retry];
        };

        $serr = PowKeys::readiness();
        if ($serr !== null) {
            error_log('pow-shield: ' . $serr);
            PowLog::event('config', 'bad-secret');
            return ['status' => 500, 'body' => ['ok' => false, 'error' => 'misconfigured'], 'cookie' => null, 'retry_after' => 0];
        }

        if (PowState::bump('vrate', $r->ip, 60) > PowConfig::int('AB_VERIFY_RATE', 20, 3, 100000)) {
            return $fail(429, 'rate', false, 30);
        }

        $token = isset($post['token']) && is_string($post['token']) ? $post['token'] : '';
        $counter = isset($post['counter']) && is_string($post['counter']) ? $post['counter'] : '';
        $next = PowChallenge::safeRel(isset($post['next']) && is_string($post['next']) ? $post['next'] : '/');

        if ($token === '' || $counter === '' || strlen($counter) > 15 || !ctype_digit($counter)) {
            return $fail(400, 'bad-input');
        }

        [$okTok, $tok, $terr] = PowToken::parse($token, 'chal');
        if (!$okTok || $tok === null) {
            return $fail(400, (string)$terr, in_array($terr, ['sig', 'typ', 'alg'], true));
        }

        if (!hash_equals((string)($tok['uah'] ?? ''), PowBind::uah($r))) {
            return $fail(400, 'ua-mismatch');
        }
        // F2: the token is bound to the network it was issued to - a token fetched from a clean IP
        // cannot be solved/used from another prefix.
        if (!PowBind::ipMatches((string)($tok['ipb'] ?? ''), $r->ip)) {
            return $fail(400, 'ip-bind');
        }

        $bits = $tok['bits'] ?? null;
        if (!is_int($bits) || $bits < PowConfig::int('AB_BITS_MIN', 14, 4, 24) || $bits > 24) {
            return $fail(400, 'bits-range');
        }
        $hash = PowHashes::get((string)($tok['ph'] ?? ''));
        if ($hash === null) {
            return $fail(400, 'ph');
        }
        $jti = (string)($tok['jti'] ?? '');
        if (strlen($jti) < 22) {
            return $fail(400, 'format');
        }

        // Single use: consumed atomically on FIRST presentation (valid PoW or not).
        try {
            $ttl = max(60, (int)$tok['exp'] - PowTime::now() + 60);
            if (!PowState::once('jti', $jti, $ttl)) {
                return $fail(400, 'replay', true);
            }
        } catch (PowStoreException $e) {
            return $fail(503, 'store');
        }

        if (!PowWork::meets($hash, $token, $counter, $bits)) {
            return $fail(400, 'pow', true);
        }

        // ---- success: mint the pass cookie --------------------------------------------------
        // A re-challenge caused by a binding mismatch (other network / other TLS stack) carries the old cookie id
        // (`pcid`, inside the signed token).  The new pass inherits it - so per-cookie limits, trust and revocation
        // follow the identity - and every such rebind is counted (see AB_MAX_REBINDS in the gate).
        $cid = null;
        $pcid = $tok['pcid'] ?? null;
        if (is_string($pcid) && strlen($pcid) >= 22 && PowRevoke::isRevoked($pcid) === null) {
            $cid = $pcid;
            PowState::bump('rebind', $cid, PowPass::ttl());
            PowLog::event('verify', 'rebind', ['cid' => $cid], $r);
        }
        if ($cid === null) {
            $cid = PowUtil::id(16);                   // 128-bit CSPRNG cookie id
        }
        $tier = max(0, min(3, (int)($tok['tier'] ?? 0)));
        $cookie = PowPass::mint($r, $cid, $tier);

        PowRisk::markTrusted($cid);                   // trust is keyed by cookie id, never by raw IP
        PowRisk::clearFailures($r->ip);
        PowLog::event('verify', 'ok', ['cid' => $cid, 'tier' => $tier, 'bits' => $bits], $r);

        return ['status' => 200, 'body' => ['ok' => true, 'to' => $next], 'cookie' => $cookie, 'retry_after' => 0];
    }
}
