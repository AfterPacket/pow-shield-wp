<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/**
 * Adaptive risk score -> tier -> PoW difficulty.
 *
 *   tier 0 trusted/easy | 1 normal | 2 suspicious | 3 known-bad (hardest, capped at 24 bits)
 *
 * Signals (all state is keyed by HMAC'd identifiers and expires):
 *   burst of challenge-page hits per IP, recent PoW failures per IP, bot paths
 *   (segment-aware), IP-prefix penalty after a revocation/honeypot hit, and -
 *   keyed by the pass-cookie id, never by raw IP - a short-lived "trusted"
 *   credit after a successful solve.
 */
final class PowRisk
{
    public const TTL_BURST = 60;
    public const TTL_FAILS = 900;

    public static function noteFailure(string $ip): int
    {
        return PowState::bump('fails', $ip, self::TTL_FAILS);
    }

    public static function clearFailures(string $ip): void
    {
        PowState::forget('fails', $ip);
    }

    /** Short-lived trust keyed by cookie id (F3: never by raw IP / NAT). */
    public static function markTrusted(string $cid): void
    {
        PowState::mark('trust', $cid, PowConfig::int('AB_TRUST_TTL', 3600, 60, 86400));
    }

    public static function isTrusted(string $cid): bool
    {
        return PowState::lookup('trust', $cid) !== null;
    }

    /**
     * @return array{score:int,why:list<string>}
     */
    public static function score(PowRequest $r, ?string $cid = null): array
    {
        $score = 0;
        $why = [];

        $burst = PowState::bump('burst', $r->ip, self::TTL_BURST);
        if ($burst > 30) {
            $score += 20;
            $why[] = 'burst';
        }
        if ($burst > 80) {
            $score += 35;
            $why[] = 'burst-high';
        }

        $fails = PowState::count('fails', $r->ip);
        if ($fails >= 3) {
            $score += 25;
            $why[] = 'fails';
        }
        if ($fails >= 10) {
            $score += 45;
            $why[] = 'fails-high';
        }

        if (PowPath::hitsBotPath($r->path)) {
            $score += 25;
            $why[] = 'bot-path';
        }

        $ua = PowDetect::uaPoints($r);                      // enforce mode only: a default-tool UA is SCORED, never hard-blocked
        if ($ua > 0) {
            $score += $ua;
            $why[] = 'ua-' . PowDetect::uaClass($r->ua)['class'];
        }

        if (PowState::lookup('pen', PowBind::prefixId($r->ip)) !== null) {
            $score += 40;
            $why[] = 'prefix-penalty';
        }

        if ($cid !== null && $cid !== '' && self::isTrusted($cid)) {
            $score -= 30;
            $why[] = 'trusted-cid';
        }

        return ['score' => max(0, min(100, $score)), 'why' => $why];
    }

    public static function tierFromScore(int $score): int
    {
        if ($score >= PowConfig::int('AB_TIER_T3', 80, 1, 100)) {
            return 3;
        }
        if ($score >= PowConfig::int('AB_TIER_T2', 50, 1, 100)) {
            return 2;
        }
        if ($score >= PowConfig::int('AB_TIER_T1', 20, 1, 100)) {
            return 1;
        }
        return 0;
    }

    /** Leading-zero-bit difficulty per tier (env AB_BITS_T0..T3, hard cap 24). */
    public static function bitsForTier(int $tier): int
    {
        $min = PowConfig::int('AB_BITS_MIN', 14, 4, 24);
        $def = [0 => 18, 1 => 20, 2 => 22, 3 => 24];
        $t = max(0, min(3, $tier));
        return PowConfig::int('AB_BITS_T' . $t, $def[$t], $min, 24);
    }

    /** @return array{0:string,1:string} headline, sub text */
    public static function messageForTier(int $tier): array
    {
        switch ($tier) {
            case 0:
                return ['Verifying your session…', 'Quick integrity check. No CAPTCHA, no tracking.'];
            case 1:
                return ['Checking your browser…', 'A lightweight proof-of-work check to deter scrapers.'];
            case 2:
                return ['Running an integrity check…', 'Extra verification due to unusual traffic patterns.'];
            default:
                return ['Checking for clanker-grade automation…', 'This helps keep the site usable for humans.'];
        }
    }
}
