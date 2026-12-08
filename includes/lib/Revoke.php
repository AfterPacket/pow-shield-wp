<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/** Server-side revocation of pass cookies (by cookie id) and short penalties for the offending network prefix. */
final class PowRevoke
{
    public static function ttl(): int
    {
        return PowConfig::int('AB_REVOKE_TTL', 21600, 60, 7 * 86400);
    }

    public static function revoke(string $cid, string $reason, ?PowRequest $r = null): void
    {
        if ($cid === '') {
            return;
        }
        PowState::mark('deny', $cid, self::ttl(), ['r' => $reason, 't' => PowTime::now()]);
        PowState::forget('trust', $cid);
        if ($r !== null) {
            self::penalize($r);
        }
        PowLog::event('revoke', $reason, ['cid' => $cid], $r);
    }

    /** @return array<string,mixed>|null */
    public static function isRevoked(string $cid): ?array
    {
        $v = PowState::lookup('deny', $cid);
        return is_array($v) ? $v : null;
    }

    /** Raises the risk score of the offender's network prefix for a while (so a fresh solve is not cheap). */
    public static function penalize(PowRequest $r): void
    {
        PowState::mark('pen', PowBind::prefixId($r->ip), PowConfig::int('AB_PENALTY_TTL', 3600, 60, 86400));
    }
}
