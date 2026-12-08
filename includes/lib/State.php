<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/**
 * High level state helpers on top of PowStore.
 *
 * Store keys are "<ns>:<HMAC('nonce' sub-key, ns|id)>" so raw IPs, cookie ids,
 * account names etc. never appear in APCu / on disk.  Writes use the current
 * secret; reads of long-lived entries consult every configured secret so
 * revocations and consumed ids survive one secret rotation.
 */
final class PowState
{
    private static function keys(string $ns, string $id): array
    {
        $out = [];
        foreach (PowKeys::macs('nonce', $ns . '|' . $id, 12) as $m) {
            $out[] = $ns . ':' . $m;
        }
        return $out;
    }

    private static function fail(Throwable $e): void
    {
        PowLog::event('store-error', 'store', ['err' => get_class($e)]);
    }

    /** Atomic counter (current key only).  Returns 0 if the store is unavailable (fail-open). */
    public static function bump(string $ns, string $id, int $ttl, int $by = 1): int
    {
        try {
            return PowStores::get()->incr(self::keys($ns, $id)[0], $ttl, $by);
        } catch (Throwable $e) {
            self::fail($e);
            return 0;
        }
    }

    public static function count(string $ns, string $id): int
    {
        try {
            $v = PowStores::get()->get(self::keys($ns, $id)[0]);
            return is_int($v) ? $v : 0;
        } catch (Throwable $e) {
            self::fail($e);
            return 0;
        }
    }

    /** @param mixed $value */
    public static function mark(string $ns, string $id, int $ttl, $value = 1): void
    {
        try {
            PowStores::get()->set(self::keys($ns, $id)[0], $value, $ttl);
        } catch (Throwable $e) {
            self::fail($e);
        }
    }

    /** @return mixed|null first live value across all configured secrets */
    public static function lookup(string $ns, string $id)
    {
        try {
            $st = PowStores::get();
            foreach (self::keys($ns, $id) as $k) {
                $v = $st->get($k);
                if ($v !== null) {
                    return $v;
                }
            }
        } catch (Throwable $e) {
            self::fail($e);
        }
        return null;
    }

    public static function forget(string $ns, string $id): void
    {
        try {
            $st = PowStores::get();
            foreach (self::keys($ns, $id) as $k) {
                $st->delete($k);
            }
        } catch (Throwable $e) {
            self::fail($e);
        }
    }

    /**
     * Consume-once.  True exactly once per (ns,id) within `$ttl`; any later call
     * returns false.  Throws PowStoreException when the store is unavailable so
     * callers fail CLOSED (a replay-protection primitive must not fail open).
     */
    public static function once(string $ns, string $id, int $ttl): bool
    {
        try {
            $st = PowStores::get();
            $keys = self::keys($ns, $id);
            for ($i = count($keys) - 1; $i >= 1; $i--) {   // older-secret keys first
                if ($st->get($keys[$i]) !== null) {
                    return false;
                }
            }
            return $st->add($keys[0], 1, $ttl);
        } catch (PowStoreException $e) {
            self::fail($e);
            throw $e;
        } catch (Throwable $e) {
            self::fail($e);
            throw new PowStoreException('store failure', 0, $e);
        }
    }
}
