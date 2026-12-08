<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

class PowStoreException extends RuntimeException
{
}

/**
 * State store with *atomic* primitives.
 *
 *  add()   set-if-absent  (the primitive behind single-use token ids)
 *  incr()  atomic counter  (rate limits, failure counters)
 *
 * Implementations: APCu (apcu_add / apcu_inc), flock'd sharded files, in-memory
 * (tests).  A WordPress implementation (wp_cache_add / add_option UNIQUE) lives
 * in the pow-shield-wp plugin.  All are bounded and expire entries by TTL.
 */
interface PowStore
{
    /** @return mixed|null null when absent or expired */
    public function get(string $key);

    /** @param mixed $value int|string|array */
    public function set(string $key, $value, int $ttl): void;

    /** Atomic set-if-absent.  @param mixed $value  @return bool true if this call created the entry */
    public function add(string $key, $value, int $ttl): bool;

    /** Atomic increment; creates the counter with `$ttl` when absent (TTL is not extended). */
    public function incr(string $key, int $ttl, int $by = 1): int;

    public function delete(string $key): void;

    /** Remove expired entries; returns how many were removed. */
    public function gc(): int;
}

/** Process-local store used by unit tests (and as a degenerate fallback). */
final class PowMemoryStore implements PowStore
{
    /** @var array<string,array{0:mixed,1:int}> */
    private array $d = [];

    private function live(string $k): bool
    {
        if (!isset($this->d[$k])) {
            return false;
        }
        if ($this->d[$k][1] <= PowTime::now()) {
            unset($this->d[$k]);
            return false;
        }
        return true;
    }

    public function get(string $key)
    {
        return $this->live($key) ? $this->d[$key][0] : null;
    }

    public function set(string $key, $value, int $ttl): void
    {
        $this->d[$key] = [$value, PowTime::now() + max(1, $ttl)];
    }

    public function add(string $key, $value, int $ttl): bool
    {
        if ($this->live($key)) {
            return false;
        }
        $this->set($key, $value, $ttl);
        return true;
    }

    public function incr(string $key, int $ttl, int $by = 1): int
    {
        if ($this->live($key)) {
            $this->d[$key][0] = (int)$this->d[$key][0] + $by;
            return (int)$this->d[$key][0];
        }
        $this->set($key, $by, $ttl);
        return $by;
    }

    public function delete(string $key): void
    {
        unset($this->d[$key]);
    }

    public function gc(): int
    {
        $n = 0;
        foreach (array_keys($this->d) as $k) {
            if (!$this->live($k)) {
                $n++;
            }
        }
        return $n;
    }

    public function count(): int
    {
        return count($this->d);
    }
}

/**
 * APCu store.  apcu_add() and apcu_inc() are atomic inside the shared-memory
 * segment; memory is bounded by apc.shm_size and entries by TTL.  Recommended
 * for production.
 */
final class PowApcuStore implements PowStore
{
    private string $p;

    public function __construct(string $prefix = 'abpow3:')
    {
        $this->p = $prefix;
    }

    public static function available(): bool
    {
        if (!function_exists('apcu_add') || !filter_var(ini_get('apc.enabled'), FILTER_VALIDATE_BOOLEAN)) {
            return false;
        }
        if (PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg') {
            return (bool)filter_var(ini_get('apc.enable_cli'), FILTER_VALIDATE_BOOLEAN);
        }
        return true;
    }

    public function get(string $key)
    {
        $ok = false;
        $v = apcu_fetch($this->p . $key, $ok);
        return $ok ? $v : null;
    }

    public function set(string $key, $value, int $ttl): void
    {
        apcu_store($this->p . $key, $value, max(1, $ttl));
    }

    public function add(string $key, $value, int $ttl): bool
    {
        return (bool)apcu_add($this->p . $key, $value, max(1, $ttl));
    }

    public function incr(string $key, int $ttl, int $by = 1): int
    {
        $k = $this->p . $key;
        apcu_add($k, 0, max(1, $ttl));          // no-op when it already exists
        $ok = false;
        $n = apcu_inc($k, $by, $ok);
        if ($ok === false || !is_int($n)) {
            throw new PowStoreException('apcu_inc failed');
        }
        return $n;
    }

    public function delete(string $key): void
    {
        apcu_delete($this->p . $key);
    }

    public function gc(): int
    {
        return 0; // APCu expires entries itself
    }
}

/**
 * Sharded flat-file store for hosts without APCu.
 *
 * - N shard files (default 64) instead of one file per key => the number of
 *   files can never grow with attacker-controlled input (IP rotation).
 * - Every operation is one read-modify-write under flock(LOCK_EX), which makes
 *   add() and incr() atomic across processes.
 * - Each shard is capped (default 1024 entries); on overflow the entries that
 *   expire soonest are evicted.  Expired entries are purged on every touch and
 *   by gc().
 * - Keys are hashed before they reach the disk (no raw IPs on disk).
 * - The directory must be owned by the current user and not group/world
 *   writable (protects against pre-created /tmp directories).
 */
final class PowFileStore implements PowStore
{
    private string $dir;
    private int $shards;
    private int $max;
    private bool $ready = false;
    private int $purged = 0;

    public function __construct(string $dir, int $shards = 64, int $maxPerShard = 1024)
    {
        $this->dir = rtrim($dir, '/\\');
        $this->shards = max(1, min(256, $shards));
        $this->max = max(16, $maxPerShard);
    }

    public function maxEntries(): int
    {
        return $this->shards * $this->max;
    }

    private function ensureDir(): void
    {
        if ($this->ready) {
            return;
        }
        if (is_link($this->dir)) {
            throw new PowStoreException('state dir is a symlink');
        }
        if (!is_dir($this->dir) && !@mkdir($this->dir, 0700, true) && !is_dir($this->dir)) {
            throw new PowStoreException('state dir not creatable');
        }
        if (DIRECTORY_SEPARATOR === '/' && function_exists('posix_geteuid')) {
            $st = @stat($this->dir);
            if ($st === false || $st['uid'] !== posix_geteuid() || ($st['mode'] & 0022) !== 0) {
                throw new PowStoreException('state dir has unsafe owner or permissions');
            }
        }
        $this->ready = true;
    }

    /** @return array{0:string,1:string} [shard path, hashed key] */
    private function locate(string $key): array
    {
        $h = hash('sha256', $key);
        $idx = hexdec(substr($h, 0, 4)) % $this->shards;
        return [$this->dir . DIRECTORY_SEPARATOR . 's' . sprintf('%02x', $idx) . '.json', substr($h, 8, 24)];
    }

    /**
     * @param callable(array<string,array{0:mixed,1:int}>&,int):mixed $fn
     *        receives the live map by reference and `now`; sets $this->dirty via return of [result,dirty]
     * @return mixed
     */
    private function txn(string $path, callable $fn)
    {
        $this->ensureDir();
        $fh = @fopen($path, 'c+');
        if ($fh === false) {
            throw new PowStoreException('cannot open shard');
        }
        try {
            if (!flock($fh, LOCK_EX)) {
                throw new PowStoreException('cannot lock shard');
            }
            $raw = stream_get_contents($fh);
            $map = ($raw !== false && $raw !== '') ? json_decode($raw, true) : [];
            if (!is_array($map)) {
                $map = [];          // corrupted shard: start clean rather than fail
            }
            $now = PowTime::now();
            $dirty = false;
            foreach ($map as $k => $e) {
                if (!is_array($e) || (int)($e[1] ?? 0) <= $now) {
                    unset($map[$k]);
                    $this->purged++;
                    $dirty = true;
                }
            }
            [$res, $changed] = $fn($map, $now);
            if ($changed || $dirty) {
                if (count($map) > $this->max) {
                    uasort($map, static fn($a, $b) => $a[1] <=> $b[1]);
                    $drop = count($map) - $this->max + intdiv($this->max, 10);
                    $map = array_slice($map, $drop, null, true);
                }
                ftruncate($fh, 0);
                rewind($fh);
                fwrite($fh, (string)json_encode($map));
                fflush($fh);
            }
            flock($fh, LOCK_UN);
            return $res;
        } finally {
            fclose($fh);
        }
    }

    public function get(string $key)
    {
        [$path, $hk] = $this->locate($key);
        return $this->txn($path, static function (array &$map, int $now) use ($hk) {
            return [isset($map[$hk]) ? $map[$hk][0] : null, false];
        });
    }

    public function set(string $key, $value, int $ttl): void
    {
        [$path, $hk] = $this->locate($key);
        $this->txn($path, static function (array &$map, int $now) use ($hk, $value, $ttl) {
            $map[$hk] = [$value, $now + max(1, $ttl)];
            return [null, true];
        });
    }

    public function add(string $key, $value, int $ttl): bool
    {
        [$path, $hk] = $this->locate($key);
        return (bool)$this->txn($path, static function (array &$map, int $now) use ($hk, $value, $ttl) {
            if (isset($map[$hk])) {
                return [false, false];
            }
            $map[$hk] = [$value, $now + max(1, $ttl)];
            return [true, true];
        });
    }

    public function incr(string $key, int $ttl, int $by = 1): int
    {
        [$path, $hk] = $this->locate($key);
        return (int)$this->txn($path, static function (array &$map, int $now) use ($hk, $ttl, $by) {
            if (isset($map[$hk])) {
                $map[$hk][0] = (int)$map[$hk][0] + $by;
            } else {
                $map[$hk] = [$by, $now + max(1, $ttl)];
            }
            return [$map[$hk][0], true];
        });
    }

    public function delete(string $key): void
    {
        [$path, $hk] = $this->locate($key);
        $this->txn($path, static function (array &$map, int $now) use ($hk) {
            $had = isset($map[$hk]);
            unset($map[$hk]);
            return [null, $had];
        });
    }

    public function gc(): int
    {
        $this->ensureDir();
        $this->purged = 0;
        foreach (glob($this->dir . DIRECTORY_SEPARATOR . 's*.json') ?: [] as $path) {
            $this->txn($path, static fn(array &$map, int $now) => [null, false]);
        }
        return $this->purged;
    }

    /** Total live entries (diagnostics/tests). */
    public function count(): int
    {
        $this->ensureDir();
        $n = 0;
        foreach (glob($this->dir . DIRECTORY_SEPARATOR . 's*.json') ?: [] as $path) {
            $n += (int)$this->txn($path, static fn(array &$map, int $now) => [count($map), false]);
        }
        return $n;
    }
}

final class PowStores
{
    private static ?PowStore $inst = null;

    public static function get(): PowStore
    {
        if (self::$inst !== null) {
            return self::$inst;
        }
        $kind = strtolower(PowConfig::get('AB_STORE', 'auto'));
        if (($kind === 'auto' || $kind === 'apcu') && PowApcuStore::available()) {
            return self::$inst = new PowApcuStore();
        }
        $dir = PowConfig::get('AB_STATE_DIR', rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'ab_pow_state_v3');
        return self::$inst = new PowFileStore(
            $dir,
            PowConfig::int('AB_STORE_SHARDS', 64, 1, 256),
            PowConfig::int('AB_STORE_MAX_PER_SHARD', 1024, 16, 100000)
        );
    }

    /** Inject a store (tests, WordPress). Pass null to reset. */
    public static function use(?PowStore $s): void
    {
        self::$inst = $s;
    }

    /** Opportunistic garbage collection (about 1 request in 500). */
    public static function maybeGc(): void
    {
        try {
            if (random_int(1, 500) === 1) {
                self::get()->gc();
            }
        } catch (Throwable $e) {
            // never break a request because of housekeeping
        }
    }
}
