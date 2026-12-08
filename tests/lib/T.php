<?php
declare(strict_types=1);

/** Minimal dependency-free test framework (dev-only; PHPUnit is not required). */
final class TestFailure extends RuntimeException
{
}

final class TestSkip extends RuntimeException
{
}

final class T
{
    /** @var list<array{0:string,1:string,2:callable}> */
    private static array $tests = [];
    private static string $suite = '';
    public static int $pass = 0;
    public static int $fail = 0;
    public static int $skip = 0;
    /** @var list<string> */
    public static array $failures = [];
    /** @var array<string,string> */
    public static array $report = [];
    public static string $secret = '';

    public static function suite(string $name): void
    {
        self::$suite = $name;
    }

    public static function test(string $name, callable $fn): void
    {
        self::$tests[] = [self::$suite, $name, $fn];
    }

    /** @param mixed $cond */
    public static function ok($cond, string $msg = 'expected truthy'): void
    {
        if (!$cond) {
            throw new TestFailure($msg);
        }
    }

    /** @param mixed $expected @param mixed $actual */
    public static function eq($expected, $actual, string $msg = ''): void
    {
        if ($expected !== $actual) {
            throw new TestFailure(($msg !== '' ? $msg . ': ' : '') . 'expected ' . var_export($expected, true) . ' got ' . var_export($actual, true));
        }
    }

    public static function contains(string $needle, string $hay, string $msg = ''): void
    {
        if (strpos($hay, $needle) === false) {
            throw new TestFailure(($msg !== '' ? $msg . ': ' : '') . 'missing ' . var_export($needle, true) . ' in ' . var_export(substr($hay, 0, 200), true));
        }
    }

    public static function notContains(string $needle, string $hay, string $msg = ''): void
    {
        if (strpos($hay, $needle) !== false) {
            throw new TestFailure(($msg !== '' ? $msg . ': ' : '') . 'unexpected ' . var_export($needle, true));
        }
    }

    public static function throws(callable $fn, string $class = Throwable::class, string $msg = ''): void
    {
        try {
            $fn();
        } catch (Throwable $e) {
            if ($e instanceof $class) {
                return;
            }
            throw new TestFailure(($msg !== '' ? $msg . ': ' : '') . 'wrong exception ' . get_class($e) . ': ' . $e->getMessage());
        }
        throw new TestFailure(($msg !== '' ? $msg . ': ' : '') . 'expected ' . $class . ' to be thrown');
    }

    public static function skip(string $why): void
    {
        throw new TestSkip($why);
    }

    /** Fresh library state before every test. */
    public static function reset(array $cfg = []): void
    {
        PowConfig::resolver(null);
        PowVersion::clearProduct();
        PowConfig::override(array_merge(['AB_POW_SECRET' => self::$secret, 'AB_LOG_LEVEL' => 'off'], $cfg));
        PowStores::use(new PowMemoryStore());
        PowTime::set(null);
        PowKeys::resetCache();
    }

    public static function run(?string $filter): int
    {
        $t0 = microtime(true);
        foreach (self::$tests as [$suite, $name, $fn]) {
            $id = $suite . ' :: ' . $name;
            if ($filter !== null && stripos($id, $filter) === false) {
                continue;
            }
            self::reset();
            $s = microtime(true);
            try {
                $fn();
                self::$pass++;
                printf("  PASS  %s (%.0f ms)\n", $id, (microtime(true) - $s) * 1000);
            } catch (TestSkip $e) {
                self::$skip++;
                printf("  SKIP  %s - %s\n", $id, $e->getMessage());
            } catch (Throwable $e) {
                self::$fail++;
                self::$failures[] = $id . ': ' . $e->getMessage();
                printf("  FAIL  %s\n        %s (%s:%d)\n", $id, $e->getMessage(), basename($e->getFile()), $e->getLine());
            }
        }
        printf("\n%d passed, %d failed, %d skipped in %.1fs\n", self::$pass, self::$fail, self::$skip, microtime(true) - $t0);
        foreach (self::$report as $k => $v) {
            echo "\n--- $k ---\n$v\n";
        }
        return self::$fail === 0 ? 0 : 1;
    }
}
