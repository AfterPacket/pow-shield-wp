<?php
declare(strict_types=1);

/**
 * Safety guard: the test harness may ONLY talk to this machine.
 * Every connection goes through Loopback::assert(); anything that does not
 * resolve to 127.0.0.0/8 or ::1 is refused (including redirects, which the
 * HTTP client never follows).
 */
final class Loopback
{
    public static function isLoopbackIp(string $ip): bool
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return false;
        }
        if (strlen($bin) === 4) {
            return ord($bin[0]) === 127;
        }
        return $bin === inet_pton('::1')
            || (substr($bin, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff" && ord($bin[12]) === 127);
    }

    /** @throws RuntimeException when $host is not loopback */
    public static function assert(string $host): string
    {
        $h = trim($host, '[]');
        if (filter_var($h, FILTER_VALIDATE_IP)) {
            $ips = [$h];
        } else {
            if (strtolower($h) !== 'localhost') {
                throw new RuntimeException("REFUSED: '$host' is not a loopback target");
            }
            $ips = ['127.0.0.1'];
        }
        foreach ($ips as $ip) {
            if (!self::isLoopbackIp($ip)) {
                throw new RuntimeException("REFUSED: '$host' ($ip) is not a loopback target");
            }
        }
        return $ips[0];
    }
}
