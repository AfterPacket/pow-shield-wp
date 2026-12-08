<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/**
 * TLS client fingerprints (JA4, JA3 fallback) as a binding input.
 *
 * Where they come from (never from the client itself):
 *   1. a server-set variable passed to PHP:  AB_TLS_JA4 / AB_TLS_JA3
 *        nginx : fastcgi_param AB_TLS_JA4 $ab_ja4;        (nginx JA3/JA4 modules, or Cloudflare headers
 *                                                          that nginx only forwards when the TCP peer is Cloudflare)
 *        Apache: SetEnv / mod_ssl-fed module variable
 *   2. a request header written by a trusted front proxy, e.g. Cloudflare's "Add bot protection headers"
 *      managed transform:  cf-ja4  and  cf-ja3-hash  (AB_TLS_FP_HEADER_JA4 / AB_TLS_FP_HEADER_JA3).
 *      A header is honoured only if AB_FP_TRUST allows it:
 *        proxy-list (default)  only when the TCP peer is in AB_TRUSTED_PROXIES
 *        always                the operator guarantees that inbound copies are stripped upstream
 *                              (Apache `RequestHeader unset`, nginx `fastcgi_param HTTP_CF_JA4 ""`) and the
 *                              origin is only reachable through the proxy
 *        never                 headers are never used
 *      Headers that are present but NOT trusted are ignored AND removed from $_SERVER so the application
 *      cannot be fooled by them either.
 *
 * JA4 = <a>_<b>_<c>:  a = transport/version/SNI/counts/ALPN (e.g. t13d1516h2), b = hash of the sorted cipher
 * suites, c = hash of the sorted extensions + signature algorithms.  Only b and c are stable identity material;
 * `a` changes with the transport (h2 over TCP -> h3 over QUIC), and over QUIC `c` changes too (QUIC adds
 * extensions), so: b must always match, c is compared only when the transport letter is unchanged.
 * JA3 is an MD5 over the extension *order*, which modern Chrome randomises per connection, so a JA3 mismatch is
 * only "soft" (logged, stricter limits) unless AB_TLS_JA3_ENFORCE=1.
 */
final class PowTls
{
    public const JA4_RE = '/^[tqd][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}$/D';
    public const JA3_RE = '/^[0-9a-f]{32}$/D';

    /** @return array{kind:string,a:string,b:string,c:string}|null */
    public static function parseJa4(string $v): ?array
    {
        $v = strtolower(trim($v));
        if (!preg_match(self::JA4_RE, $v)) {
            return null;
        }
        [$a, $b, $c] = explode('_', $v);
        return ['kind' => 'ja4', 'a' => $a, 'b' => $b, 'c' => $c];
    }

    /** @return array{kind:string,h:string}|null */
    public static function parseJa3(string $v): ?array
    {
        $v = strtolower(trim($v));
        return preg_match(self::JA3_RE, $v) ? ['kind' => 'ja3', 'h' => $v] : null;
    }

    /**
     * @param array<string,mixed>  $server  $_SERVER shaped
     * @param array<string,string> $headers lower-case header map
     * @return array{0:?array,1:bool,2:list<string>} [fingerprint, untrustedHeaderSeen, server keys to strip]
     */
    public static function resolve(array $server, array $headers, string $peer): array
    {
        $mode = PowConfig::mode('AB_TLS_BIND', 'monitor');
        $h4 = strtolower(PowConfig::get('AB_TLS_FP_HEADER_JA4', 'CF-JA4'));
        $h3 = strtolower(PowConfig::get('AB_TLS_FP_HEADER_JA3', 'CF-JA3-Hash'));
        $trust = strtolower(PowConfig::get('AB_FP_TRUST', 'proxy-list'));
        $trusted = $trust === 'always' || ($trust === 'proxy-list' && PowNet::isTrusted($peer));

        $strip = [];
        $untrusted = false;
        foreach ([$h4, $h3] as $h) {
            if ($h !== '' && isset($headers[$h]) && $headers[$h] !== '') {
                if (!$trusted) {
                    $untrusted = true;
                    $strip[] = 'HTTP_' . strtoupper(str_replace('-', '_', $h));
                }
            }
        }
        if ($mode === 'off') {
            return [null, $untrusted, $strip];
        }

        $fp = null;
        // 1. server-set variables (cannot be supplied by a client)
        $env4 = (string)($server[PowConfig::get('AB_TLS_FP_ENV_JA4', 'AB_TLS_JA4')] ?? '');
        $env3 = (string)($server[PowConfig::get('AB_TLS_FP_ENV_JA3', 'AB_TLS_JA3')] ?? '');
        if ($env4 === '') {
            $e = getenv(PowConfig::get('AB_TLS_FP_ENV_JA4', 'AB_TLS_JA4'));
            $env4 = is_string($e) ? $e : '';
        }
        if ($env4 !== '') {
            $fp = self::parseJa4($env4);
        }
        if ($fp === null && $env3 !== '') {
            $fp = self::parseJa3($env3);
        }
        // 2. headers from a trusted proxy
        if ($fp === null && $trusted) {
            if ($h4 !== '' && isset($headers[$h4])) {
                $fp = self::parseJa4($headers[$h4]);
            }
            if ($fp === null && $h3 !== '' && isset($headers[$h3])) {
                $fp = self::parseJa3($headers[$h3]);
            }
        }
        return [$fp, $untrusted, $strip];
    }
}
