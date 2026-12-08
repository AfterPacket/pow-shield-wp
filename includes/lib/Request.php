<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/** Immutable-ish snapshot of the bits of the request the gate cares about. */
final class PowRequest
{
    public string $peer = '0.0.0.0';   // TCP peer (or mod_remoteip / nginx realip restored address)
    public string $ip = '0.0.0.0';     // resolved client address
    public string $ua = '';
    public string $method = 'GET';
    public string $uri = '/';
    public ?string $path = '/';        // canonical path (PowPath::normalize), null = hostile
    public string $host = '';
    public bool $https = false;
    /** @var array<string,string> lower-case header map */
    public array $headers = [];
    /** @var array<string,mixed> */
    public array $cookies = [];
    /** @var array{kind:string,a?:string,b?:string,c?:string,h?:string}|null trusted TLS fingerprint, see PowTls */
    public ?array $fp = null;
    /** true when a fingerprint header arrived from a source we do not trust (ignored and stripped) */
    public bool $fpSpoofed = false;

    /**
     * @param array<string,mixed> $server $_SERVER shaped
     * @param array<string,mixed> $cookies
     */
    public static function fromServer(array $server, array $cookies): self
    {
        $r = new self();
        foreach ($server as $k => $v) {
            if (!is_string($v)) {
                continue;
            }
            if (strncmp($k, 'HTTP_', 5) === 0) {
                $r->headers[strtolower(str_replace('_', '-', substr($k, 5)))] = $v;
            } elseif ($k === 'CONTENT_TYPE') {
                $r->headers['content-type'] = $v;
            }
        }
        $r->peer = PowNet::normalizeIp((string)($server['REMOTE_ADDR'] ?? '')) ?? '0.0.0.0';
        $r->ip = PowNet::clientIp($r->peer, $r->headers);
        $r->ua = substr((string)($server['HTTP_USER_AGENT'] ?? ''), 0, 512);
        $r->method = strtoupper((string)($server['REQUEST_METHOD'] ?? 'GET'));
        $r->uri = (string)($server['REQUEST_URI'] ?? '/');
        $r->path = PowPath::normalize($r->uri);
        $r->host = (string)($server['HTTP_HOST'] ?? '');
        $https = (string)($server['HTTPS'] ?? '');
        $r->https = ($https !== '' && strtolower($https) !== 'off')
            || (PowNet::isTrusted($r->peer) && strtolower($r->headers['x-forwarded-proto'] ?? '') === 'https');
        $r->cookies = $cookies;
        [$r->fp, $r->fpSpoofed, $strip] = PowTls::resolve($server, $r->headers, $r->peer);
        foreach ($strip as $k) {
            unset($r->headers[strtolower(str_replace('_', '-', substr($k, 5)))]);
        }
        $r->stripKeys = $strip;
        return $r;
    }

    /** @var list<string> $_SERVER keys of untrusted fingerprint headers (removed from the superglobal by fromGlobals) */
    public array $stripKeys = [];

    public static function fromGlobals(): self
    {
        $r = self::fromServer($_SERVER, $_COOKIE);
        foreach ($r->stripKeys as $k) {
            unset($_SERVER[$k]);          // the application must not see a forged fingerprint header either
        }
        return $r;
    }

    public function header(string $name): string
    {
        return $this->headers[strtolower($name)] ?? '';
    }

    public function cookie(string $name): string
    {
        $v = $this->cookies[$name] ?? '';
        return is_string($v) ? $v : '';
    }

    /** A top-level browser navigation (the only thing that may be answered with an HTML challenge page). */
    public function isNavigation(): bool
    {
        if ($this->method !== 'GET' && $this->method !== 'HEAD') {
            return false;
        }
        $accept = strtolower($this->header('accept'));
        return strpos($accept, 'text/html') !== false || strtolower($this->header('sec-fetch-mode')) === 'navigate';
    }

    /** Raw path and query as sent, used only to build the post-solve redirect target. */
    public function targetParts(): array
    {
        $cut = strcspn($this->uri, '?');
        return [substr($this->uri, 0, $cut), (string)substr($this->uri, $cut + 1)];
    }
}
