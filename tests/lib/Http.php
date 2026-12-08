<?php
declare(strict_types=1);

require_once __DIR__ . '/Loopback.php';

/**
 * Tiny raw-socket HTTP/1.1 client.  Raw on purpose: PHP's stream wrapper would
 * normalise some of the hostile request targets we need to send verbatim
 * (`//wp-json`, `%2e%2e`, ...).  Never follows redirects.  Loopback only.
 */
final class Http
{
    /**
     * @param array<string,string> $headers
     * @return array{status:int,headers:array<string,list<string>>,body:string,ms:float}
     */
    public static function request(string $host, int $port, string $method, string $target, array $headers = [], string $body = ''): array
    {
        // Only idempotent requests are retried, and only when the connection produced no response at all
        // (never re-send a POST: the server may have processed it, e.g. consumed a single-use token).
        $tries = in_array($method, ['GET', 'HEAD'], true) ? 3 : 1;
        for ($i = 1;; $i++) {
            try {
                return self::once($host, $port, $method, $target, $headers, $body);
            } catch (RuntimeException $e) {
                if ($i >= $tries || strpos($e->getMessage(), 'REFUSED') === 0) {
                    throw $e;
                }
                usleep(200000);
            }
        }
    }

    /** @return array{status:int,headers:array<string,list<string>>,body:string,ms:float} */
    private static function once(string $host, int $port, string $method, string $target, array $headers, string $body): array
    {
        $ip = Loopback::assert($host);
        $t0 = microtime(true);
        $fp = @stream_socket_client("tcp://$ip:$port", $en, $es, 10);
        if (!$fp) {
            throw new RuntimeException("connect failed: $es");
        }
        stream_set_timeout($fp, 60);
        $h = ['Host' => "$host:$port", 'Connection' => 'close', 'User-Agent' => 'pow-shield-test/1.0'];
        foreach ($headers as $k => $v) {
            if ($v === '') {
                unset($h[$k]);
            } else {
                $h[$k] = $v;
            }
        }
        if ($body !== '') {
            $h['Content-Length'] = (string)strlen($body);
        }
        $req = "$method $target HTTP/1.1\r\n";
        foreach ($h as $k => $v) {
            $req .= "$k: $v\r\n";
        }
        fwrite($fp, $req . "\r\n" . $body);
        $raw = '';
        while (!feof($fp)) {
            $c = fread($fp, 65536);
            if ($c === false || $c === '') {
                if (stream_get_meta_data($fp)['timed_out']) {
                    break;
                }
                continue;
            }
            $raw .= $c;
        }
        fclose($fp);
        $pos = strpos($raw, "\r\n\r\n");
        if ($pos === false) {
            throw new RuntimeException('malformed response');
        }
        $head = substr($raw, 0, $pos);
        $b = substr($raw, $pos + 4);
        $lines = explode("\r\n", $head);
        preg_match('#^HTTP/\d\.\d (\d{3})#', (string)array_shift($lines), $m);
        $hdrs = [];
        foreach ($lines as $l) {
            $p = strpos($l, ':');
            if ($p !== false) {
                $hdrs[strtolower(trim(substr($l, 0, $p)))][] = trim(substr($l, $p + 1));
            }
        }
        if (isset($hdrs['transfer-encoding']) && stripos($hdrs['transfer-encoding'][0], 'chunked') !== false) {
            $b = self::dechunk($b);
        }
        return ['status' => (int)($m[1] ?? 0), 'headers' => $hdrs, 'body' => $b, 'ms' => (microtime(true) - $t0) * 1000];
    }

    private static function dechunk(string $b): string
    {
        $out = '';
        while ($b !== '') {
            $p = strpos($b, "\r\n");
            if ($p === false) {
                break;
            }
            $len = hexdec(trim(substr($b, 0, $p)));
            if ($len === 0) {
                break;
            }
            $out .= substr($b, $p + 2, (int)$len);
            $b = substr($b, $p + 2 + (int)$len + 2);
        }
        return $out;
    }
}

/** One simulated client: its own cookie jar, IP (via trusted CF-Connecting-IP), UA and optional TLS fingerprint. */
final class Ready
{
    /** Wait until a real HTTP response (any status) comes back - a TCP accept alone is not enough. */
    public static function http(int $port, string $path = '/__ab/solver.js', int $tries = 60, int $wantStatus = 0): bool
    {
        for ($i = 0; $i < $tries; $i++) {
            try {
                $r = Http::request('127.0.0.1', $port, 'GET', $path, ['Accept' => '*/*']);
                if ($r['status'] > 0 && ($wantStatus === 0 || $r['status'] === $wantStatus)) {
                    return true;
                }
            } catch (Throwable $e) {
                // not ready yet
            }
            usleep(150000);
        }
        return false;
    }
}

final class Client
{
    public string $host = '127.0.0.1';
    public int $port;
    /** @var array<string,string> */
    public array $jar = [];
    public string $ip;
    public string $ua;
    public ?string $ja4 = null;
    public ?string $ja3 = null;
    public string $accept = 'text/html,application/xhtml+xml';
    /** where the challenge page posts its solution (WordPress: admin-ajax) */
    public string $verifyPath = '/wp-admin/admin-ajax.php?action=pow_shield_verify';
    /** @var array<string,string> */
    public array $extra = [];

    public function __construct(int $port, string $ip = '198.51.100.7', string $ua = 'Mozilla/5.0 (X11; Linux x86_64) pow-shield-test Firefox/128.0')
    {
        $this->port = $port;
        $this->ip = $ip;
        $this->ua = $ua;
    }

    /** @return array{status:int,headers:array<string,list<string>>,body:string,ms:float} */
    public function req(string $method, string $target, array $post = [], array $headers = []): array
    {
        $h = ['User-Agent' => $this->ua, 'Accept' => $this->accept, 'CF-Connecting-IP' => $this->ip];
        if ($this->ua === '') {
            $h['User-Agent'] = '';
        }
        if ($this->ja4 !== null) {
            $h['CF-JA4'] = $this->ja4;
        }
        if ($this->ja3 !== null) {
            $h['CF-JA3-Hash'] = $this->ja3;
        }
        if ($this->jar) {
            $c = [];
            foreach ($this->jar as $k => $v) {
                $c[] = "$k=$v";
            }
            $h['Cookie'] = implode('; ', $c);
        }
        $body = '';
        if ($post) {
            $body = http_build_query($post);
            $h['Content-Type'] = 'application/x-www-form-urlencoded';
        }
        $res = Http::request($this->host, $this->port, $method, $target, array_merge($h, $this->extra, $headers), $body);
        foreach ($res['headers']['set-cookie'] ?? [] as $sc) {
            if (preg_match('/^([^=;\s]+)=([^;]*)/', $sc, $m)) {
                if ($m[2] === '' || stripos($sc, 'expires=Thu, 01 Jan 1970') !== false) {
                    unset($this->jar[$m[1]]);
                } else {
                    $this->jar[$m[1]] = $m[2];
                }
            }
        }
        return $res;
    }

    public function get(string $target, array $headers = []): array
    {
        return $this->req('GET', $target, [], $headers);
    }

    public function post(string $target, array $post, array $headers = []): array
    {
        return $this->req('POST', $target, $post, $headers);
    }

    /** Extracts the challenge (token, bits) from a rendered challenge page. */
    public static function parseChallenge(string $html): ?array
    {
        if (!preg_match('/const TOKEN\s*=\s*"([^"]+)"/', $html, $t) || !preg_match('/const BITS\s*=\s*(\d+)/', $html, $b)) {
            return null;
        }
        return ['token' => stripcslashes($t[1]), 'bits' => (int)$b[1]];
    }

    /** Solve + submit a challenge page; returns the verify response. Cookie lands in the jar. */
    public function solve(string $html, string $next = '/'): array
    {
        $c = self::parseChallenge($html);
        if ($c === null) {
            throw new RuntimeException('no challenge in page');
        }
        $counter = Solver::solve($c['token'], $c['bits']);
        return $this->post($this->verifyPath, ['token' => $c['token'], 'counter' => (string)$counter, 'next' => $next], ['Accept' => 'application/json']);
    }

    /** Full human flow: GET -> challenge -> solve -> verify. Returns the verify response. */
    public function passGate(string $target = '/'): array
    {
        $res = $this->get($target);
        if ($res['status'] !== 200 || self::parseChallenge($res['body']) === null) {
            throw new RuntimeException('expected a challenge page, got ' . $res['status']);
        }
        return $this->solve($res['body'], $target);
    }
}

final class Solver
{
    /** Reference PHP solver (the server uses the same rule). */
    public static function solve(string $token, int $bits, int $start = 1): int
    {
        $c = $start;
        $full = intdiv($bits, 8);
        $rem = $bits % 8;
        $mask = (0xFF << (8 - $rem)) & 0xFF;
        for (;; $c++) {
            $d = hash('sha256', $token . '.' . $c, true);
            $ok = true;
            for ($i = 0; $i < $full; $i++) {
                if ($d[$i] !== "\0") {
                    $ok = false;
                    break;
                }
            }
            if ($ok && ($rem === 0 || (ord($d[$full]) & $mask) === 0)) {
                return $c;
            }
        }
    }
}
