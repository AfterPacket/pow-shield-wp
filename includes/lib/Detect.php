<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/**
 * Behavioural detection (Item 4).  Every signal has a mode: off | monitor (default) | enforce.
 *
 *   monitor  the signal is evaluated and logged ("what would have happened"), it never changes a response
 *   enforce  its points count towards the revocation threshold
 *
 * A pass cookie whose ENFORCED points reach AB_REVOKE_SCORE (default 80) is revoked server-side and forced to the hardest
 * tier (or blocked, AB_REVOKE_ACTION=block) for AB_REVOKE_TTL.  Points of monitor-mode signals are summed separately so the
 * log can say "would have revoked".  No fingerprinting, no third parties; identity is the random pass-cookie id.
 */
final class PowDetect
{
    public static function window(): int
    {
        return PowConfig::int('AB_DETECT_WINDOW', 1800, 60, 86400);
    }

    public static function threshold(): int
    {
        return PowConfig::int('AB_REVOKE_SCORE', 80, 10, 100);
    }

    /* ----------------------------------------------------------------------------------- User-Agent */

    /** @return array{class:string,pts:int} class: browser | empty | tool:<name> | headless:<name> */
    public static function uaClass(string $ua): array
    {
        $u = strtolower(trim($ua));
        if ($u === '') {
            return ['class' => 'empty', 'pts' => PowConfig::int('AB_UA_EMPTY_POINTS', 40, 0, 100)];
        }
        $tools = PowConfig::list('AB_UA_TOOLS', 'python-requests,python-urllib,python-httpx,aiohttp,go-http-client,libwww-perl,lwp-,curl/,wget/,nuclei,sqlmap,ffuf,gobuster,dirbuster,dirb/,nikto,wpscan,masscan,zgrab,feroxbuster,scrapy,apache-httpclient,node-fetch,axios/,undici,libcurl,httpie,postmanruntime,hydra');
        foreach ($tools as $t) {
            if ($t !== '' && strpos($u, strtolower($t)) !== false) {
                return ['class' => 'tool:' . $t, 'pts' => PowConfig::int('AB_UA_TOOL_POINTS', 30, 0, 100)];
            }
        }
        foreach (PowConfig::list('AB_UA_HEADLESS', 'headlesschrome,phantomjs,puppeteer,playwright') as $h) {
            if ($h !== '' && strpos($u, strtolower($h)) !== false) {
                return ['class' => 'headless:' . $h, 'pts' => PowConfig::int('AB_UA_HEADLESS_POINTS', 20, 0, 100)];
            }
        }
        return ['class' => 'browser', 'pts' => 0];
    }

    public static function uaMode(): string
    {
        return PowConfig::mode('AB_UA_MODE', 'monitor');
    }

    /**
     * Risk points from the User-Agent for the tier/difficulty of a NEW challenge (enforce mode only).
     * A tool UA is scored, not blocked; only an EMPTY UA is refused (see PowGate), and only in enforce mode.
     */
    public static function uaPoints(PowRequest $r): int
    {
        if (self::uaMode() !== 'enforce') {
            return 0;
        }
        $c = self::uaClass($r->ua);
        return $c['class'] === 'browser' ? 0 : $c['pts'];
    }

    /* ----------------------------------------------------------------------------------- per-cookie signals */

    /**
     * Evaluate the signals for one request of a verified pass.
     *
     * @return array{enforced:int,all:int,enf:list<string>,names:list<string>}
     */
    public static function assess(PowRequest $r, string $cid): array
    {
        $acc = ['enforced' => 0, 'all' => 0, 'enf' => [], 'names' => []];
        $win = self::window();
        $navigation = $r->isNavigation() && $r->method === 'GET';

        // velocity: too many gated requests in a short burst
        $vm = PowConfig::mode('AB_VELOCITY_MODE', 'monitor');
        if ($vm !== 'off') {
            $n = PowState::bump('vel', $cid, PowConfig::int('AB_VELOCITY_WINDOW', 10, 2, 300));
            if ($n > PowConfig::int('AB_VELOCITY_MAX', 30, 3, 100000)) {
                self::fire($acc, 'velocity', PowConfig::int('AB_VELOCITY_POINTS', 25, 0, 100), $vm, $cid, $r);
            }
        }

        // asset-ratio beacon: many HTML loads, (almost) no beacon loads
        $bm = PowBeacon::mode();
        if ($bm !== 'off') {
            $loads = $navigation ? PowState::bump('loads', $cid, $win) : PowState::count('loads', $cid);
            $beacons = PowState::count('beacons', $cid);
            $min = PowConfig::int('AB_BEACON_MIN_LOADS', 8, 2, 1000);
            if ($loads >= $min && $beacons === 0) {
                self::fire($acc, 'beacon-missing', PowConfig::int('AB_BEACON_POINTS', 30, 0, 100), $bm, $cid, $r);
            } elseif ($loads >= 4 * $min && $beacons * 5 < $loads) {
                self::fire($acc, 'beacon-low', PowConfig::int('AB_BEACON_LOW_POINTS', 15, 0, 100), $bm, $cid, $r);
            }
        }

        // 404 ratio (recorded by the shutdown hook / WP is_404): a client that mostly asks for things that do not exist
        $rm = PowConfig::mode('AB_RATIO404_MODE', 'monitor');
        if ($rm !== 'off') {
            $tot = PowState::count('tot', $cid);
            $n404 = PowState::count('n404', $cid);
            if ($tot >= PowConfig::int('AB_RATIO404_MIN', 15, 5, 10000) && $n404 * 100 >= $tot * PowConfig::int('AB_RATIO404_PCT', 50, 10, 100)) {
                self::fire($acc, 'ratio404', PowConfig::int('AB_RATIO404_POINTS', 35, 0, 100), $rm, $cid, $r);
            }
        }

        // default-tool / headless User-Agents (constant per cookie: the UA is bound into it)
        $um = self::uaMode();
        if ($um !== 'off') {
            $c = self::uaClass($r->ua);
            if ($c['class'] !== 'browser' && $c['class'] !== 'empty') {
                self::fire($acc, str_starts_with($c['class'], 'tool:') ? 'ua-tool' : 'ua-headless', $c['pts'], $um, $cid, $r);
            }
        }
        return $acc;
    }

    /** @param array{enforced:int,all:int,enf:list<string>,names:list<string>} $acc */
    private static function fire(array &$acc, string $sig, int $pts, string $mode, string $cid, PowRequest $r): void
    {
        $acc['all'] += $pts;
        $acc['names'][] = $sig;
        if ($mode === 'enforce') {
            $acc['enforced'] += $pts;
            $acc['enf'][] = $sig;
        }
        // one log line per (cookie, signal, window): the log stays readable under a flood
        try {
            if (PowState::once('sig', $cid . '|' . $sig . '|' . $mode, self::window())) {
                PowLog::event($mode === 'enforce' ? 'signal' : 'monitor', $sig, ['cid' => $cid, 'pts' => $pts, 'mode' => $mode], $r);
            }
        } catch (PowStoreException $e) {
            // logging only
        }
    }

    /** Count the final status of a gated response (called from the shutdown hook). */
    public static function recordResponse(string $cid, int $status): void
    {
        $win = self::window();
        PowState::bump('tot', $cid, $win);
        if ($status === 404) {
            PowState::bump('n404', $cid, $win);
        }
    }
}

/* ===================================================================================================
 * Honeypots: paths that do not exist on a real site, a robots.txt decoy and a hidden link.
 * =================================================================================================*/
final class PowHoneypot
{
    /** a hit is registered once per request even if both the gate and honeypot.php see it */
    private static bool $handled = false;

    public static function mode(): string
    {
        return PowConfig::mode('AB_HONEYPOT_MODE', 'monitor');
    }

    /** @return list<string> decoy paths as configured (they must NOT exist on the site) */
    public static function rawPaths(): array
    {
        $out = [];
        foreach (PowConfig::list('AB_HONEYPOT_PATHS', '/.env,/.env.local,/.env.production,/.env.bak,/.git,/.aws,/.ssh,/backup.sql,/dump.sql,/internal-backup') as $p) {
            $c = PowPath::normalize($p);
            if ($p !== '' && $p[0] === '/' && $c !== null && $c !== '/') {
                $out[] = $p;
            }
        }
        return array_values(array_unique($out));
    }

    /** @return list<string> canonical (lower-cased, resolved) decoy path prefixes used for matching */
    public static function paths(): array
    {
        $out = [];
        foreach (self::rawPaths() as $p) {
            $out[] = (string)PowPath::normalize($p);
        }
        return array_values(array_unique($out));
    }

    /** True when the request path is one of the decoys AND no real file lives there. */
    public static function isDecoy(PowRequest $r): bool
    {
        if ($r->path === null || !PowPath::matchesAny($r->path, self::paths())) {
            return false;
        }
        $root = (string)($_SERVER['DOCUMENT_ROOT'] ?? '');
        if ($root !== '' && is_file(rtrim($root, '/\\') . $r->path)) {
            return false;               // a real file: never shadow it (and never treat visitors of it as attackers)
        }
        return true;
    }

    /** Test hook: forget that this request was already handled. */
    public static function resetRequest(): void
    {
        self::$handled = false;
    }

    public static function blockTtl(): int
    {
        return PowConfig::int('AB_HONEYPOT_BLOCK_TTL', 3600, 60, 7 * 86400);
    }

    /** IP blocked by an earlier honeypot hit (enforce mode only). */
    public static function blocked(PowRequest $r): bool
    {
        return self::mode() === 'enforce' && PowState::lookup('blk-ip', $r->ip) !== null;
    }

    /**
     * Register a hit.  monitor: log only.  enforce: revoke the pass cookie (if the request carries one), penalise the
     * network prefix and (default) block the address for AB_HONEYPOT_BLOCK_TTL.
     */
    public static function hit(PowRequest $r, string $how = 'path'): void
    {
        $mode = self::mode();
        if ($mode === 'off' || self::$handled) {
            return;
        }
        self::$handled = true;
        $cid = '';
        // an EXPIRED cookie still identifies the client (the signature proves it is ours)
        [$ok, $p] = PowToken::parse($r->cookie(PowPass::cookieName()), 'pass', null, true);
        if ($ok && is_array($p) && is_string($p['cid'] ?? null)) {
            $cid = $p['cid'];
        }
        PowLog::event('honeypot', 'hit', ['mode' => $mode, 'how' => $how, 'cid' => $cid], $r);
        if ($mode !== 'enforce') {
            return;
        }
        if ($cid !== '') {
            PowRevoke::revoke($cid, 'honeypot', $r);
        } else {
            PowRevoke::penalize($r);
        }
        if (PowConfig::bool('AB_HONEYPOT_BLOCK_IP', true)) {
            PowState::mark('blk-ip', $r->ip, self::blockTtl());
        }
    }

    /** Path of the hidden link target (a decoy that looks like a forgotten backup directory). */
    public static function linkPath(): string
    {
        $l = PowConfig::get('AB_HONEYPOT_LINK', '/internal-backup/');
        return ($l !== '' && $l[0] === '/' && strpos($l, '//') !== 0) ? $l : '/internal-backup/';
    }

    /**
     * Visually hidden link.  Humans never see it, keyboards never reach it (tabindex=-1), screen readers skip it
     * (aria-hidden), crawlers are told not to follow it (rel=nofollow + robots.txt Disallow) - only a client that
     * blindly harvests every href follows it.
     */
    public static function linkHtml(): string
    {
        $h = htmlspecialchars(self::linkPath(), ENT_QUOTES, 'UTF-8');
        return '<a href="' . $h . '" aria-hidden="true" tabindex="-1" rel="nofollow noindex" data-nosnippet '
            . 'style="position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden">&nbsp;</a>';
    }

    /** @return list<string> lines for robots.txt: well-behaved crawlers stay away, scrapers that read it for "juicy" paths do not */
    public static function robotsLines(): array
    {
        $out = ['User-agent: *'];
        foreach (self::rawPaths() as $p) {
            $out[] = 'Disallow: ' . $p;          // robots.txt rules are prefix matches: "/internal-backup" also covers "/internal-backup/x"
        }
        return $out;
    }

    /** Output-buffer callback that inserts the hidden link before </body> of HTML responses (AB_HONEYPOT_INJECT=1). */
    public static function inject(string $buffer): string
    {
        $isHtml = false;
        foreach (headers_list() as $h) {
            if (stripos($h, 'content-type:') === 0 && stripos($h, 'text/html') !== false) {
                $isHtml = true;
            }
        }
        if (!$isHtml && stripos($buffer, '<html') === false) {
            return $buffer;
        }
        $pos = strripos($buffer, '</body>');
        return $pos === false ? $buffer : substr($buffer, 0, $pos) . self::linkHtml() . substr($buffer, $pos);
    }
}

/* ===================================================================================================
 * Asset-ratio beacon: a tiny same-origin image the browser fetches by itself after a page load.
 * =================================================================================================*/
final class PowBeacon
{
    /** 1x1 transparent GIF */
    public const GIF = "GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff\x21\xf9\x04\x01\x00\x00\x00\x00\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00\x3b";

    public static function mode(): string
    {
        return PowConfig::mode('AB_BEACON_MODE', 'monitor');
    }

    /**
     * Signed token (typ=bcn).  It carries NO visitor data and is bucketed per hour, so it is byte-identical for every
     * visitor within the hour: CDN-cached pages and Cloudflare Early Hints can replay the header without harm.  The
     * identity that gets credited is the pass cookie the browser sends along with the image request.
     */
    public static function token(): string
    {
        $bucket = intdiv(PowTime::now(), 3600) * 3600;
        return PowToken::issue('bcn', ['b' => 1], 7200, null, $bucket);
    }

    /** URL of the beacon image.  AB_BEACON_URL may contain a {token} placeholder (WordPress: admin-ajax); default /__ab/beacon.php?t=. */
    public static function url(): string
    {
        $tpl = PowConfig::get('AB_BEACON_URL');
        if ($tpl !== '' && strpos($tpl, '{token}') !== false) {
            return str_replace('{token}', self::token(), $tpl);
        }
        return PowChallenge::base() . '/beacon.php?t=' . self::token();
    }

    /** Value for a `Link:` response header (preload an image: no layout, no render blocking). */
    public static function linkHeader(): string
    {
        return '<' . self::url() . '>; rel=preload; as=image';
    }

    /** Called by beacon.php.  @return bool true when a beacon load was credited to a pass cookie */
    public static function record(PowRequest $r, string $token): bool
    {
        [$ok] = PowToken::parse($token, 'bcn');
        if (!$ok) {
            return false;
        }
        [$okc, $p] = PowToken::parse($r->cookie(PowPass::cookieName()), 'pass');
        if (!$okc || !is_array($p) || !is_string($p['cid'] ?? null)) {
            return false;               // no verifiable cookie: nobody to credit (never trust a token for identity)
        }
        PowState::bump('beacons', $p['cid'], PowDetect::window());
        return true;
    }
}
