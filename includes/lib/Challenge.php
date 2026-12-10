<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/**
 * Challenge issuance + the interstitial page.
 *
 * Used both by the gate (in-process, URL stays clean) and by /__ab/pow.php
 * (direct hit / legacy Apache or nginx internal redirect).
 */
final class PowChallenge
{
    public static function base(): string
    {
        $b = '/' . trim(PowConfig::get('AB_BASE_PATH', '/__ab'), '/');
        return preg_match('#^/[A-Za-z0-9._/-]{1,64}$#D', $b) ? $b : '/__ab';
    }

    /**
     * Same-origin relative redirect targets only.
     *  - no "//host" and (!) no "/\host": browsers treat "\" like "/", so "/\evil.com"
     *    would be a cross-origin redirect (open redirect in the old safe_rel_url)
     *  - no control characters, never back into the endpoint directory
     */
    public static function safeRel(string $u): string
    {
        $u = trim($u);
        if ($u === '' || $u[0] !== '/' || strncmp($u, '//', 2) === 0) {
            return '/';
        }
        if (strpbrk($u, "\\") !== false || preg_match('/[\x00-\x1F\x7F]/', $u)) {
            return '/';
        }
        $c = PowPath::normalize($u);
        if ($c === null || PowPath::under($c, strtolower(self::base()))) {
            return '/';
        }
        return $u;
    }

    /** @return array{next:string,qs:string,minTier:int,pcid:?string,pt:int,why:string} */
    public static function context(PowRequest $r, string $why = '', int $minTier = 0, string $next = '/', string $qs = '', ?string $pcid = null, int $pt = 0): array
    {
        $ctx = ['next' => $next, 'qs' => $qs, 'minTier' => $minTier, 'pcid' => $pcid, 'pt' => $pt, 'why' => $why];
        // A revoked (denylisted) cookie must not buy its way back at a low tier just by
        // asking /__ab/pow.php directly.
        [$ok, $p] = PowToken::parse($r->cookie(PowPass::cookieName()), 'pass');
        if ($ok && is_array($p) && is_string($p['cid'] ?? null)) {
            if (PowRevoke::isRevoked($p['cid']) !== null) {
                $ctx['minTier'] = 3;
                $ctx['why'] = 'revoked';
                $ctx['pcid'] = null;            // a revoked id is never inherited
            }
        }
        return $ctx;
    }

    /**
     * The two pictures of the challenge page, hot-linked by default so a fresh install needs no local files:
     *   meme   the repository's own asset on GitHub (assets/img/clank.jpg on `main`)
     *   footer the author's live GIF (https://lassiter.eu/assets/img/5465.gif).  Cloudflare Hotlink Protection on that zone answers a FOREIGN Referer with
     *          error 1011 and lets Referer-less requests through (verified): the page sends no Referer (Referrer-Policy: no-referrer + referrerpolicy on the
     *          <img>), so keep both.
     * Both are fetched by the visitor's browser WITHOUT a Referer (Referrer-Policy: no-referrer), but GitHub / the author's server do see the visitor's IP and
     * User-Agent.  Prefer your own copy?  AB_MEME_SRC=/assets/img/clank.jpg (same-origin path), AB_FOOTER_GIF=none (or a path).
     */
    public const DEFAULT_MEME = 'https://raw.githubusercontent.com/AfterPacket/pow-shield-php/main/assets/img/clank.jpg';
    public const DEFAULT_FOOTER = 'https://lassiter.eu/assets/img/5465.gif';

    /** A picture setting: `none` = hidden (''), a clean same-site path or https URL = itself, anything else (http://, //host, junk) = the default. */
    private static function imageSetting(string $name, string $default): string
    {
        $v = trim(PowConfig::get($name));
        if (strtolower($v) === 'none') {
            return '';
        }
        $u = $v !== '' ? self::cleanUrl($v) : null;
        return ($u === null || strncmp($u, 'http://', 7) === 0) ? $default : $u;     // an http:// picture on an https page is mixed content anyway
    }

    /** `https://host[:port]` of an absolute https URL (what the CSP img-src needs), null for a same-origin path. */
    private static function imageOrigin(string $u): ?string
    {
        return preg_match('#^(https://[A-Za-z0-9.-]+(?::\d{1,5})?)/#', $u, $m) === 1 ? $m[1] : null;
    }

    /** Accepts a same-site absolute path or an http(s) URL without control characters; null otherwise. */
    private static function cleanUrl(string $u): ?string
    {
        $u = trim($u);
        if ($u === '' || preg_match('/[\x00-\x20\x7F\\\\"\'<>]/', $u)) {
            return null;
        }
        if ($u[0] === '/' && strncmp($u, '//', 2) !== 0) {
            return $u;
        }
        return preg_match('#^https?://[A-Za-z0-9.-]+(:\d{1,5})?(/[^\s]*)?$#D', $u) === 1 ? $u : null;
    }

    public static function issueToken(PowRequest $r, int $bits, int $ttl, int $tier, ?string $pcid, int $pt): string
    {
        $claims = [
            'jti'  => PowUtil::id(16),          // 128-bit CSPRNG, consumed on first use
            'bits' => $bits,
            'ph'   => 'sha256',
            'uah'  => PowBind::uah($r),
            'ipb'  => PowBind::ipb($r->ip),     // token is bound to the network it was issued to
            'tier' => $tier,
        ];
        if ($pcid !== null) {
            $claims['pcid'] = $pcid;
            $claims['pt'] = $pt;
        }
        return PowToken::issue('chal', $claims, $ttl);
    }

    private static function isMobile(string $ua): bool
    {
        $ua = strtolower($ua);
        foreach (['mobile', 'android', 'iphone', 'ipad', 'ipod', 'iemobile', 'windows phone', 'opera mini', 'silk', 'kindle'] as $n) {
            if (strpos($ua, $n) !== false) {
                return true;
            }
        }
        return false;
    }

    private static function isPrivacy(string $ua): bool
    {
        return strpos(strtolower($ua), 'librewolf') !== false;
    }

    /**
     * Renders the page (headers + body).  Does not exit.
     *
     * @param array{next:string,qs:string,minTier:int,pcid:?string,pt:int,why:string} $ctx
     */
    public static function render(PowRequest $r, array $ctx): void
    {
        $cid = $ctx['pcid'];
        $risk = PowRisk::score($r, $cid);
        $tier = max(PowRisk::tierFromScore($risk['score']), min(3, max(0, $ctx['minTier'])));
        $bits = PowRisk::bitsForTier($tier);

        $isMobile = self::isMobile($r->ua);
        $isPrivacy = self::isPrivacy($r->ua);
        // The UA is attacker controlled, so the mobile / privacy discount only applies at the
        // normal tiers.  At tier >= 2 nobody gets a discount (finding F9).
        if ($tier <= 1) {
            if ($isMobile) {
                $bits = min($bits, PowConfig::int('AB_BITS_MOBILE', 18, 4, 24));
            }
            if ($isPrivacy) {
                $bits = min($bits, PowConfig::int('AB_BITS_PRIVACY', 16, 4, 24));
            }
            $bits = max($bits, PowConfig::int('AB_BITS_MIN', 14, 4, 24));
        }

        $ttl = PowConfig::int('AB_CHALLENGE_TTL', 120, 30, 600);
        if ($isMobile) {
            $ttl = max(180, $ttl);
        }
        if ($isPrivacy) {
            $ttl = max(300, $ttl);
        }

        $token = self::issueToken($r, $bits, $ttl, $tier, $ctx['pcid'], $ctx['pt']);
        PowLog::event('challenge', $ctx['why'] !== '' ? $ctx['why'] : 'issued', [
            'tier' => $tier, 'bits' => $bits, 'score' => $risk['score'],
        ], $r);

        $next = self::safeRel($ctx['next']);
        $qs = preg_replace('/[\x00-\x1F\x7F#]/', '', ltrim($ctx['qs'], '?')) ?? '';
        $target = $next . ($qs !== '' ? (strpos($next, '?') !== false ? '&' : '?') . $qs : '');
        $target = self::safeRel($target);

        $debug = false;
        if (PowConfig::get('AB_POW_DEBUG') === '1' && ($_GET['debug'] ?? '') === '1') {
            $allow = PowConfig::list('AB_POW_DEBUG_ALLOWLIST');
            $debug = $allow && in_array($r->ip, $allow, true);
        }

        [$headline, $subtext] = PowRisk::messageForTier($tier);
        $nonce = base64_encode(random_bytes(16));
        $base = self::base();
        // Where the page posts its solution and loads the worker from.  Defaults to the /__ab endpoints; embedders (the
        // WordPress plugin) point these at their own URLs with AB_VERIFY_URL / AB_SOLVER_URL.
        $verifyUrl = self::cleanUrl(PowConfig::get('AB_VERIFY_URL')) ?? $base . '/pow-verify.php';
        $solverUrl = self::cleanUrl(PowConfig::get('AB_SOLVER_URL')) ?? $base . '/solver.js';
        // extra origins allowed for images / fetch (e.g. wp-content on another host name): AB_CSP_ORIGINS="https://cdn.example.com https://www.example.com"
        $origins = '';
        foreach (PowConfig::list('AB_CSP_ORIGINS') as $o) {
            if (preg_match('#^https?://[A-Za-z0-9.-]+(:\d{1,5})?$#D', $o)) {
                $origins .= ' ' . $o;
            }
        }

        // The two pictures of the page.  Same-origin paths need nothing; an absolute https URL is allowed and its ORIGIN (only that) is added
        // to the CSP img-src.  `none` hides the picture.  Anything that is not a clean path / URL falls back to the default.
        $memeSrc = self::imageSetting('AB_MEME_SRC', self::DEFAULT_MEME);
        $footerGif = self::imageSetting('AB_FOOTER_GIF', self::DEFAULT_FOOTER);
        $imgOrigins = '';
        foreach (array_unique(array_filter([self::imageOrigin($memeSrc), self::imageOrigin($footerGif)])) as $o) {
            if (strpos($origins . ' ', ' ' . $o . ' ') === false) {
                $imgOrigins .= ' ' . $o;
            }
        }

        $status = PowConfig::int('AB_CHALLENGE_STATUS', 200, 200, 599);
        if (!headers_sent()) {
            PowUtil::status($status);
            header('Content-Type: text/html; charset=utf-8');
            // no-transform: CDNs (Cloudflare Rocket Loader / auto-minify) must not rewrite the page - it carries a nonce CSP
            header('Cache-Control: no-store, no-cache, no-transform, must-revalidate, max-age=0');
            header('Pragma: no-cache');
            header('Expires: 0');
            header('CDN-Cache-Control: no-store');                 // CDN edge caches (Cloudflare, Fastly, ...)
            header('Cloudflare-CDN-Cache-Control: no-store');
            header('Surrogate-Control: no-store');                 // generic CDN / Varnish
            header('Vary: Cookie');                                // the response depends on the pass cookie
            header('X-Content-Type-Options: nosniff');
            header('X-Frame-Options: DENY');
            header('X-Robots-Tag: noindex, nofollow, noarchive');
            header('Referrer-Policy: no-referrer');
            header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
            header(
                "Content-Security-Policy: default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; "
                . "img-src 'self' data:$origins$imgOrigins; style-src 'nonce-$nonce'; script-src 'nonce-$nonce'; worker-src 'self'; connect-src 'self'$origins"
            );
        }

        $vars = [
            'headline' => $headline, 'subtext' => $subtext, 'bits' => $bits, 'ttl' => $ttl,
            'isMobile' => $isMobile, 'isPrivacy' => $isPrivacy, 'token' => $token, 'target' => $target,
            'debug' => $debug, 'nonce' => $nonce, 'base' => $base, 'verifyUrl' => $verifyUrl, 'solverUrl' => $solverUrl,
            'memeSrc' => $memeSrc,
            'footerGif' => $footerGif,
            'css' => (string)@file_get_contents(__DIR__ . '/challenge.css.txt'),
            'showVersion' => PowVersion::visible(),
            'versionLabel' => PowVersion::label(),
        ];
        if ($r->method === 'HEAD') {
            return;
        }
        (static function (array $v): void {
            extract($v, EXTR_SKIP);
            require __DIR__ . '/challenge.tpl.php';
        })($vars);
    }
}
