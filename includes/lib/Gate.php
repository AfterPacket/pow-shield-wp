<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/** Outcome of evaluating one request. */
final class PowVerdict
{
    public string $decision;           // allow | challenge | block | throttle | error
    public string $reason;
    public int $minTier = 0;
    public ?string $cid = null;
    public ?string $pcid = null;
    public int $pt = 0;
    public int $retryAfter = 0;
    public bool $strict = false;

    public function __construct(string $decision = 'allow', string $reason = '')
    {
        $this->decision = $decision;
        $this->reason = $reason;
    }
}

/**
 * The authoritative gate.
 *
 * Loaded with auto_prepend_file (Apache mod_php / php-fpm, nginx + php-fpm, ...)
 * it fully verifies the HMAC pass cookie on EVERY PHP-served request.  The web
 * server rule (Apache RewriteCond / nginx map) that only looks at the cookie
 * *shape* is just a cheap pre-filter for static files and for sparing PHP work.
 */
final class PowGate
{
    /** Endpoint files that must stay reachable without a pass (exact canonical match). */
    public static function endpoints(): array
    {
        $b = strtolower(PowChallenge::base());
        $out = [];
        foreach (['pow.php', 'pow-verify.php', 'beacon.php', 'action.php', 'honeypot.php', 'solver.js', 'action.js'] as $f) {
            $out[] = $b . '/' . $f;
        }
        return $out;
    }

    public static function decide(PowRequest $r): PowVerdict
    {
        $mode = PowConfig::mode('AB_GATE_MODE', 'enforce');
        if ($mode === 'off') {
            return new PowVerdict('allow', 'gate-off');
        }
        $v = self::evaluate($r);
        if ($v->decision !== 'allow') {
            PowLog::event('gate', $v->reason, ['dec' => $v->decision, 'mode' => $mode, 'cid' => $v->cid ?? ($v->pcid ?? ''), 'tier' => $v->minTier], $r);
            if ($mode === 'monitor' && !in_array($v->decision, ['error', 'decoy'], true)) {
                return new PowVerdict('allow', 'monitor:' . $v->reason);
            }
        }
        return $v;
    }

    private static function evaluate(PowRequest $r): PowVerdict
    {
        // 1. exclusions: exact endpoint files, then operator prefixes (path only, canonicalised)
        if ($r->path !== null && in_array($r->path, self::endpoints(), true)) {
            return new PowVerdict('allow', 'endpoint');
        }
        if (PowPath::isExcluded($r->uri, PowConfig::list('AB_EXCLUDE_PATHS'))) {
            return new PowVerdict('allow', 'excluded');
        }
        $methods = PowConfig::list('AB_GATE_METHODS', '*');
        if ($methods !== ['*'] && !in_array($r->method, array_map('strtoupper', $methods), true)) {
            return new PowVerdict('allow', 'method-not-gated');
        }

        // 2. never run with a missing / weak secret (fail closed)
        $err = PowKeys::readiness();
        if ($err !== null) {
            PowLog::event('config', 'bad-secret', ['err' => $err]);
            return new PowVerdict('error', 'bad-secret');
        }

        // 2b. behavioural front line (Item 4): honeypot IP block, decoy paths, empty User-Agent
        if (PowHoneypot::blocked($r)) {
            return new PowVerdict('block', 'ip-blocked');
        }
        if (PowHoneypot::mode() !== 'off' && PowHoneypot::isDecoy($r)) {
            PowHoneypot::hit($r, 'path');
            if (PowHoneypot::mode() === 'enforce') {
                return new PowVerdict('decoy', 'honeypot');
            }
        }
        $um = PowDetect::uaMode();
        if ($um !== 'off' && trim($r->ua) === '') {
            if ($um === 'enforce') {
                return new PowVerdict('block', 'empty-ua');          // the ONLY hard block among the UA signals
            }
            try {
                if (PowState::once('sigip', 'empty-ua|' . $r->ip, 600)) {
                    PowLog::event('monitor', 'empty-ua', [], $r);
                }
            } catch (PowStoreException $e) {
                // log only
            }
        }

        // 3. the cookie
        $raw = $r->cookie(PowPass::cookieName());
        if ($raw === '') {
            return self::challenge('no-cookie');
        }
        [$ok, $p, $perr] = PowToken::parse($raw, 'pass');
        if (!$ok || $p === null) {
            if (in_array($perr, ['sig', 'typ', 'alg'], true)) {
                PowRisk::noteFailure($r->ip);          // forged / mismatched cookie: counts against the sender
            }
            return self::challenge('cookie-' . (string)$perr);
        }
        $cid = (string)($p['cid'] ?? '');
        if (strlen($cid) < 22) {
            return self::challenge('cookie-nocid');
        }
        $tier = max(0, min(3, (int)($p['tr'] ?? 0)));

        if (!hash_equals((string)($p['uah'] ?? ''), PowBind::uah($r))) {
            $v = self::challenge('ua-mismatch', min(3, $tier + 1));
            $v->cid = $cid;
            return $v;
        }

        // 4. server-side revocation
        if (PowRevoke::isRevoked($cid) !== null) {
            if (PowConfig::get('AB_REVOKE_ACTION', 'tier3') === 'block') {
                $v = new PowVerdict('block', 'revoked');
            } else {
                $v = self::challenge('revoked', 3);
            }
            $v->cid = $cid;
            return $v;
        }

        // 5. identity binding.  A mismatch NEVER bans: it re-challenges at a higher tier, and the new pass
        //    inherits the cookie id (pcid) so cookie-jar sharing / replay from other hosts becomes visible
        //    (rebind counter -> revocation after AB_MAX_REBINDS).
        $why = null;
        $bind = PowConfig::mode('AB_BIND_IP', 'enforce');
        if ($bind !== 'off' && !PowBind::ipMatches((string)($p['ipb'] ?? ''), $r->ip)) {
            if ($bind === 'enforce') {
                $why = 'ipb-mismatch';
            } else {
                PowLog::event('monitor', 'ipb-mismatch', ['cid' => $cid], $r);
            }
        }
        $strict = false;
        $tlsMode = PowConfig::mode('AB_TLS_BIND', 'monitor');
        if ($tlsMode !== 'off') {
            $cmp = PowBind::tlsCompare($p, $r->fp);
            if ($cmp === 'mismatch') {
                if ($tlsMode === 'enforce') {
                    $why = $why ?? 'tls-mismatch';
                } else {
                    PowLog::event('monitor', 'tls-mismatch', ['cid' => $cid], $r);
                }
            } elseif ($cmp === 'soft') {
                PowLog::event('monitor', 'tls-ja3-soft', ['cid' => $cid], $r);
                $strict = $tlsMode === 'enforce';
            } elseif ($cmp === 'none') {
                // no fingerprint on one side: fall back to the IP-prefix binding plus stricter per-cookie
                // limits.  Never a hard failure.
                $strict = $tlsMode === 'enforce';
            }
        }
        if ($why !== null) {
            $rebinds = PowState::count('rebind', $cid);
            if ($rebinds >= PowConfig::int('AB_MAX_REBINDS', 4, 1, 100)) {
                PowRevoke::revoke($cid, 'rebind-flood', $r);
                $v = PowConfig::get('AB_REVOKE_ACTION', 'tier3') === 'block'
                    ? new PowVerdict('block', 'rebind-flood')
                    : self::challenge('rebind-flood', 3);
                $v->cid = $cid;
                return $v;
            }
            $v = self::challenge($why, min(3, $tier + 1 + $rebinds));
            $v->cid = $cid;
            $v->pcid = $cid;
            $v->pt = $tier;
            return $v;
        }

        // 6. per-cookie rate limit (stricter when no fingerprint is available in enforce mode)
        $rlMode = PowConfig::mode('AB_CID_RATE_MODE', 'enforce');
        if ($rlMode !== 'off') {
            $limit = PowConfig::int('AB_CID_RATE', 240, 5, 100000);
            if ($strict) {
                $limit = max(5, intdiv($limit * PowConfig::int('AB_STRICT_RATE_PCT', 50, 10, 100), 100));
            }
            $n = PowState::bump('rl', $cid, 60);
            if ($n > $limit) {
                if ($rlMode === 'enforce') {
                    $v = new PowVerdict('throttle', 'cid-rate');
                    $v->retryAfter = 30;
                    $v->cid = $cid;
                    $v->strict = $strict;
                    return $v;
                }
                PowLog::event('monitor', 'cid-rate', ['cid' => $cid, 'n' => $n], $r);
            }
        }

        // 7. behavioural signals folded into one score; crossing the threshold revokes the cookie id and forces tier 3
        //    (or a 403) for AB_REVOKE_TTL.  Monitor-mode signals are summed separately and only logged.
        $det = PowDetect::assess($r, $cid);
        $thr = PowDetect::threshold();
        if ($det['enforced'] >= $thr) {
            PowRevoke::revoke($cid, 'score:' . implode('+', $det['enf']), $r);
            $v = PowConfig::get('AB_REVOKE_ACTION', 'tier3') === 'block' ? new PowVerdict('block', 'score') : self::challenge('score', 3);
            $v->cid = $cid;
            return $v;
        }
        if ($det['all'] >= $thr) {
            try {
                if (PowState::once('sig', $cid . '|would-revoke', PowDetect::window())) {
                    PowLog::event('monitor', 'would-revoke', ['cid' => $cid, 'pts' => $det['all'], 'sigs' => implode('+', $det['names'])], $r);
                }
            } catch (PowStoreException $e) {
                // log only
            }
        }

        $v = new PowVerdict('allow', 'ok');
        $v->cid = $cid;
        $v->strict = $strict;
        return $v;
    }

    private static function challenge(string $reason, int $minTier = 0): PowVerdict
    {
        $v = new PowVerdict('challenge', $reason);
        $v->minTier = $minTier;
        return $v;
    }

    /**
     * Work to do once a request has been let through: the beacon header, the response-code recorder for the 404 ratio and the
     * optional hidden honeypot link.  Only for verified passes (`$v->cid`), never for endpoints / excluded paths.
     */
    public static function afterAllow(PowRequest $r, PowVerdict $v): void
    {
        if ($v->decision !== 'allow' || $v->cid === null) {
            return;
        }
        $nav = $r->isNavigation() && $r->method === 'GET';
        if ($nav && PowBeacon::mode() !== 'off' && !headers_sent()) {
            header('Link: ' . PowBeacon::linkHeader(), false);          // append, never replace the application's own Link headers
        }
        $cid = $v->cid;
        if (PowConfig::mode('AB_RATIO404_MODE', 'monitor') !== 'off') {
            register_shutdown_function(static function () use ($cid): void {
                try {
                    PowDetect::recordResponse($cid, (int)http_response_code());
                } catch (Throwable $e) {
                    // never break a response because of bookkeeping
                }
            });
        }
        if ($nav && PowHoneypot::mode() !== 'off' && PowConfig::bool('AB_HONEYPOT_INJECT', false)) {
            ob_start([PowHoneypot::class, 'inject']);
        }
    }

    /** Sends the response for non-allow verdicts and exits. */
    public static function respond(PowVerdict $v, PowRequest $r): void
    {
        switch ($v->decision) {
            case 'allow':
                return;
            case 'error':
                if (PowConfig::bool('AB_FAIL_OPEN', false)) {
                    return;             // explicit operator opt-in: never lock the site out on misconfiguration
                }
                PowUtil::status(503);
                header('Content-Type: text/plain; charset=utf-8');
                header('Cache-Control: no-store');
                header('Retry-After: 60');
                echo 'Service temporarily unavailable.';
                exit;
            case 'throttle':
                PowUtil::status(429);
                header('Content-Type: text/plain; charset=utf-8');
                header('Cache-Control: no-store');
                header('Retry-After: ' . max(1, $v->retryAfter));
                echo 'Too many requests.';
                exit;
            case 'decoy':
                PowUtil::status(PowConfig::int('AB_HONEYPOT_STATUS', 404, 200, 599));
                header('Content-Type: text/plain; charset=utf-8');
                header('Cache-Control: no-store');
                echo 'Not Found.';
                exit;
            case 'block':
                PowUtil::status(403);
                header('Content-Type: text/plain; charset=utf-8');
                header('Cache-Control: no-store');
                echo 'Forbidden.';
                exit;
            default: // challenge
                if ($r->isNavigation()) {
                    [$next, $qs] = $r->targetParts();
                    PowChallenge::render($r, PowChallenge::context($r, $v->reason, $v->minTier, $next, $qs, $v->pcid, $v->pt));
                    exit;
                }
                // fetch()/XHR/curl/scanners: no HTML page, just a machine readable refusal
                PowUtil::status(403);
                header('Content-Type: application/json; charset=utf-8');
                header('Cache-Control: no-store');
                header('X-AB-Challenge: required');
                echo PowUtil::json(['ok' => false, 'error' => 'pow-required']);
                exit;
        }
    }
}

/** Entry point called by __ab/gate.php. */
function pow_gate_run(): void
{
    try {
        $r = PowRequest::fromGlobals();
        $v = PowGate::decide($r);
        PowGate::respond($v, $r);
        PowGate::afterAllow($r, $v);
    } catch (Throwable $e) {
        error_log('pow-shield gate error: ' . get_class($e) . ': ' . $e->getMessage());
        if (!PowConfig::bool('AB_FAIL_OPEN', false)) {
            if (!headers_sent()) {
                PowUtil::status(503);
                header('Content-Type: text/plain; charset=utf-8');
            }
            echo 'Service temporarily unavailable.';
            exit;
        }
    }
}
