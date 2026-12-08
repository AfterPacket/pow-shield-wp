<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/**
 * Per-request proof-of-work for SENSITIVE ACTIONS (login, registration, password reset, search, comments, ...).
 *
 * The pass cookie proves "this client solved a PoW once".  An action PoW proves "this client pays for THIS request":
 *
 *   1. the form asks /__ab/action.php (or pow_action_challenge()) for a challenge:
 *        token  typ=act   { act, ipb, cid, uah, ah, jti (128-bit), bits, ph, exp <= 120 s }
 *      bound to the action, the client's network prefix, the pass-cookie id and (when known) the HMAC of the account name
 *   2. the browser solves it in a Web Worker (solver.js) and posts pow_token + pow_counter with the form
 *   3. pow_action_verify() checks signature/type/expiry/bindings, recomputes the CURRENT required difficulty,
 *      consumes the jti atomically (single use) and checks the work
 *
 * Difficulty is not a lock-out.  It rises with failures per network address, per HASHED account and globally per action
 * (capped at 24 bits).  Failed attempts are recorded with pow_action_record_failure() for existing and non-existing
 * accounts alike, so difficulty never reveals whether an account exists.  Accounts are only ever handled as
 * HMAC-SHA-256(HKDF sub-key "acct", lower(trim(name))); the plaintext is never stored or logged.
 * An optional soft lock-out (AB_ACTION_LOCKOUT=1) is opt-in.
 *
 * Modes (AB_ACTION_MODE, or AB_ACTION_MODE_<ACTION>): off | monitor (default: evaluate + log, never reject) | enforce.
 */
final class PowAction
{
    public const MESSAGE = 'Verification failed. Please reload the page and try again.';

    /** @return list<string> */
    public static function actions(): array
    {
        $out = [];
        foreach (PowConfig::list('AB_ACTIONS', 'login,register,reset,search,comment') as $a) {
            if (preg_match('/^[a-z][a-z0-9_-]{0,31}$/D', $a)) {
                $out[] = $a;
            }
        }
        return $out;
    }

    public static function known(string $action): bool
    {
        return in_array($action, self::actions(), true);
    }

    public static function mode(string $action): string
    {
        $per = PowConfig::mode('AB_ACTION_MODE_' . strtoupper(str_replace('-', '_', $action)), '');
        return $per !== '' ? $per : PowConfig::mode('AB_ACTION_MODE', 'monitor');
    }

    public static function ttl(): int
    {
        return PowConfig::int('AB_ACTION_TTL', 120, 20, 120);          // hard cap: 120 s
    }

    private static function normalizeAccount(?string $account): string
    {
        $n = trim((string)$account);
        if ($n === '') {
            return '';
        }
        return function_exists('mb_strtolower') ? mb_strtolower(substr($n, 0, 254), 'UTF-8') : strtolower(substr($n, 0, 254));
    }

    /** HMAC of the normalised account name; never the plaintext. */
    public static function accountHash(?string $account): string
    {
        $n = self::normalizeAccount($account);
        return $n === '' ? '' : PowKeys::mac('acct', $n, 12);
    }

    /** True when the token's account tag belongs to `$account` under ANY configured secret (rotation safe). */
    private static function accountMatches(string $claim, ?string $account): bool
    {
        $n = self::normalizeAccount($account);
        if ($n === '' || $claim === '') {
            return false;
        }
        $ok = false;
        foreach (PowKeys::macs('acct', $n, 12) as $tag) {
            if (hash_equals($tag, $claim)) {
                $ok = true;
            }
        }
        return $ok;
    }

    /** Failure counters are keyed by exact IPv4 address / IPv6 /64 (an IPv6 attacker owns a whole /64). */
    private static function netId(PowRequest $r): string
    {
        return bin2hex(PowNet::prefix($r->ip, 32, 64));
    }

    /**
     * Required leading zero bits right now.
     *
     * @return array{bits:int,base:int,ip:int,acct:int,global:int}
     */
    public static function bitsFor(string $action, PowRequest $r, string $ah = ''): array
    {
        $min = PowConfig::int('AB_BITS_MIN', 14, 4, 24);
        $base = PowConfig::int('AB_ACTION_BITS_BASE_' . strtoupper(str_replace('-', '_', $action)), PowConfig::int('AB_ACTION_BITS_BASE', 18, 4, 24), 4, 24);

        $f = PowState::count('af-ip', $action . '|' . self::netId($r));
        $a = $ah !== '' ? PowState::count('af-acct', $action . '|' . $ah) : 0;
        $g = PowState::count('af-glob', $action);

        $ipStep = $f === 0 ? 0 : ($f <= 2 ? 1 : ($f <= 4 ? 2 : ($f <= 9 ? 3 : 5)));
        $acStep = $a === 0 ? 0 : ($a === 1 ? 1 : ($a <= 3 ? 2 : ($a <= 6 ? 3 : 5)));
        $glStep = $g < 20 ? 0 : ($g < 100 ? 1 : ($g < 500 ? 2 : 3));

        $cap = PowConfig::int('AB_ACTION_BITS_MAX', 24, 4, 24);
        $bits = max($min, min($cap, 24, $base + $ipStep + $acStep + $glStep));
        return ['bits' => $bits, 'base' => $base, 'ip' => $ipStep, 'acct' => $acStep, 'global' => $glStep];
    }

    private static function passCid(PowRequest $r): string
    {
        [$ok, $p] = PowToken::parse($r->cookie(PowPass::cookieName()), 'pass');
        return ($ok && is_array($p) && is_string($p['cid'] ?? null)) ? $p['cid'] : '';
    }

    /**
     * Issue a challenge for one request.
     *
     * @return array{ok:bool,token:string,bits:int,ph:string,exp:int,action:string}|array{ok:bool,error:string}
     */
    public static function challenge(string $action, PowRequest $r, ?string $account = null): array
    {
        if (!self::known($action)) {
            return ['ok' => false, 'error' => 'unknown-action'];
        }
        $ah = self::accountHash($account);
        $need = self::bitsFor($action, $r, $ah);
        $cid = self::passCid($r);
        $claims = [
            'act'  => $action,
            'jti'  => PowUtil::id(16),
            'bits' => $need['bits'],
            'ph'   => 'sha256',
            'ipb'  => PowBind::ipb($r->ip),
            'uah'  => PowBind::uah($r),
            'cid'  => $cid,
            'ah'   => $ah,
        ];
        $token = PowToken::issue('act', $claims, self::ttl());
        [, $p] = PowToken::parse($token, 'act');
        PowLog::event('action', 'challenge', ['act' => $action, 'bits' => $need['bits'], 'bound' => $cid !== '' ? 1 : 0], $r);
        return ['ok' => true, 'token' => $token, 'bits' => $need['bits'], 'ph' => 'sha256', 'exp' => (int)($p['exp'] ?? 0), 'action' => $action];
    }

    /**
     * Verify (and consume) a solved action challenge.  The caller must show PowAction::MESSAGE for EVERY failure
     * (same text whatever the reason - no user enumeration).
     *
     * @return array{ok:bool,reason:string,retry_bits:int,mode:string,message:string}
     */
    public static function verify(string $action, PowRequest $r, string $token, string $counter, ?string $account = null): array
    {
        $mode = self::mode($action);
        $res = static function (bool $ok, string $reason, int $retry = 0) use ($mode): array {
            return ['ok' => $ok, 'reason' => $reason, 'retry_bits' => $retry, 'mode' => $mode, 'message' => self::MESSAGE];
        };
        if ($mode === 'off') {
            return $res(true, 'off');
        }
        $fail = function (string $reason, int $retry = 0, bool $count = false) use ($action, $mode, $r, $res): array {
            if ($count) {
                PowRisk::noteFailure($r->ip);
            }
            PowLog::event('action', $reason, ['act' => $action, 'mode' => $mode], $r);
            return $res($mode === 'monitor', $reason, $retry);      // monitor: logged, never rejected
        };
        if (!self::known($action)) {
            return $fail('unknown-action');
        }
        if (PowKeys::readiness() !== null) {
            return $res(false, 'bad-secret');                      // never fail open on a bad secret, not even in monitor
        }
        if ($token === '' || $counter === '' || strlen($counter) > 15 || !ctype_digit($counter)) {
            return $fail('missing');
        }
        [$ok, $t, $err] = PowToken::parse($token, 'act');
        if (!$ok || $t === null) {
            return $fail((string)$err, 0, in_array($err, ['sig', 'typ', 'alg'], true));
        }
        if (!hash_equals($action, (string)($t['act'] ?? ''))) {
            return $fail('action-mismatch');
        }
        if (!hash_equals((string)($t['uah'] ?? ''), PowBind::uah($r))) {
            return $fail('ua-mismatch');
        }
        if (!PowBind::ipMatches((string)($t['ipb'] ?? ''), $r->ip)) {
            return $fail('ip-bind');
        }
        $tc = (string)($t['cid'] ?? '');
        if ($tc !== '' && !hash_equals($tc, self::passCid($r))) {
            return $fail('cid-mismatch');
        }
        $ah = self::accountHash($account);
        $ta = (string)($t['ah'] ?? '');
        if ($ta !== '' && !self::accountMatches($ta, $account)) {
            return $fail('account-mismatch');                      // a cheap-account challenge cannot serve another account
        }
        $hash = PowHashes::get((string)($t['ph'] ?? ''));
        $bits = $t['bits'] ?? null;
        if ($hash === null || !is_int($bits) || $bits < 4 || $bits > 24 || strlen((string)($t['jti'] ?? '')) < 22) {
            return $fail('format');
        }

        // optional soft lock-out (opt-in): generic failure for a while after too many bad attempts on an account
        if (self::lockedOut($action, $ah)) {
            return $fail('locked');
        }

        // Single use: consumed atomically on FIRST presentation, before the difficulty and the work are looked at, so a
        // token that turns out to be too cheap (below) is burned and can never be probed again.
        try {
            if (!PowState::once('jti', (string)$t['jti'], max(60, (int)$t['exp'] - PowTime::now() + 60))) {
                return $fail('replay', 0, true);
            }
        } catch (PowStoreException $e) {
            return $res(false, 'store');                           // fail closed even in monitor: cannot guarantee single use
        }

        // difficulty is re-evaluated NOW: a challenge fetched before a burst of failures must not stay cheap
        $need = self::bitsFor($action, $r, $ah);
        if ($bits < $need['bits']) {
            return $fail('insufficient', $need['bits']);
        }
        if (!PowWork::meets($hash, $token, $counter, $bits)) {
            return $fail('pow', 0, true);
        }
        PowLog::event('action', 'ok', ['act' => $action, 'bits' => $bits, 'mode' => $mode], $r);
        return $res(true, 'ok');
    }

    private static function lockedOut(string $action, string $ah): bool
    {
        if ($ah === '' || !PowConfig::bool('AB_ACTION_LOCKOUT', false)) {
            return false;
        }
        return PowState::lookup('af-lock', $action . '|' . $ah) !== null;
    }

    /** Call after a FAILED attempt (wrong password, unknown user, ...) - identically for existing and non-existing accounts. */
    public static function recordFailure(string $action, PowRequest $r, ?string $account = null): void
    {
        $win = PowConfig::int('AB_ACTION_FAIL_WINDOW', 900, 60, 86400);
        PowState::bump('af-ip', $action . '|' . self::netId($r), $win);
        PowState::bump('af-glob', $action, 300);
        $ah = self::accountHash($account);
        if ($ah !== '') {
            $n = PowState::bump('af-acct', $action . '|' . $ah, $win);
            if (PowConfig::bool('AB_ACTION_LOCKOUT', false) && $n >= PowConfig::int('AB_LOCKOUT_FAILS', 10, 3, 1000)) {
                PowState::mark('af-lock', $action . '|' . $ah, PowConfig::int('AB_LOCKOUT_SECONDS', 300, 30, 86400));
                PowLog::event('action', 'lockout-start', ['act' => $action], $r);
            }
        }
        PowLog::event('action', 'failure-recorded', ['act' => $action], $r);
    }

    /** Call after a successful attempt: the legitimate owner gets the account's normal difficulty back. */
    public static function recordSuccess(string $action, PowRequest $r, ?string $account = null): void
    {
        $ah = self::accountHash($account);
        if ($ah !== '') {
            PowState::forget('af-acct', $action . '|' . $ah);
            PowState::forget('af-lock', $action . '|' . $ah);
        }
    }
}

/* ---------------------------------------------------------------------------------------------
 * Procedural helpers for non-WordPress PHP applications
 * ------------------------------------------------------------------------------------------- */

if (!function_exists('pow_action_challenge')) {
    /**
     * @return array<string,mixed> {ok, token, bits, ph, exp, action} (or {ok:false,error})
     */
    function pow_action_challenge(string $action, ?string $account = null): array
    {
        return PowAction::challenge($action, PowRequest::fromGlobals(), $account);
    }

    /**
     * @return array{ok:bool,reason:string,retry_bits:int,mode:string,message:string}
     */
    function pow_action_verify(string $action, string $token, string $counter, ?string $account = null): array
    {
        return PowAction::verify($action, PowRequest::fromGlobals(), $token, $counter, $account);
    }

    function pow_action_record_failure(string $action, ?string $account = null): void
    {
        PowAction::recordFailure($action, PowRequest::fromGlobals(), $account);
    }

    function pow_action_record_success(string $action, ?string $account = null): void
    {
        PowAction::recordSuccess($action, PowRequest::fromGlobals(), $account);
    }

    /** Attributes for the <form> tag: ` data-pow-action="login" data-pow-account="username"`. */
    function pow_action_form_attrs(string $action, string $accountField = ''): string
    {
        $h = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
        return ' data-pow-action="' . $h($action) . '"' . ($accountField !== '' ? ' data-pow-account="' . $h($accountField) . '"' : '');
    }

    /**
     * Hidden fields + status line + the script tag, to be echoed INSIDE the <form>.
     * The script fetches a FRESH challenge when the form is submitted, solves it in a Web Worker and fills the fields.
     */
    function pow_action_form_fields(string $action): string
    {
        $h = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
        $base = $h(PowChallenge::base());
        return '<input type="hidden" name="pow_action" value="' . $h($action) . '">'
            . '<input type="hidden" name="pow_token" value=""><input type="hidden" name="pow_counter" value="">'
            . '<span data-pow-status role="status" aria-live="polite"></span>'
            . '<noscript>JavaScript is required for this form.</noscript>'
            . '<script src="' . $base . '/action.js" data-base="' . $base . '" defer></script>';
    }
}
