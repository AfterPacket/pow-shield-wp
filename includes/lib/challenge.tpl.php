<?php
defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)
/** @var string $headline @var string $subtext @var int $bits @var int $ttl @var bool $isMobile @var bool $isPrivacy
 *  @var string $token @var string $target @var bool $debug @var string $nonce @var string $base
 *  @var string $memeSrc @var string $footerGif @var string $css @var bool $showVersion @var string $versionLabel
 *  @var string $verifyUrl @var string $solverUrl */
$h = static function (string $s): string {
    return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
};
// JSON for a <script> block: escape < > & ' " so no value can ever close the script element (XSS fix)
$js = static function ($v): string {
    return (string)json_encode($v, JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
};
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <meta name="robots" content="noindex,nofollow,noarchive,nosnippet,noimageindex">
<?php if ($showVersion): ?>
  <meta name="generator" content="<?= $h($versionLabel) ?>">
<?php endif; ?>
  <title>Checking your browser…</title>
  <style nonce="<?= $h($nonce) ?>">
<?= $css ?>
    .mt6{margin-top:6px}
    .mt10{margin-top:10px}
    [hidden]{display:none !important}
  </style>
</head>

<body>
  <div class="wrap">
    <div class="card">
      <div class="hero">

<?php if ($memeSrc !== ''): ?>
        <div class="meme" aria-hidden="true">
          <img src="<?= $h($memeSrc) ?>" alt="">
        </div>
<?php endif; ?>

        <h1 class="title"><?= $h($headline) ?></h1>
        <div class="sub"><?= $h($subtext) ?> This site uses a lightweight proof-of-work check to reduce abusive traffic.
          It should complete quickly for normal visitors.</div>

        <div class="bar" role="progressbar" aria-label="Progress" aria-valuemin="0" aria-valuemax="100"><div id="pbar"></div></div>

        <div class="row">
          <span class="chip" id="modeChip"><?= $isMobile ? 'Mobile mode' : ($isPrivacy ? 'Privacy mode' : 'Standard mode') ?></span>
          <span class="muted" id="etaText" role="status" aria-live="polite">Starting…</span>
        </div>

        <noscript>
          <div class="danger mt10">JavaScript is required to continue.</div>
        </noscript>

        <div class="actions">
          <button id="retry" type="button" hidden>Retry</button>
        </div>

        <div id="diag" class="diag" aria-live="polite"></div>

        <div class="muted mt6">
          Difficulty: <strong><?= (int)$bits ?></strong> • Challenge TTL: <strong><?= (int)$ttl ?>s</strong>
        </div>

        <div class="pow-footer" role="contentinfo">
          <div class="pow-credit">
<?php if ($footerGif !== ''): ?>
            <img class="gifmark" src="<?= $h($footerGif) ?>" alt="" aria-hidden="true" loading="lazy" referrerpolicy="no-referrer">
<?php endif; ?>
            <span class="txt"><?= $h($showVersion ? $versionLabel : 'PoW Shield') ?> • Created By&nbsp;<a href="https://github.com/AfterPacket" target="_blank" rel="noopener noreferrer nofollow">AfterPacket</a></span>
          </div>
        </div>

      </div>
    </div>
  </div>

<script nonce="<?= $h($nonce) ?>" data-cfasync="false">
(() => {
  'use strict';
  const TOKEN  = <?= $js($token) ?>;
  const TARGET = <?= $js($target) ?>;
  const BITS   = <?= (int)$bits ?>;
  const PH     = 'sha256';
  const BASE   = <?= $js($base) ?>;
  const VERIFY_URL = <?= $js($verifyUrl) ?>;
  const SOLVER_URL = <?= $js($solverUrl) ?>;
  const DEBUG  = <?= $debug ? 'true' : 'false' ?>;

  const pbar  = document.getElementById('pbar');
  const retry = document.getElementById('retry');
  const eta   = document.getElementById('etaText');
  const diag  = document.getElementById('diag');

  // bfcache: prevent "stuck" restores
  window.addEventListener('pageshow', (e) => { if (e.persisted) location.reload(); });

  function setEta(t, cls){ eta.className = (cls || 'muted'); eta.textContent = t; }
  function logDiag(msg){
    if (!DEBUG || !diag) return;
    diag.style.display = 'block';
    diag.textContent += msg + "\n";
  }
  function fail(msg){
    pbar.style.width = '0%';
    setEta(msg, 'danger');
    retry.hidden = false;
    retry.onclick = () => location.reload();
  }
  function progress(counter){
    const pct = Math.min(95, Math.round((Math.log(counter + 1) / Math.log(Math.pow(2, BITS + 1))) * 95));
    pbar.style.width = pct + '%';
  }

  if (PH !== 'sha256') { fail('This check type is not supported by your browser.'); return; }

  // Cookie test (helps hardened browsers)
  function hasCookie(name){ return document.cookie.split(';').some(c => c.trim().startsWith(name + '=')); }
  try {
    const secure = (location.protocol === 'https:') ? '; Secure' : '';
    document.cookie = '__ab_ct=1; Path=/; SameSite=Lax' + secure;
  } catch (_) {}
  if (!hasCookie('__ab_ct')) {
    fail('Cookies appear blocked. Enable site cookies to continue.');
    logDiag('Cookie test failed. document.cookie=' + document.cookie);
    return;
  }

  /* ---- solver 1: Web Worker with a synchronous SHA-256 (fast, keeps the UI responsive) ---- */
  function solveWorker(){
    return new Promise((resolve, reject) => {
      let w;
      try { w = new Worker(SOLVER_URL); } catch (e) { reject(e); return; }
      const t0 = performance.now();
      w.onmessage = (ev) => {
        const d = ev.data || {};
        if (d.type === 'progress') {
          progress(d.counter);
          setEta('Working… ' + ((performance.now() - t0) / 1000).toFixed(1) + 's', 'muted');
        } else if (d.type === 'done') {
          w.terminate(); resolve(d.counter);
        } else if (d.type === 'error') {
          w.terminate(); reject(new Error(d.message || 'worker'));
        }
      };
      w.onerror = () => { try { w.terminate(); } catch (_) {} reject(new Error('worker-error')); };
      w.postMessage({ token: TOKEN, bits: BITS, ph: PH });
    });
  }

  /* ---- solver 2 (fallback): WebCrypto on the main thread ---- */
  async function solveMain(){
    if (!window.crypto || !crypto.subtle || !window.TextEncoder) throw new Error('no-webcrypto');
    const enc = new TextEncoder();
    const full = Math.floor(BITS / 8), rem = BITS % 8;
    function ok(buf){
      const b = new Uint8Array(buf);
      for (let i = 0; i < full; i++) if (b[i] !== 0) return false;
      if (rem === 0) return true;
      return (b[full] & (0xFF << (8 - rem))) === 0;
    }
    let counter = 0, lastUI = performance.now();
    const start = performance.now();
    for (;;) {
      counter++;
      if (ok(await crypto.subtle.digest('SHA-256', enc.encode(TOKEN + '.' + counter)))) return counter;
      const now = performance.now();
      if (now - lastUI > 120) {
        lastUI = now;
        progress(counter);
        setEta('Working… ' + Math.max(0.1, (now - start) / 1000).toFixed(1) + 's', 'muted');
        await new Promise(r => setTimeout(r, 0));
      }
      if (counter > 40000000) throw new Error('too-hard');
    }
  }

  async function postSolution(counter){
    const body = new URLSearchParams();
    body.set('token', TOKEN);
    body.set('counter', String(counter));
    body.set('next', TARGET);
    const resp = await fetch(VERIFY_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body, credentials: 'include', redirect: 'follow', cache: 'no-store',
    });
    const txt = await resp.text().catch(() => '');
    if (!resp.ok) throw new Error('verify-http-' + resp.status + ':' + (txt.slice(0, 160) || ''));
    try {
      const obj = JSON.parse(txt);
      if (obj && obj.ok && typeof obj.to === 'string' && /^\/(?![\/\\])/.test(obj.to)) return obj.to;
    } catch (_) {}
    return TARGET;
  }

  async function run(){
    try {
      if (DEBUG) { logDiag('UA=' + navigator.userAgent); logDiag('bits=' + BITS); }
      setEta('Working…', 'muted');
      let counter;
      try { counter = await solveWorker(); }
      catch (e) { logDiag('worker failed, falling back: ' + (e && e.message)); counter = await solveMain(); }

      pbar.style.width = '98%';
      setEta('Verifying…', 'muted');
      const to = await postSolution(counter);
      pbar.style.width = '100%';
      setEta('Done. Redirecting…', 'ok');
      location.replace(to);
    } catch (e) {
      const msg = String((e && e.message) || e);
      if (DEBUG) logDiag('Error: ' + msg);
      if (msg.startsWith('verify-http-429')) fail('Too many attempts (429). Wait a moment and retry.');
      else if (msg.startsWith('verify-http-403')) fail('Verify request blocked (403). A blocker/WAF may be stopping ' + VERIFY_URL + '.');
      else if (msg === 'no-webcrypto') fail('This browser can\u2019t run the check (Web Worker and WebCrypto unavailable).');
      else fail('Couldn\u2019t complete the check. Please retry.');
    }
  }
  run();
})();
</script>
</body>
</html>
