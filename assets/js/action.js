/*
 * pow-shield action helper: per-request proof-of-work for sensitive forms (login, registration, password reset, search, comments).
 * @version 3.0.0-main
 *
 * Usage (see pow_action_form_attrs() / pow_action_form_fields() in PHP, or the WordPress plugin):
 *   <form method="post" data-pow-action="login" data-pow-account="username"> ... hidden pow_token / pow_counter ... </form>
 *   <script src="/__ab/action.js" data-base="/__ab" defer></script>
 *
 * On submit the script
 *   1. fetches a FRESH challenge from <base>/action.php (sending the account name only so the server can look up its
 *      failure counter; the server stores/handles it as an HMAC, never as plaintext),
 *   2. solves it in a Web Worker (<base>/solver.js); falls back to short main-thread slices if Workers are unavailable,
 *   3. fills pow_token / pow_counter and submits the form again (keeping the clicked submit button).
 * Embedder attributes on the <script> tag (all optional; the WordPress plugin uses them):
 *   data-endpoint="URL"        where to fetch the challenge from (default <base>/action.php)
 *   data-solver="URL"          the Web Worker solver (default <base>/solver.js)
 *   data-action-param="name"   name of the POST field that carries the action (default "action"; WordPress admin-ajax uses
 *                              "action" itself to select its handler, so the plugin sends "pow_act")
 *   data-forms='[{"selector":"#loginform","action":"login","account":"log","autosubmit":false}]'
 *                              forms that cannot carry data-* attributes (same as window.PowActionForms, but needs no inline script, so
 *                              it works under a strict Content-Security-Policy).  "account":"" = no account binding at all.
 * Form attributes: data-pow-action, data-pow-account (empty = bind no account), data-pow-autosubmit (run the check once the page is ready).
 * Accessibility: progress is announced through a role="status" aria-live="polite" element, nothing is time-boxed for the user,
 * no images/puzzles are involved, and the submit buttons are only marked aria-disabled while the (short) work runs.
 */
(function () {
  'use strict';

  var script = document.currentScript;
  var BASE = (script && script.getAttribute('data-base')) || '/__ab';
  // Embedders (WordPress) point these at their own URLs instead of <base>/action.php and <base>/solver.js
  var ENDPOINT = (script && script.getAttribute('data-endpoint')) || (BASE + '/action.php');
  var SOLVER = (script && script.getAttribute('data-solver')) || (BASE + '/solver.js');
  var ACTION_PARAM = (script && script.getAttribute('data-action-param')) || 'action';
  var ACCOUNT_FIELDS = ['username', 'user_login', 'log', 'user', 'login', 'email', 'user_email'];

  function field(form, name) {
    var el = form.elements ? form.elements[name] : null;
    return el && typeof el.value === 'string' ? el : null;
  }

  function setField(form, name, value) {
    var el = field(form, name);
    if (!el) {
      el = document.createElement('input');
      el.type = 'hidden';
      el.name = name;
      form.appendChild(el);
    }
    el.value = value;
  }

  function accountOf(form) {
    var wanted = form.getAttribute('data-pow-account');
    if (wanted === '') return '';                                                // explicitly empty: this form binds no account
    var names = wanted ? [wanted] : ACCOUNT_FIELDS;
    for (var i = 0; i < names.length; i++) {
      var el = field(form, names[i]);
      if (el && el.value) return el.value;
    }
    return '';
  }

  function say(form, text) {
    var el = form.querySelector ? form.querySelector('[data-pow-status]') : null;
    if (!el) {
      el = document.createElement('span');
      el.setAttribute('data-pow-status', '');
      el.setAttribute('role', 'status');
      el.setAttribute('aria-live', 'polite');
      form.appendChild(el);
    }
    el.textContent = text;
  }

  function busy(form, on) {
    var btns = form.querySelectorAll ? form.querySelectorAll('button[type=submit],input[type=submit],button:not([type])') : [];
    for (var i = 0; i < btns.length; i++) {
      if (on) btns[i].setAttribute('aria-disabled', 'true'); else btns[i].removeAttribute('aria-disabled');
    }
    form.setAttribute('aria-busy', on ? 'true' : 'false');
  }

  function fetchChallenge(action, account) {
    var body = new URLSearchParams();
    body.set(ACTION_PARAM, action);
    if (account) body.set('acct', account);
    return fetch(ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json' },
      body: body,
      credentials: 'same-origin',
      cache: 'no-store'
    }).then(function (resp) {
      if (!resp.ok) throw new Error('challenge-http-' + resp.status);
      return resp.json();
    });
  }

  function solveWithWorker(ch, onProgress) {
    return new Promise(function (resolve, reject) {
      var w;
      try { w = new Worker(SOLVER); } catch (e) { reject(e); return; }
      w.onmessage = function (ev) {
        var d = ev.data || {};
        if (d.type === 'progress') { if (onProgress) onProgress(d.counter); }
        else if (d.type === 'done') { w.terminate(); resolve(d.counter); }
        else if (d.type === 'error') { w.terminate(); reject(new Error(d.message || 'worker')); }
      };
      w.onerror = function () { try { w.terminate(); } catch (_) {} reject(new Error('worker-error')); };
      w.postMessage({ token: ch.token, bits: ch.bits, ph: ch.ph });
    });
  }

  function loadSolver() {
    return new Promise(function (resolve, reject) {
      if (window.PowSolver) { resolve(window.PowSolver); return; }
      var s = document.createElement('script');
      s.src = SOLVER;
      s.onload = function () { window.PowSolver ? resolve(window.PowSolver) : reject(new Error('no-solver')); };
      s.onerror = function () { reject(new Error('solver-load')); };
      document.head.appendChild(s);
    });
  }

  function solveOnMainThread(ch, onProgress) {
    return loadSolver().then(function (S) {
      return new Promise(function (resolve, reject) {
        var start = 1, slice = 60000;
        (function step() {
          var c;
          try { c = S.solveRange(ch.token, ch.bits, start, slice); } catch (e) { reject(e); return; }
          if (c >= 0) { resolve(c); return; }
          start += slice;
          if (onProgress) onProgress(start);
          setTimeout(step, 0);                    // let the UI breathe between slices
        })();
      });
    });
  }

  function solve(ch, onProgress) {
    if (ch.ph !== 'sha256') return Promise.reject(new Error('unsupported-ph'));
    return solveWithWorker(ch, onProgress).catch(function () { return solveOnMainThread(ch, onProgress); });
  }

  function attach(form) {
    if (form.__powAttached) return;
    form.__powAttached = true;
    var action = form.getAttribute('data-pow-action');
    form.addEventListener('submit', function (ev) {
      if (form.__powPassThrough) { form.__powPassThrough = false; return; }     // our own re-submit
      ev.preventDefault();
      if (form.__powBusy) return;
      form.__powBusy = true;
      var submitter = ev.submitter || null;
      busy(form, true);
      say(form, 'Running a short security check…');
      fetchChallenge(action, accountOf(form)).then(function (ch) {
        if (ch && ch.skip) return null;                                          // action mode is "off"
        if (!ch || !ch.ok) throw new Error('challenge-refused');
        setField(form, 'pow_action', action);
        return solve(ch, function () { say(form, 'Running a short security check…'); }).then(function (counter) {
          setField(form, 'pow_token', ch.token);
          setField(form, 'pow_counter', String(counter));
        });
      }).then(function () {
        say(form, 'Done.');
        busy(form, false);
        form.__powBusy = false;
        form.__powPassThrough = true;
        if (typeof form.requestSubmit === 'function') form.requestSubmit(submitter || undefined); else form.submit();
      }).catch(function () {
        busy(form, false);
        form.__powBusy = false;
        say(form, 'The security check could not be completed. Please try again.');
      });
    });
  }

  function listedForms() {
    var out = [];
    var raw = script && script.getAttribute('data-forms');
    if (raw) {
      try { var parsed = JSON.parse(raw); if (parsed && parsed.length) out = out.concat(parsed); } catch (e) { /* ignore a malformed attribute */ }
    }
    var cfg = window.PowActionForms;
    if (cfg && cfg.length) out = out.concat(cfg);
    return out;
  }

  function init() {
    // forms that cannot carry data-* attributes (WordPress core login/registration/comment forms) are listed by the
    // embedder:  <script data-forms='[...]'> or window.PowActionForms = [{selector:'#loginform', action:'login', account:'user_login'}, ...]
    var cfg = listedForms();
    for (var c = 0; c < cfg.length; c++) {
      var found = document.querySelectorAll(cfg[c].selector);
      for (var k = 0; k < found.length; k++) {
        found[k].setAttribute('data-pow-action', cfg[c].action);
        if (cfg[c].account !== undefined && cfg[c].account !== null) found[k].setAttribute('data-pow-account', cfg[c].account);
        if (cfg[c].autosubmit) found[k].setAttribute('data-pow-autosubmit', '');
      }
    }
    var forms = document.querySelectorAll('form[data-pow-action]');
    for (var i = 0; i < forms.length; i++) {
      attach(forms[i]);
      if (forms[i].getAttribute('data-pow-autosubmit') !== null) autosubmit(forms[i]);
    }
  }

  function autosubmit(form) {
    // an interstitial page (a GET that needs work): run the check as soon as the page is ready; the form then re-submits itself
    setTimeout(function () {
      if (typeof form.requestSubmit === 'function') form.requestSubmit(); else form.submit();
    }, 0);
  }

  window.PowAction = { attach: attach, init: init, solve: solve, fetchChallenge: fetchChallenge };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
}());
