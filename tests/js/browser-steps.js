// Drives a REAL browser (Chrome / Chromium / Edge, headless) through the Chrome DevTools Protocol - no dependencies, Node's built-in WebSocket and fetch.
//   node browser-steps.js <browser binary> <profile dir> <steps.json>
// steps.json: [{"url": "http://127.0.0.1:PORT/x", "until": "text to wait for in the DOM" | ["a", "b"], "timeout": 40000, "settle": 0,
//                "ready": "JS expression that must be true before `eval` runs (e.g. a script has attached its handlers)",
//                "eval": "JavaScript to run in the page once `until` matched (fill and submit a form)", "until2": "text to wait for AFTER that"}, ...]
// One browser session for all steps (cookies persist between them).  Prints {"steps":[{"url","matched","ms","dom"}]} on stdout.
// LOOPBACK ONLY: any URL that is not http://127.0.0.1:... or http://localhost:... is refused.
'use strict';
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

const [browser, profile, stepsFile] = process.argv.slice(2);
const steps = JSON.parse(fs.readFileSync(stepsFile, 'utf8'));
for (const s of steps) {
  if (!/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//.test(s.url)) { console.error('refusing non-loopback URL: ' + s.url); process.exit(3); }
}
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  fs.mkdirSync(profile, { recursive: true });
  const child = spawn(browser, ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--disable-background-networking',
    '--user-data-dir=' + profile, '--remote-debugging-port=0', '--user-agent=' + UA, 'about:blank'], { stdio: 'ignore' });
  const kill = () => { try { if (process.platform === 'win32') spawn('taskkill', ['/F', '/T', '/PID', String(child.pid)], { stdio: 'ignore' }); else child.kill('SIGKILL'); } catch (e) { /* gone */ } };
  process.on('exit', kill);
  try {
    let port = 0;
    for (let i = 0; i < 150 && !port; i++) {
      try { port = parseInt(fs.readFileSync(path.join(profile, 'DevToolsActivePort'), 'utf8').split('\n')[0], 10) || 0; } catch (e) { /* not yet */ }
      if (!port) await sleep(100);
    }
    if (!port) throw new Error('the browser did not open a DevTools port');
    let target = null;
    for (let i = 0; i < 50 && !target; i++) {
      try { target = (await (await fetch('http://127.0.0.1:' + port + '/json/list')).json()).find((t) => t.type === 'page'); } catch (e) { /* retry */ }
      if (!target) await sleep(100);
    }
    if (!target) throw new Error('no page target');
    const ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('websocket')); });
    let id = 0; const pending = new Map();
    ws.onmessage = (ev) => { const m = JSON.parse(ev.data); if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); } };
    const send = (method, params) => new Promise((res) => { const i = ++id; pending.set(i, res); ws.send(JSON.stringify({ id: i, method, params: params || {} })); });
    await send('Page.enable');
    await send('Runtime.enable');
    const out = [];
    for (const s of steps) {
      const wants = Array.isArray(s.until) ? s.until : [s.until];
      const t0 = Date.now();
      await send('Page.navigate', { url: s.url });
      let dom = '', matched = false;
      while (Date.now() - t0 < (s.timeout || 40000)) {
        await sleep(150);
        const r = await send('Runtime.evaluate', { expression: 'document.documentElement ? document.documentElement.outerHTML : ""', returnByValue: true });
        if (r.result && r.result.result && typeof r.result.result.value === 'string') {
          dom = r.result.result.value;
          if (wants.some((w) => w && dom.indexOf(w) !== -1)) { matched = true; break; }
        }
      }
      if (matched && s.eval) {                                  // act in the page, then wait for what the action should lead to
        if (s.ready) {                                          // a human does not click within milliseconds of the first byte: wait for the page's scripts
          const t2 = Date.now();
          while (Date.now() - t2 < 10000) {
            const r = await send('Runtime.evaluate', { expression: s.ready, returnByValue: true });
            if (r.result && r.result.result && r.result.result.value === true) break;
            await sleep(100);
          }
        }
        await send('Runtime.evaluate', { expression: s.eval, returnByValue: true });
        const wants2 = Array.isArray(s.until2) ? s.until2 : [s.until2];
        matched = false;
        const t1 = Date.now();
        while (Date.now() - t1 < (s.timeout2 || 40000)) {
          await sleep(150);
          const r = await send('Runtime.evaluate', { expression: 'document.documentElement ? document.documentElement.outerHTML : ""', returnByValue: true });
          if (r.result && r.result.result && typeof r.result.result.value === 'string') {
            dom = r.result.result.value;
            if (wants2.some((w) => w && dom.indexOf(w) !== -1)) { matched = true; break; }
          }
        }
      }
      if (matched && s.settle) await sleep(s.settle);          // let late requests (preloads) happen
      out.push({ url: s.url, matched, ms: Date.now() - t0, dom });
    }
    process.stdout.write(JSON.stringify({ steps: out }));
    ws.close();
  } catch (e) {
    console.error(String(e && e.stack || e));
    process.exitCode = 2;
  } finally {
    kill();
    await sleep(300);
    process.exit(process.exitCode || 0);
  }
})();
