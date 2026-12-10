/*
 * pow-shield proof-of-work solver (same-origin Web Worker; also require()-able from Node for tests).
 * @version 3.0.0-main
 *
 * Finds the smallest counter >= 1 such that SHA-256(token + "." + counter) has at least `bits`
 * leading zero bits.  This is only the *work function*: the server recomputes the hash with
 * PHP's hash() and never trusts the client.  A synchronous SHA-256 with a pre-computed
 * mid-state for the constant token prefix is used because WebCrypto's async digest() costs
 * ~10x more per hash.  It is NOT used for any authentication or signing.
 *
 * Messages (worker):  in  {token, bits, ph:"sha256"}
 *                     out {type:"progress", counter} | {type:"done", counter} | {type:"error", message}
 */
(function () {
  'use strict';

  var K = new Int32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);
  var IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

  function compress(H, W) {
    var i, a, b, c, d, e, f, g, h, s0, s1, t1, t2;
    for (i = 16; i < 64; i++) {
      a = W[i - 15]; b = W[i - 2];
      s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
    }
    a = H[0]; b = H[1]; c = H[2]; d = H[3]; e = H[4]; f = H[5]; g = H[6]; h = H[7];
    for (i = 0; i < 64; i++) {
      s1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      t1 = (h + s1 + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
      s0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      t2 = (s0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }

  function loadBlock(bytes, off, W) {
    for (var i = 0; i < 16; i++) {
      var j = off + (i << 2);
      W[i] = (bytes[j] << 24) | (bytes[j + 1] << 16) | (bytes[j + 2] << 8) | bytes[j + 3];
    }
  }

  /** Pre-hash the constant prefix; returns the mid-state and the unprocessed prefix remainder. */
  function prepare(prefix) {
    var pb = new Uint8Array(prefix.length);
    for (var i = 0; i < prefix.length; i++) pb[i] = prefix.charCodeAt(i) & 0xff;
    var mid = new Int32Array(IV), W = new Int32Array(64);
    var full = Math.floor(pb.length / 64);
    for (var b = 0; b < full; b++) { loadBlock(pb, b * 64, W); compress(mid, W); }
    return { mid: mid, rest: pb.subarray(full * 64), plen: pb.length };
  }

  /** Lay out padded tail = rest || digits || 0x80 || 0.. || bitlen.  Returns number of blocks (1|2). */
  function layout(p, tail, n) {
    tail.fill(0);
    tail.set(p.rest, 0);
    var used = p.rest.length + n;
    var blocks = (used + 1 + 8 <= 64) ? 1 : 2;
    tail[used] = 0x80;
    var bitlen = (p.plen + n) * 8;                 // < 2^32 for any realistic token
    var end = blocks * 64;
    tail[end - 4] = (bitlen >>> 24) & 0xff; tail[end - 3] = (bitlen >>> 16) & 0xff;
    tail[end - 2] = (bitlen >>> 8) & 0xff;  tail[end - 1] = bitlen & 0xff;
    return blocks;
  }

  function finish(p, tail, blocks, H, W) {
    H.set(p.mid);
    loadBlock(tail, 0, W); compress(H, W);
    if (blocks === 2) { loadBlock(tail, 64, W); compress(H, W); }
  }

  function leadingOk(H, bits) {
    var i = 0;
    while (bits >= 32) { if (H[i] !== 0) return false; i++; bits -= 32; }
    return bits === 0 ? true : ((H[i] >>> (32 - bits)) === 0);
  }

  function hex(H) {
    var s = '';
    for (var i = 0; i < 8; i++) s += ('00000000' + (H[i] >>> 0).toString(16)).slice(-8);
    return s;
  }

  /** SHA-256 hex of prefix||counterString (used by tests to cross-check against a reference). */
  function digestHex(prefix, counterStr) {
    var p = prepare(prefix), tail = new Uint8Array(128), H = new Int32Array(8), W = new Int32Array(64);
    var n = counterStr.length;
    var blocks = layout(p, tail, n);
    for (var i = 0; i < n; i++) tail[p.rest.length + i] = counterStr.charCodeAt(i);
    finish(p, tail, blocks, H, W);
    return hex(H);
  }

  /**
   * @param {string} token
   * @param {number} bits 1..32+
   * @param {{start?:number,every?:number,maxIter?:number,onProgress?:function(number)}} [opts]
   * @returns {number} counter
   */
  function solve(token, bits, opts) {
    opts = opts || {};
    var counter = opts.start || 1, every = opts.every || 262144, maxIter = opts.maxIter || Infinity;
    var p = prepare(token + '.'), tail = new Uint8Array(128), H = new Int32Array(8), W = new Int32Array(64);
    var digits = String(counter), n = digits.length, base = p.rest.length, d;
    var blocks = layout(p, tail, n);
    for (d = 0; d < n; d++) tail[base + d] = digits.charCodeAt(d);
    var shift = 32 - bits, fast = bits > 0 && bits <= 32;
    for (var iter = 0; iter < maxIter; iter++) {
      finish(p, tail, blocks, H, W);
      if (fast ? ((H[0] >>> shift) === 0) : leadingOk(H, bits)) return counter;
      counter++;
      // increment the decimal digits in place
      d = n - 1;
      while (d >= 0) {
        if (tail[base + d] === 0x39) { tail[base + d] = 0x30; d--; } else { tail[base + d]++; break; }
      }
      if (d < 0) {                                  // 99 -> 100: one more digit, re-layout
        n++;
        blocks = layout(p, tail, n);
        tail[base] = 0x31;
        for (d = 1; d < n; d++) tail[base + d] = 0x30;
      }
      if (opts.onProgress && (iter % every) === every - 1) opts.onProgress(counter);
    }
    throw new Error('max-iterations');
  }

  /**
   * Search `count` counters starting at `start` (main-thread fallback that yields to the UI between slices).
   * @returns {number} the solving counter, or -1 when none was found in the slice
   */
  function solveRange(token, bits, start, count) {
    try { return solve(token, bits, { start: start, maxIter: count }); }
    catch (e) { if (e && e.message === 'max-iterations') return -1; throw e; }
  }

  var api = { solve: solve, solveRange: solveRange, digestHex: digestHex };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else if (typeof window !== 'undefined') {
    window.PowSolver = api;                     // loaded with <script> by action.js when Workers are unavailable
  }
  if (typeof self !== 'undefined' && typeof self.postMessage === 'function' &&
      typeof window === 'undefined' && typeof importScripts === 'function') {
    self.onmessage = function (e) {
      var d = e.data || {};
      if (d.ph !== 'sha256' || typeof d.token !== 'string' || !(d.bits >= 1 && d.bits <= 32) || d.token.length > 4096) {
        self.postMessage({ type: 'error', message: 'bad-input' });
        return;
      }
      try {
        var counter = solve(d.token, d.bits | 0, { onProgress: function (c) { self.postMessage({ type: 'progress', counter: c }); } });
        self.postMessage({ type: 'done', counter: counter });
      } catch (err) {
        self.postMessage({ type: 'error', message: String((err && err.message) || err) });
      }
    };
  }
}());
