// Cross-checks __ab/solver.js against Node's crypto (reference SHA-256) and emits solutions for PHP to verify.
'use strict';
const path = require('path');
const crypto = require('crypto');
const s = require(path.join(__dirname, '..', '..', 'assets', 'js', 'solver.js'));

let bad = 0;
for (const plen of [0, 1, 5, 40, 54, 55, 56, 57, 63, 64, 65, 100, 119, 120, 127, 128, 200, 300, 1000]) {
  const prefix = 'x'.repeat(plen) + '.';
  for (const c of ['1', '9', '10', '99', '100', '12345', '999999', '1000000', '987654321', '4294967296']) {
    const want = crypto.createHash('sha256').update(prefix + c).digest('hex');
    if (s.digestHex(prefix, c) !== want) bad++;
  }
}
const solutions = [];
for (const bits of [8, 12, 16, 18]) {
  const token = 'v3.' + crypto.randomBytes(120).toString('base64url') + '.' + crypto.randomBytes(32).toString('base64url');
  solutions.push({ token, bits, counter: s.solve(token, bits) });
}
console.log(JSON.stringify({ digestMismatches: bad, solutions }));
