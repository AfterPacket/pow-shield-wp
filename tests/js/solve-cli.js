// Usage: node solve-cli.js <token> <bits>      -> {"counter":N,"ms":T}
//        node solve-cli.js --bench <hashes>    -> {"rate":hashes_per_second}
'use strict';
const path = require('path');
const s = require(path.join(__dirname, '..', '..', 'assets', 'js', 'solver.js'));
if (process.argv[2] === '--bench') {
  const n = parseInt(process.argv[3] || '2000000', 10);
  const t0 = process.hrtime.bigint();
  try { s.solve('bench.token.' + 'x'.repeat(200), 40, { maxIter: n }); } catch (e) { /* max-iterations */ }
  const sec = Number(process.hrtime.bigint() - t0) / 1e9;
  console.log(JSON.stringify({ rate: Math.round(n / sec) }));
} else {
  const t0 = process.hrtime.bigint();
  const counter = s.solve(process.argv[2], parseInt(process.argv[3], 10));
  console.log(JSON.stringify({ counter, ms: Number(process.hrtime.bigint() - t0) / 1e6 }));
}
