// Isolation layer performance benchmark. Run: npm run bench
// Compared:
//   plain    — ordinary authenticated route running in the same process (baseline)
//   isolated — runs in a per-user sandbox + capability issuance + one broker call
//   cold     — a new user on every request (assigned from a pre-warmed pool) / created on demand without a pool
import http from 'node:http';
import { performance } from 'node:perf_hooks';
import { createApp, s } from '../src/index.js';
import { createIsolation, CapabilityIssuer, CapabilityVerifier } from '../src/isolation/index.js';

const N = Number(process.env.N ?? 2000);
const agent = new http.Agent({ keepAlive: true, maxSockets: 64 });

function req(port, path, user) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, path, agent, headers: { host: 'bench.local', authorization: `Bearer ${user}` } }, (res) => {
      res.resume();
      res.on('end', () => (res.statusCode === 200 ? resolve() : reject(new Error(`status ${res.statusCode}`))));
    });
    r.on('error', reject);
    r.end();
  });
}

const pct = (arr, p) => arr[Math.min(arr.length - 1, Math.floor((p / 100) * arr.length))];
function summarize(name, times) {
  times.sort((a, b) => a - b);
  return { name, n: times.length, p50: pct(times, 50).toFixed(3), p99: pct(times, 99).toFixed(3), mean: (times.reduce((a, b) => a + b, 0) / times.length).toFixed(3) };
}

async function sequential(port, path, n, userOf) {
  const times = [];
  for (let i = 0; i < n; i++) {
    const t0 = performance.now();
    await req(port, path, userOf(i));
    times.push(performance.now() - t0);
  }
  return times;
}

async function throughput(port, path, n, concurrency, userOf) {
  let i = 0;
  const t0 = performance.now();
  await Promise.all(Array.from({ length: concurrency }, async () => {
    while (i < n) await req(port, path, userOf(i++));
  }));
  return (n / ((performance.now() - t0) / 1000)).toFixed(0);
}

// ── 1. capability microbenchmark ──
for (const mode of ['hmac', 'ed25519']) {
  const issuer = new CapabilityIssuer({ mode });
  const verifier = new CapabilityVerifier(() => issuer.verificationKeys(), { mode, maxUses: 10 });
  const M = 5000;
  let t0 = performance.now();
  const toks = [];
  for (let i = 0; i < M; i++) toks.push(issuer.issue({ sub: i, sid: String(i), ops: ['a'], aud: 'data-broker' }));
  const issueUs = ((performance.now() - t0) / M) * 1000;
  t0 = performance.now();
  for (const tk of toks) verifier.verify(tk, { aud: 'data-broker', op: 'a' });
  const verifyUs = ((performance.now() - t0) / M) * 1000;
  console.log(`capability(${mode}): issue ${issueUs.toFixed(1)}µs, verify ${verifyUs.toFixed(1)}µs`);
}

// ── 2. HTTP path ──
const notes = Array.from({ length: 20 }, (_, i) => ({ id: i, owner: String(i % 5), text: `note ${i}` }));
const iso = createIsolation({ env: 'test' });
iso.broker.define('notes.list', { access: 'read', owner: (n) => n.owner }, (cap) => notes.filter((n) => n.owner === cap.sub));
const warmPool = iso.pool({ module: new URL('../test/fixtures/handlers.js', import.meta.url), size: 8, maxRequests: 1_000_000 });
const noPool = iso.pool({ module: new URL('../test/fixtures/handlers.js', import.meta.url), size: 0 });
const cellPool = iso.cells({ module: new URL('../test/fixtures/handlers.js', import.meta.url), shards: 2, maxRequests: 1_000_000 });
await warmPool.warm();
await cellPool.warm();

const app = createApp({
  env: 'production',
  secret: 'b'.repeat(48),
  allowedHosts: ['bench.local'],
  rateLimit: false,
  logger: { warn() {}, error: console.error },
  authenticate: (ctx) => ({ id: Number(ctx.req.headers.authorization.slice(7)) }),
});
app.get('/plain', {}, (ctx) => notes.filter((n) => n.owner === String(ctx.user.id)));
app.get('/iso', { isolate: { pool: warmPool, handler: 'listNotes', ops: ['notes.list'] } });
app.get('/iso-nopool', { isolate: { pool: noPool, handler: 'listNotes', ops: ['notes.list'] } });
app.get('/cell', { isolate: { pool: cellPool, handler: 'listNotes', ops: ['notes.list'] } });
const server = await app.listen(0);
const port = server.address().port;

// warm-up
await sequential(port, '/plain', 300, () => 1);
await sequential(port, '/iso', 300, (i) => i % 5);
await sequential(port, '/cell', 300, (i) => i % 5);

const rows = [];
rows.push(summarize('plain (baseline)', await sequential(port, '/plain', N, (i) => i % 5)));
rows.push(summarize('isolated, assigned sandbox', await sequential(port, '/iso', N, (i) => i % 5)));
rows.push(summarize('cell, assigned cell', await sequential(port, '/cell', N, (i) => i % 5)));
const settle = () => new Promise((r) => setTimeout(r, 3000)); // until the background pool refill finishes
let u = 1000;
rows.push(summarize('cell, new user', await sequential(port, '/cell', 100, () => u++)));
await settle();
rows.push(summarize('isolated, new user (warm pool)', await sequential(port, '/iso', 100, () => u++)));
await settle();
rows.push(summarize('isolated, new user (no pool)', await sequential(port, '/iso-nopool', 30, () => u++)));
console.table(rows.map((r) => ({ path: r.name, n: r.n, 'p50 ms': r.p50, 'p99 ms': r.p99, 'mean ms': r.mean })));

await settle();
const tPlain = await throughput(port, '/plain', N * 2, 32, (i) => i % 5);
const tIso = await throughput(port, '/iso', N * 2, 32, (i) => i % 5);
const tCell = await throughput(port, '/cell', N * 2, 32, (i) => i % 5);
console.log(`throughput (32 concurrent, 5 users): plain ${tPlain} req/s, process ${tIso} req/s, cell ${tCell} req/s`);

server.close();
agent.destroy();
await iso.close();
