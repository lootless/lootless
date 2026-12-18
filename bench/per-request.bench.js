// Per-request vs per-user sandboxes. Run: node bench/per-request.bench.js
// Per-request (fresh) sandboxes cost a sandbox creation per request; their memory scales with in-flight requests,
// not with active users.
import http from 'node:http';
import { performance } from 'node:perf_hooks';
import { createApp } from '../src/index.js';
import { createIsolation } from '../src/isolation/index.js';

const MODULE = new URL('../test/fixtures/handlers.js', import.meta.url);
const notes = Array.from({ length: 20 }, (_, i) => ({ id: i, owner: String(i % 50), text: `note ${i}` }));
const iso = createIsolation({ env: 'test' });
iso.broker.define('notes.list', { access: 'read', owner: (n) => n.owner }, (cap) => notes.filter((n) => n.owner === cap.sub));
const cells = iso.cells({ module: MODULE, shards: 4, warmCells: 8, maxRequests: 1_000_000, log: () => {} });
const procs = iso.pool({ module: MODULE, size: 8, maxRequests: 1_000_000, log: () => {} });
const wasm = iso.wasm({ source: new URL('../test/fixtures/wasm-handlers.js', import.meta.url), instances: 16 });
await wasm.warm();
await cells.warm();
await procs.warm();

const app = createApp({
  env: 'production', secret: 'b'.repeat(48), allowedHosts: ['bench.local'], rateLimit: false,
  logger: { warn() {}, error: console.error },
  authenticate: (ctx) => ({ id: Number(ctx.req.headers.authorization.slice(7)) }),
});
app.get('/plain', {}, (ctx) => notes.filter((n) => n.owner === String(ctx.user.id)));
app.get('/cell-user', { isolate: { pool: cells, handler: 'listNotes', ops: ['notes.list'] } });
app.get('/cell-request', { isolate: { pool: cells, handler: 'listNotes', ops: ['notes.list'], fresh: true } });
app.get('/wasm-request', { isolate: { pool: wasm, handler: 'listNotes', ops: ['notes.list'] } });
app.get('/process-request', { isolate: { pool: procs, handler: 'listNotes', ops: ['notes.list'], fresh: true } });
const server = await app.listen(0);
const port = server.address().port;
const agent = new http.Agent({ keepAlive: true, maxSockets: 64 });
const req = (path, user) => new Promise((resolve, reject) => {
  const r = http.request({ host: '127.0.0.1', port, path, agent, headers: { host: 'bench.local', authorization: `Bearer ${user}` } }, (res) => {
    res.resume();
    res.on('end', () => (res.statusCode === 200 ? resolve() : reject(new Error(`${path}: ${res.statusCode}`))));
  });
  r.on('error', reject);
  r.end();
});
const pct = (a, p) => a.sort((x, y) => x - y)[Math.floor(a.length * p)].toFixed(2);

const rows = [];
for (const path of ['/plain', '/cell-user', '/cell-request', '/wasm-request', '/process-request']) {
  for (let i = 0; i < 50; i++) await req(path, i % 50); // warm-up
  await new Promise((r) => setTimeout(r, 1500)); // let pools refill
  const lat = [];
  const n = path === '/process-request' ? 150 : 400;
  for (let i = 0; i < n; i++) {
    const t0 = performance.now();
    await req(path, i % 50);
    lat.push(performance.now() - t0);
  }
  await new Promise((r) => setTimeout(r, 1500));
  const N = path === '/process-request' ? 300 : 2000;
  let i = 0;
  const t0 = performance.now();
  await Promise.all(Array.from({ length: 16 }, async () => { while (i < N) await req(path, i++ % 50); }));
  const rps = Math.round(N / ((performance.now() - t0) / 1000));
  rows.push({ path, 'p50 ms': pct(lat, 0.5), 'p99 ms': pct(lat, 0.99), 'req/s (16 concurrent)': rps });
}
console.table(rows);
server.close();
agent.destroy();
await iso.close();
