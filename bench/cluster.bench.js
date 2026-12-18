// Multi-process edge throughput benchmark. Run: node bench/cluster.bench.js
// The primary process only generates load. Compares plain/isolated throughput across worker counts (W).
import cluster from 'node:cluster';
import http from 'node:http';
import { performance } from 'node:perf_hooks';
import { createApp } from '../src/index.js';
import { createIsolation } from '../src/isolation/index.js';
import { serveCluster } from '../src/cluster.js';

const PORT = 39_871;

if (cluster.isPrimary) {
  const counts = (process.env.WORKERS ?? '1,2,4,6').split(',').map(Number);
  const N = Number(process.env.N ?? 20_000);
  let agent;
  const req = (path, user) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: '127.0.0.1', port: PORT, path, agent, headers: { host: 'bench.local', authorization: `Bearer ${user}` } }, (res) => {
        res.resume();
        res.on('end', () => (res.statusCode === 200 ? resolve() : reject(new Error(`status ${res.statusCode}`))));
      });
      r.on('error', reject);
      r.end();
    });
  const throughput = async (path, users, conc = 64) => {
    let i = 0;
    const t0 = performance.now();
    await Promise.all(Array.from({ length: conc }, async () => {
      while (i < N) await req(path, i++ % users);
    }));
    return Math.round(N / ((performance.now() - t0) / 1000));
  };

  const rows = [];
  for (const w of counts) {
    agent = new http.Agent({ keepAlive: true, maxSockets: 128 });
    await serveCluster(() => {}, { workers: w, logger: { warn() {}, error: console.error } });
    await throughput('/plain', 5, 16); // warm-up
    await throughput('/iso', 50, 16);
    const plain = await throughput('/plain', 50);
    const iso5 = await throughput('/iso', 5);
    const iso50 = await throughput('/iso', 50);
    rows.push({ workers: w, 'plain req/s': plain, 'isolated (5 users) req/s': iso5, 'isolated (50 users) req/s': iso50, 'isolated/plain': `${Math.round((iso50 / plain) * 100)}%` });
    // detach the restart handler before exiting (sandbox children exit on their own when IPC disconnects)
    cluster.removeAllListeners('exit');
    cluster.removeAllListeners('message');
    agent.destroy();
    await Promise.all(Object.values(cluster.workers).map((wk) => new Promise((r) => { wk.once('exit', r); wk.process.kill(); })));
    await new Promise((r) => setTimeout(r, 1000));
  }
  console.table(rows);
  process.exit(0);
} else {
  serveCluster(async () => {
    const notes = Array.from({ length: 20 }, (_, i) => ({ id: i, owner: String(i % 5), text: `note ${i}` }));
    const iso = createIsolation({ env: 'test' });
    iso.broker.define('notes.list', { access: 'read', owner: (n) => n.owner }, (cap) => notes.filter((n) => n.owner === cap.sub));
    const pool = iso.pool({ module: new URL('../test/fixtures/handlers.js', import.meta.url), size: 2, maxRequests: 1_000_000 });
    await pool.warm();
    const app = createApp({
      env: 'production', secret: 'b'.repeat(48), allowedHosts: ['bench.local'], rateLimit: false,
      logger: { warn() {}, error: console.error },
      authenticate: (ctx) => ({ id: Number(ctx.req.headers.authorization.slice(7)) }),
    });
    app.get('/plain', {}, (ctx) => notes.filter((n) => n.owner === String(ctx.user.id)));
    app.get('/iso', { isolate: { pool, handler: 'listNotes', ops: ['notes.list'] } });
    return app.listen(PORT);
  });
}
