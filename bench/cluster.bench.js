// 멀티 프로세스 엣지 처리량 측정. 실행: node bench/cluster.bench.js
// 주 프로세스는 부하 생성기 역할만 한다. 워커 수(W)를 바꿔 가며 plain/isolated 처리량을 비교.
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
    await throughput('/plain', 5, 16); // 워밍업
    await throughput('/iso', 50, 16);
    const plain = await throughput('/plain', 50);
    const iso5 = await throughput('/iso', 5);
    const iso50 = await throughput('/iso', 50);
    rows.push({ 워커: w, 'plain req/s': plain, 'isolated (사용자 5) req/s': iso5, 'isolated (사용자 50) req/s': iso50, 'isolated/plain': `${Math.round((iso50 / plain) * 100)}%` });
    // 재시작 핸들러를 먼저 떼고 종료 (샌드박스 자식은 IPC 끊김으로 스스로 종료)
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
    const iso = createIsolation();
    iso.broker.define('notes.list', {}, (cap) => notes.filter((n) => n.owner === cap.sub));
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
