// Run the edge (host) as multiple processes, because a single host process becomes a bottleneck in isolation mode.
//
//   import { serveCluster } from 'lootless/cluster';
//   serveCluster(async () => { const app = createApp(...); ...; return app.listen(3000); }, { workers: 4 });
//
// Security notes:
// - Each worker has its own capability key and sandbox pool. Keys never leave the process.
// - One user may have several sandboxes across workers, but each sandbox is still dedicated to that user.
// - Restart a worker when it dies, but stop if it keeps dying within a short time (prevents crash loops).
import cluster from 'node:cluster';
import { availableParallelism } from 'node:os';
import { positiveInt, checkKeys } from './ratelimit.js';

export function serveCluster(start, options = {}) {
  checkKeys('cluster', options, new Set(['workers', 'maxRestartsPerMinute', 'logger']));
  const { workers = Math.max(1, Math.floor(availableParallelism() / 2)), maxRestartsPerMinute = 10, logger = console } = options;
  positiveInt('cluster.workers', workers);
  positiveInt('cluster.maxRestartsPerMinute', maxRestartsPerMinute);
  if (!cluster.isPrimary) {
    return Promise.resolve(start()).then(() => process.send?.({ t: 'lootless:ready' }));
  }
  const restarts = [];
  let giveUp;
  const ready = new Promise((resolve, reject) => {
    giveUp = reject;
    let n = 0;
    cluster.on('message', (_w, m) => {
      if (m?.t === 'lootless:ready' && ++n === workers) resolve();
    });
  });
  ready.catch(() => {}); // awaited or not, giving up only sets the exit code; healthy workers keep serving
  for (let i = 0; i < workers; i++) cluster.fork();
  cluster.on('exit', (w, code, signal) => {
    if (w.exitedAfterDisconnect) return;
    const now = Date.now();
    restarts.push(now);
    while (restarts.length && now - restarts[0] > 60_000) restarts.shift();
    if (restarts.length > maxRestartsPerMinute) {
      logger.error?.(`[lootless] workers crashing repeatedly (${restarts.length}/min); not restarting`);
      // exit non-zero once the last worker is gone, so supervisors (systemd, Docker on-failure) restart the service
      process.exitCode = 1;
      giveUp(new Error('[lootless] workers crashing repeatedly; not restarting'));
      return;
    }
    logger.warn?.(`[lootless] worker ${w.process.pid} exited (${signal ?? code}); restarting`);
    cluster.fork();
  });
  return ready;
}
