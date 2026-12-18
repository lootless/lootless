// 엣지(호스트)를 여러 프로세스로 실행한다. 격리 모드에서 호스트 프로세스 하나가 병목이 되기 때문.
//
//   import { serveCluster } from 'lootless/cluster';
//   serveCluster(async () => { const app = createApp(...); ...; return app.listen(3000); }, { workers: 4 });
//
// 보안 메모:
// - 워커마다 capability 키와 샌드박스 풀을 따로 가진다. 키는 프로세스 밖으로 나가지 않는다.
// - 한 사용자가 여러 워커에 걸쳐 샌드박스를 여러 개 가질 수 있지만, 각 샌드박스는 여전히 그 사용자 전용이다.
// - 워커가 죽으면 다시 띄우되, 짧은 시간에 반복되면 중단한다 (크래시 루프 방지).
import cluster from 'node:cluster';
import { availableParallelism } from 'node:os';
import { positiveInt } from './ratelimit.js';

export function serveCluster(start, { workers = Math.max(1, Math.floor(availableParallelism() / 2)), maxRestartsPerMinute = 10, logger = console } = {}) {
  positiveInt('cluster.workers', workers);
  if (!cluster.isPrimary) {
    return Promise.resolve(start()).then(() => process.send?.({ t: 'lootless:ready' }));
  }
  const restarts = [];
  const ready = new Promise((resolve) => {
    let n = 0;
    cluster.on('message', (_w, m) => {
      if (m?.t === 'lootless:ready' && ++n === workers) resolve();
    });
  });
  for (let i = 0; i < workers; i++) cluster.fork();
  cluster.on('exit', (w, code, signal) => {
    if (w.exitedAfterDisconnect) return;
    const now = Date.now();
    restarts.push(now);
    while (restarts.length && now - restarts[0] > 60_000) restarts.shift();
    if (restarts.length > maxRestartsPerMinute) {
      logger.error?.(`[lootless] workers crashing repeatedly (${restarts.length}/min); not restarting`);
      return;
    }
    logger.warn?.(`[lootless] worker ${w.process.pid} exited (${signal ?? code}); restarting`);
    cluster.fork();
  });
  return ready;
}
