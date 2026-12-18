// Type declarations for "lootless/cluster" (src/cluster.js). Hand-written; keep in sync with the runtime.
import type { Logger } from './index.js';

export interface ClusterOptions {
  /** Worker processes. Default half the available parallelism (at least 1). */
  workers?: number;
  /** Stop restarting workers after this many crashes within a minute. Default 10. */
  maxRestartsPerMinute?: number;
  /** Default console. */
  logger?: Logger;
}

/**
 * Run `start` in several worker processes (each with its own keys and sandbox pools) and restart crashed workers.
 * In the primary, resolves once every worker's `start` has resolved; in a worker, once its own `start` has.
 *   serveCluster(async () => { const app = createApp({ ... }); return app.listen(3000); }, { workers: 4 });
 */
export declare function serveCluster(start: () => unknown, options?: ClusterOptions): Promise<void>;
