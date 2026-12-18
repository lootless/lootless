import { CapabilityIssuer, CapabilityVerifier } from './capability.js';
import { Broker } from './broker.js';
import { SandboxPool } from './pool.js';
import { CellPool } from './cells.js';

/**
 * Create the isolation layer.
 *
 *   const iso = createIsolation();
 *   iso.broker.define('notes.list', {}, (cap) => db.notes.filter((n) => n.owner === cap.sub));
 *   const pool = iso.pool({ module: new URL('./handlers.js', import.meta.url) });
 *   app.get('/notes', { isolate: { pool, handler: 'list', ops: ['notes.list'] } });
 */
export function createIsolation({ capability = {}, onEvent = () => {} } = {}) {
  // The broker lives in this process (trust zone), so the default is HMAC. Use 'ed25519' if the broker is deployed separately.
  const { mode = 'hmac', ttlMs, rotateMs, clockSkewMs, maxUses } = capability;
  const issuer = new CapabilityIssuer({ mode, ttlMs, rotateMs });
  const verifier = new CapabilityVerifier(() => issuer.verificationKeys(), { mode, clockSkewMs, maxUses });
  const broker = new Broker({ verifier, onEvent });
  const pools = new Set();
  return {
    broker,
    issuer,
    /** Process tier: one OS process per user. For routes needing high assurance, such as payments or personal data. */
    pool(options) {
      const p = new SandboxPool(options, { issue: (c) => issuer.issue(c), broker, onEvent });
      pools.add(p);
      return p;
    },
    /** Cell tier: per-user V8 isolate inside a shard process. About 4x lighter and faster, but the boundary is one level weaker. */
    cells(options) {
      const p = new CellPool(options, { issue: (c) => issuer.issue(c), broker, onEvent });
      pools.add(p);
      return p;
    },
    async close() {
      await Promise.all([...pools].map((p) => p.close()));
    },
  };
}

export { SandboxPool } from './pool.js';
export { CellPool } from './cells.js';
export { startSandboxHost } from './remote.js';
export { Broker, BrokerError } from './broker.js';
export { CapabilityIssuer, CapabilityVerifier, CapabilityError } from './capability.js';
