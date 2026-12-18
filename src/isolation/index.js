import { CapabilityIssuer, CapabilityVerifier } from './capability.js';
import { Broker } from './broker.js';
import { SandboxPool } from './pool.js';

/**
 * 격리 계층 생성.
 *
 *   const iso = createIsolation();
 *   iso.broker.define('notes.list', {}, (cap) => db.notes.filter((n) => n.owner === cap.sub));
 *   const pool = iso.pool({ module: new URL('./handlers.js', import.meta.url) });
 *   app.get('/notes', { isolate: { pool, handler: 'list', ops: ['notes.list'] } });
 */
export function createIsolation({ capability = {}, onEvent = () => {} } = {}) {
  // 브로커가 이 프로세스(신뢰 영역) 안에 있으므로 기본은 HMAC. 브로커를 분리 배포하면 'ed25519'.
  const { mode = 'hmac', ttlMs, rotateMs, clockSkewMs, maxUses } = capability;
  const issuer = new CapabilityIssuer({ mode, ttlMs, rotateMs });
  const verifier = new CapabilityVerifier(() => issuer.verificationKeys(), { mode, clockSkewMs, maxUses });
  const broker = new Broker({ verifier, onEvent });
  const pools = new Set();
  return {
    broker,
    issuer,
    pool(options) {
      const p = new SandboxPool(options, { issue: (c) => issuer.issue(c), broker, onEvent });
      pools.add(p);
      return p;
    },
    async close() {
      await Promise.all([...pools].map((p) => p.close()));
    },
  };
}

export { SandboxPool } from './pool.js';
export { Broker, BrokerError } from './broker.js';
export { CapabilityIssuer, CapabilityVerifier, CapabilityError } from './capability.js';
