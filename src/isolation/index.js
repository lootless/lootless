import { CapabilityIssuer, CapabilityVerifier } from './capability.js';
import { Broker } from './broker.js';
import { SandboxPool } from './pool.js';
import { CellPool } from './cells.js';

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
    /** 프로세스 등급: 사용자당 OS 프로세스. 결제·개인정보 등 높은 보증이 필요한 라우트용. */
    pool(options) {
      const p = new SandboxPool(options, { issue: (c) => issuer.issue(c), broker, onEvent });
      pools.add(p);
      return p;
    },
    /** 셀 등급: 샤드 프로세스 안의 사용자별 V8 isolate. 약 4배 가볍고 빠르지만 경계가 한 단계 약하다. */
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
