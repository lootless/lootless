import { randomUUID } from 'node:crypto';
import { checkKeys } from '../ratelimit.js';

/** Only these say "not production": anything else (staging, prod, a typo) gets production's safeguards. */
const LOCAL_ENVS = new Set(['development', 'test']);
const ISOLATION_KEYS = new Set(['capability', 'onEvent', 'env', 'vault']);
const CAPABILITY_KEYS = new Set(['mode', 'ttlMs', 'rotateMs', 'clockSkewMs', 'maxUses']);
import { CapabilityIssuer, CapabilityVerifier } from './capability.js';
import { Broker } from './broker.js';
import { SandboxPool } from './pool.js';
import { CellPool } from './cells.js';
import { WasmPool } from './wasm.js';

/**
 * Create the isolation layer.
 *
 *   const iso = createIsolation();
 *   iso.broker.define('notes.list', { access: 'read', owner: (n) => n.owner }, (cap) => db.notes.filter((n) => n.owner === cap.sub));
 *   const pool = iso.pool({ module: new URL('./handlers.js', import.meta.url) });
 *   app.get('/notes', { isolate: { pool, handler: 'list', ops: ['notes.list'] } });
 */
export function createIsolation(options = {}) {
  checkKeys('createIsolation', options, ISOLATION_KEYS); // a typo in security config is fatal, not ignored
  const { capability = {}, onEvent = () => {}, env = process.env.NODE_ENV ?? 'production', vault = null } = options;
  checkKeys('capability', capability, CAPABILITY_KEYS);
  // The broker lives in this process (trust zone), so the default is HMAC. Use 'ed25519' if the broker is deployed separately.
  const { mode = 'hmac', ttlMs, rotateMs, clockSkewMs, maxUses } = capability;
  const issuer = new CapabilityIssuer({ mode, ttlMs, rotateMs });
  const verifier = new CapabilityVerifier(() => issuer.verificationKeys(), { mode, clockSkewMs, maxUses });
  if (vault !== null && typeof vault?.for !== 'function') throw new TypeError('[lootless] createIsolation: vault must come from createVault()');
  const broker = new Broker({ verifier, onEvent, vault });
  const pools = new Set();
  // Like the app, production is the default: local (non-remote) isolation must then be acknowledged with unsafeLocal.
  const deps = { issue: (c) => issuer.issue(c), broker, onEvent, production: !LOCAL_ENVS.has(env) };
  const pool = (options) => {
    const p = new SandboxPool(options, deps);
    pools.add(p);
    return p;
  };
  const cells = (options) => {
    const p = new CellPool(options, deps);
    pools.add(p);
    return p;
  };
  const wasm = (options) => {
    const p = new WasmPool(options, deps);
    pools.add(p);
    return p;
  };
  return {
    broker,
    issuer,
    /** Process tier: one OS process per user. For routes needing high assurance, such as payments or personal data. */
    pool,
    /** Cell tier: per-user V8 isolate inside a shard process. About 4x lighter and faster, but the boundary is one level weaker. */
    cells,
    /**
     * Wasm tier: every request starts from a snapshot of the loaded file, in a 64MB-capped WebAssembly instance. Dangerous APIs are
     * absent by construction and the capability never enters the sandbox. Handlers are plain JavaScript (no imports).
     *   const w = iso.wasm({ source: new URL('./handlers.wasm.js', import.meta.url) });
     */
    wasm,
    /**
     * Transformer: interpret data written by *other* users (markdown, YAML, rich text, images) with no capability at all,
     * in a fresh sandbox per call. A stored (second-order) payload that triggers a parser bug can then only corrupt
     * the output of that one call: it holds no capability, cannot persist to later calls, and (with the OS layer)
     * has no network.
     *
     * With source (a wasm handler file, pure-JS parsers bundled in), it runs on the wasm tier: no Node APIs at all,
     * every call starts from the loaded file's snapshot, memory corruption in the parser stays in WebAssembly memory,
     * and a call costs about as much as a wasm request. With module, it runs on the cell (or process) tier, for
     * parsers that need Node.
     *
     *   const md = iso.transformer({ source: new URL('./render.wasm.js', import.meta.url) });
     *   const html = await md.run('renderMarkdown', comment.text);
     */
    transformer({ tier, ...options }) {
      tier ??= options.source !== undefined ? 'wasm' : 'cell';
      if (tier !== 'cell' && tier !== 'process' && tier !== 'wasm') throw new TypeError("[lootless] transformer tier must be 'wasm', 'cell', or 'process'");
      const p = tier === 'wasm' ? wasm(options) : tier === 'cell' ? cells(options) : pool(options);
      return {
        pool: p,
        warm: () => p.warm(),
        async run(handler, input) {
          const session = `transform:${randomUUID()}`;
          try {
            return await p.run({ user: { id: 'transform' }, session, handler, ops: [], request: { body: input } });
          } finally {
            p.release(session);
          }
        },
      };
    },
    async close() {
      await Promise.all([...pools].map((p) => p.close()));
    },
  };
}

export { SandboxPool } from './pool.js';
export { CellPool } from './cells.js';
export { WasmPool, ENGINE_SHA256 } from './wasm.js';
export { startSandboxHost } from './remote.js';
export { Broker, BrokerError } from './broker.js';
export { dbAdapters } from './resource.js';
export { CapabilityIssuer, CapabilityVerifier, CapabilityError } from './capability.js';
