import { HttpError } from '../errors.js';
import { randomUUID } from 'node:crypto';
import { checkKeys } from '../ratelimit.js';
import { eventSink } from '../events.js';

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
/** A result from a sandbox, without own __proto__ / constructor / prototype keys (Object.assign or a merge would pollute). */
function withoutPollutionKeys(value) {
  // at any depth (a copy that stopped at 64 levels returned what was below as it was), so not by recursion
  const holder = {}; // the last pushed is copied first: keys go in reversed, to come out in their order
  const queue = [[holder, 'value', value]];
  while (queue.length) {
    const [to, key, v] = queue.pop();
    if (v === null || typeof v !== 'object') {
      to[key] = v;
      continue;
    }
    const copy = Array.isArray(v) ? new Array(v.length) : {};
    to[key] = copy;
    for (const k of Object.keys(v).reverse()) if (k !== '__proto__' && k !== 'constructor' && k !== 'prototype') queue.push([copy, k, v[k]]);
  }
  return holder.value;
}

export function createIsolation(options = {}) {
  checkKeys('createIsolation', options, ISOLATION_KEYS); // a typo in security config is fatal, not ignored
  const { capability = {}, onEvent: listener = () => {}, env = process.env.NODE_ENV ?? 'production', vault = null } = options;
  const onEvent = eventSink(listener);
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
     *   const md = iso.transformer({ source: new URL('./render.wasm.js', import.meta.url), output: 'string' });
     *   const html = await md.run('renderMarkdown', comment.text);   // untrusted: sanitize before showing
     */
    transformer({ tier, maxInputBytes = 1024 * 1024, output = 'json', handlers, ...options }) {
      tier ??= options.source !== undefined ? 'wasm' : 'cell';
      if (tier !== 'cell' && tier !== 'process' && tier !== 'wasm') throw new TypeError("[lootless] transformer tier must be 'wasm', 'cell', or 'process'");
      if (!Number.isSafeInteger(maxInputBytes) || maxInputBytes < 1) throw new TypeError('[lootless] transformer.maxInputBytes must be a positive integer');
      if (output !== 'json' && output !== 'string') throw new TypeError("[lootless] transformer.output must be 'json' or 'string'");
      if (handlers !== undefined && (!Array.isArray(handlers) || handlers.some((h) => typeof h !== 'string'))) throw new TypeError('[lootless] transformer.handlers must be an array of handler names');
      const p = tier === 'wasm' ? wasm(options) : tier === 'cell' ? cells(options) : pool(options);
      for (const h of handlers ?? []) p.expectHandler?.(h, 'transformer'); // a typo is reported when the file loads
      return {
        pool: p,
        warm: () => p.warm(),
        /**
         * The result is whatever the parser produced from someone else's data: treat it as untrusted (escape or
         * sanitize HTML before showing it). label (e.g. a comment id) tags its log lines.
         */
        async run(handler, input, { label } = {}) {
          // JSON only, and bounded: a huge input made the runner run out of memory, failing other callers' calls too
          let json;
          try {
            json = input === undefined ? 'null' : JSON.stringify(input); // no input: null
          } catch {
            json = undefined;
          }
          if (json === undefined) throw new TypeError('[lootless] transformer input must be JSON (strings, numbers, booleans, null, arrays, plain objects)');
          if (Buffer.byteLength(json) > maxInputBytes) throw new HttpError(413, 'Payload too large');
          const session = `transform:${randomUUID()}`;
          let result;
          try {
            result = await p.run({ user: { id: 'transform' }, session, handler, ops: [], request: { body: JSON.parse(json) }, label });
          } finally {
            p.release(session);
          }
          if (output === 'string' && typeof result !== 'string') throw new HttpError(500, 'Internal Server Error');
          return withoutPollutionKeys(result);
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
