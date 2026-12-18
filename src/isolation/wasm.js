// Wasm tier (app side): each request runs in a fresh QuickJS runtime inside a WebAssembly instance.
//
//   per request:   new JSRuntime (no state survives the request; no Node APIs, timers, or I/O exist inside)
//   per instance:  separate linear memory, hard-capped at 64MB by the binary; in-flight requests never share one
//   per runner:    engines run in separate runner processes (wasm-runtime.js), locally forked or on the remote
//                  sandbox host (remote: socketPath), never in the app's main thread
//
// Compared with the process and cell tiers:
// - Dangerous APIs are absent by construction (allow-list), not sealed (deny-list): the only things inside are
//   ECMAScript built-ins, __input, and __call. There is nothing to audit when Node adds an API.
// - The capability token never leaves the app: runners ask for broker calls by op name and the app attaches the
//   token. Neither the sandbox nor the runner process ever holds one.
// - Cost: a fresh runtime per request costs well under a millisecond, so per-request isolation is the default.
// Trade-offs: QuickJS is an interpreter (much slower than V8 for heavy compute), and handlers are plain
// JavaScript with no imports, Node APIs, or npm packages. Only broker calls reach the outside.
import { fork } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { HttpError } from '../errors.js';
import { positiveInt } from '../ratelimit.js';
import { engineModule } from './wasm-engine.js';
import { remoteLauncher } from './remote.js';
import { minimalEnv, sanitizeLogText, assertNoSecretsReadable } from './util.js';

export { ENGINE_SHA256 } from './wasm-engine.js';

const RUNTIME = fileURLToPath(new URL('./wasm-runtime.js', import.meta.url));
const SRC_DIR = fileURLToPath(new URL('..', import.meta.url));
const KEYS = new Set(['source', 'runners', 'instances', 'memoryLimitMb', 'cpuMs', 'timeoutMs', 'recycleAfter', 'maxMessageBytes', 'remote', 'log', 'unsafeLocal']);

export class WasmPool {
  #o;
  #cfg;
  #sourcePath;
  #issue;
  #broker;
  #onEvent;
  #launch;
  #runners;
  #next = 0;
  #seq = 0;
  #closed = false;

  // production defaults to true, as for the other pools
  constructor(options, { issue, broker, onEvent, production = true }) {
    for (const k of Object.keys(options)) if (!KEYS.has(k)) throw new Error(`[lootless] unknown wasm pool option "${k}"`);
    this.#sourcePath = options.source instanceof URL ? fileURLToPath(options.source) : path.resolve(String(options.source ?? ''));
    if (!existsSync(this.#sourcePath)) throw new Error(`[lootless] wasm.source not found: ${this.#sourcePath}`);
    assertNoSecretsReadable([path.dirname(this.#sourcePath)]); // the runner can read the handler directory
    if (options.remote !== undefined && typeof options.remote !== 'string') throw new TypeError('[lootless] wasm.remote must be a socket path');
    if (options.log !== undefined && typeof options.log !== 'function') throw new TypeError('[lootless] wasm.log must be a function');
    this.#o = {
      runners: positiveInt('wasm.runners', options.runners ?? 2),
      maxMessageBytes: positiveInt('wasm.maxMessageBytes', options.maxMessageBytes ?? 256 * 1024),
      log: options.log ?? ((line) => process.stderr.write(`${line}\n`)),
    };
    this.#cfg = {
      instances: positiveInt('wasm.instances', options.instances ?? 8),
      memoryLimit: positiveInt('wasm.memoryLimitMb', options.memoryLimitMb ?? 16) * 2 ** 20,
      cpuMs: positiveInt('wasm.cpuMs', options.cpuMs ?? 100),
      timeoutMs: positiveInt('wasm.timeoutMs', options.timeoutMs ?? 5_000),
      recycleAfter: positiveInt('wasm.recycleAfter', options.recycleAfter ?? 1_000),
    };
    if (this.#cfg.memoryLimit >= 64 * 2 ** 20) throw new Error('[lootless] wasm.memoryLimitMb must be below the 64MB instance cap');
    engineModule(); // verify the engine hash at startup (the runner verifies it again before use)
    this.#issue = issue;
    this.#broker = broker;
    this.#onEvent = onEvent;
    this.#launch = options.remote ? remoteLauncher(options.remote) : null;
    // Local runners are Node processes under the permission model, which is not a boundary: in production they belong
    // on the network-less sandbox host, as for the other tiers.
    if (production && !options.remote && options.unsafeLocal !== true) throw new Error('[lootless] local wasm runners in production: run them on the remote sandbox host (remote: socketPath), or pass unsafeLocal: true to accept the risk');
    this.#runners = Array.from({ length: this.#o.runners }, (_, i) => this.#spawn(i));
  }

  #spawn(index) {
    const child = this.#launch
      ? this.#launch('wasm', this.#sourcePath, this.#cfg)
      : fork(RUNTIME, [pathToFileURL(this.#sourcePath).href, JSON.stringify(this.#cfg)], {
          env: minimalEnv(),
          execArgv: ['--permission', `--allow-fs-read=${SRC_DIR}`, `--allow-fs-read=${path.dirname(this.#sourcePath)}`, '--max-old-space-size=256'],
          serialization: 'json',
          stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
        });
    const runner = { index, child, pending: new Map(), dead: false };
    for (const s of [child.stdout, child.stderr]) {
      s.on('data', (c) => {
        for (const line of sanitizeLogText(c.toString('utf8', 0, 4096)).split('\n')) if (line) this.#o.log(`[wasm#${index}] ${line}`);
      });
    }
    runner.ready = new Promise((resolve, reject) => {
      const onMsg = (m) => {
        if (m?.t === 'ready') {
          child.off('message', onMsg);
          resolve();
        }
      };
      child.on('message', onMsg);
      child.once('exit', (code) => reject(new Error(`wasm runner exited during startup (code ${code})`)));
    });
    runner.ready.catch(() => {});
    child.on('message', (m) => this.#onMessage(runner, m));
    child.on('exit', () => {
      runner.dead = true;
      for (const p of runner.pending.values()) {
        clearTimeout(p.timer);
        p.reject(new HttpError(503, 'Service unavailable'));
      }
      runner.pending.clear();
    });
    child.on('error', () => child.kill('SIGKILL'));
    return runner;
  }

  async warm() {
    await Promise.all(this.#runners.map((r) => r.ready));
  }

  accessOf(op) {
    return this.#broker.accessOf(op);
  }

  /** For permission reports: { access, scope, resource? } of a granted op, the tier, and every op the broker knows */
  describeOp(op) {
    return this.#broker.describe(op);
  }

  opNames() {
    return this.#broker.names();
  }

  get tier() {
    return 'wasm';
  }

  /** Every request already gets a fresh runtime; nothing to release. */
  release() {}

  #pick() {
    const i = this.#next++ % this.#runners.length;
    if (this.#runners[i].dead) this.#runners[i] = this.#spawn(i);
    return this.#runners[i];
  }

  #send(runner, msg) {
    if (runner.dead || !runner.child.connected) return false;
    try {
      runner.child.send(msg);
      return true;
    } catch {
      return false;
    }
  }

  async run({ user, session, handler, ops, request }) {
    if (this.#closed) throw new HttpError(503, 'Service unavailable');
    const runner = this.#pick();
    await runner.ready;
    // The capability stays in this process: runners only see op names.
    const cap = this.#issue({ sub: user.id, sid: session, ops, aud: 'data-broker' });
    const id = ++this.#seq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        runner.pending.delete(id);
        reject(new HttpError(503, 'Service unavailable'));
      }, this.#cfg.timeoutMs + 1_000);
      runner.pending.set(id, { resolve, reject, timer, cap, session });
      if (!this.#send(runner, { t: 'req', id, handler, user: { id: user.id }, request })) {
        clearTimeout(timer);
        runner.pending.delete(id);
        reject(new HttpError(503, 'Service unavailable'));
      }
    });
  }

  async #onMessage(runner, m) {
    if (!m || typeof m !== 'object') return;
    const p = runner.pending.get(m.id);
    if (!p) return;
    if (m.t === 'call') {
      let reply;
      try {
        if (typeof m.args !== 'string' || m.args.length > this.#o.maxMessageBytes) throw Object.assign(new Error('too large'), { status: 413, reason: 'too_large' });
        const value = await this.#broker.call(p.cap, m.op, JSON.parse(m.args), { expectSid: p.session });
        reply = { t: 'ret', id: m.id, callId: m.callId, ok: true, data: JSON.stringify(value === undefined ? null : value) };
      } catch (e) {
        const denied = Number.isInteger(e?.status) && e.status < 500;
        reply = { t: 'ret', id: m.id, callId: m.callId, ok: false, data: denied ? e.reason ?? 'denied' : 'internal error' };
      }
      this.#send(runner, reply);
    } else if (m.t === 'res') {
      runner.pending.delete(m.id);
      clearTimeout(p.timer);
      if (m.ok === true) p.resolve(m.value ?? null);
      else {
        if (m.limit) this.#onEvent({ type: 'wasm_limit', session: p.session, reason: String(m.limit).slice(0, 80) });
        p.reject(new HttpError(m.status === 503 ? 503 : 500));
      }
    }
  }

  async close() {
    this.#closed = true;
    await Promise.all(this.#runners.map((r) => (r.dead ? null : new Promise((done) => { r.child.once('exit', done); r.child.kill('SIGKILL'); }))));
  }
}
