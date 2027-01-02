// Wasm tier (app side): each request runs in a QuickJS runtime inside a WebAssembly instance.
//
//   per request:   the instance starts from a snapshot taken after loading the file, and is put back to it when the
//                  request ends (no state survives the request; no Node APIs, timers, or I/O exist inside)
//   per instance:  separate linear memory, hard-capped at 64MB by the binary; in-flight requests never share one
//   per runner:    engines run in separate runner processes (wasm-runtime.js), locally forked or on the remote
//                  sandbox host (remote: socketPath), never in the app's main thread
//
// Compared with the process and cell tiers:
// - Dangerous APIs are absent by construction (allow-list), not sealed (deny-list): the only things inside are
//   ECMAScript built-ins, __input, and __call. There is nothing to audit when Node adds an API.
// - The capability token never leaves the app: runners ask for broker calls by op name and the app attaches the
//   token. Neither the sandbox nor the runner process ever holds one.
// - Cost: starting a request from the snapshot costs well under a millisecond, so per-request isolation is the default.
// Trade-offs: QuickJS is an interpreter (much slower than V8 for heavy compute), and handlers are one JavaScript file
// with no imports or Node APIs (pure-JS npm packages work once bundled into it). Only broker calls reach the outside.
import { fileURLToPath } from 'node:url';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { HttpError } from '../errors.js';
import { positiveInt } from '../ratelimit.js';
import { sandboxUser } from '../identity.js';
import { engineModule } from './wasm-engine.js';
import { remoteLauncher } from './remote.js';
import { startSandbox } from './child.js';
import { sourceReporter, logBudget, consoleLines, handlerNames, summarize } from './wasm-report.js';
import { sanitizeLogText, assertNoSecretsReadable } from './util.js';

export { ENGINE_SHA256 } from './wasm-engine.js';

// How long the engine may run without a word: past its CPU budget it stops itself (at worst after this long, on a busy
// machine), except inside one native call. Then the runner is asked, and stopped if it does not answer.
const ANSWER_MS = 1_000;
const START_MS = 60_000;
// The session whose request held a runner is refused for a while: it would hold the next one
const REFUSE_MS = 60_000;
const MAX_REFUSED = 10_000;
const MAX_EXPIRED = 1_000;
const OVERRUN_DECAY = 50; // ms forgotten a second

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
  #report;
  #emit;
  #emitOwn;
  #handlers = null; // Set of handler names, from the first runner that loaded the file
  #failure = null; // log lines of the last load failure reported by a runner
  #refused = new Map(); // session → until when
  #overruns = new Map(); // session → { sum: ms past its budgets, at }
  #expected = new Map(); // handler name → routes that use it

  // production defaults to true, as for the other pools
  constructor(options, { issue, broker, onEvent, production = true }) {
    for (const k of Object.keys(options)) if (!KEYS.has(k)) throw new Error(`[lootless] unknown wasm pool option "${k}"`);
    this.#sourcePath = options.source instanceof URL ? fileURLToPath(options.source) : path.resolve(String(options.source ?? ''));
    if (!existsSync(this.#sourcePath)) throw new Error(`[lootless] wasm.source not found: ${this.#sourcePath}`);
    this.#report = sourceReporter(this.#sourcePath, readFileSync(this.#sourcePath, 'utf8'));
    if (options.remote !== undefined && typeof options.remote !== 'string') throw new TypeError('[lootless] wasm.remote must be a socket path');
    if (options.log !== undefined && typeof options.log !== 'function') throw new TypeError('[lootless] wasm.log must be a function');
    assertNoSecretsReadable([path.dirname(this.#sourcePath)], { warn: options.log }); // the runner can read the handler directory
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
      maxMessageBytes: this.#o.maxMessageBytes,
    };
    // Two budgets: console output from sandboxes (attacker-controlled volume) cannot use up the one for the framework's
    // own lines (failures, limits, runner output), which stay visible while a payload floods its console
    this.#emit = logBudget(this.#o.log);
    this.#emitOwn = logBudget(this.#o.log);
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
      : startSandbox('wasm', this.#sourcePath, { config: this.#cfg, read: [path.dirname(this.#sourcePath)] });
    const runner = { index, child, pending: new Map(), expired: new Map(), dead: false, running: null, watch: null };
    const startTimer = setTimeout(() => child.kill('SIGKILL'), START_MS);
    startTimer.unref();
    for (const s of [child.stdout, child.stderr]) {
      s.on('data', (c) => {
        // runner output shares the sandbox log budget: a compromised runner could otherwise flood the log
        this.#emitOwn(sanitizeLogText(c.toString('utf8', 0, 4096)).split('\n').filter(Boolean).map((line) => `[wasm#${index}] ${line}`));
      });
    }
    runner.ready = new Promise((resolve, reject) => {
      const onMsg = (m) => {
        if (m?.t === 'ready') {
          child.off('message', onMsg);
          clearTimeout(startTimer);
          this.#onLoaded(runner, m);
          resolve();
        }
      };
      child.on('message', onMsg);
      child.once('exit', (code) => reject(new Error(`wasm runner exited during startup (code ${code})`)));
    });
    runner.ready.catch(() => {});
    child.on('message', (m) => {
      this.#onMessage(runner, m).catch(() => child.kill('SIGKILL'));
    });
    child.on('exit', () => {
      // stopped by this side, it is marked dead already
      if (!runner.dead && !this.#closed && runner.pending.size > 0) this.#onEvent({ type: 'wasm_runner_exited', sessions: [...new Set([...runner.pending.values()].map((p) => p.session))].slice(0, 100) });
      runner.dead = true;
      clearTimeout(startTimer);
      clearTimeout(runner.watch);
      for (const p of runner.pending.values()) {
        clearTimeout(p.timer);
        p.reject(new HttpError(503, 'Service unavailable'));
      }
      runner.pending.clear();
    });
    child.on('error', () => child.kill('SIGKILL'));
    return runner;
  }

  /** Wait until the runners are up. Rejects if the file did not load or a route names a handler it does not define. */
  async warm() {
    await Promise.all(this.#runners.map((r) => r.ready));
    const failed = this.#runners.find((r) => r.loadError);
    const problems = failed ? [this.#failureText(failed.loadError)] : this.#missing();
    if (problems.length) throw new Error(problems.join('\n'));
  }

  /** Called by the app for each route on this pool: a name the file does not define is reported when it loads. */
  expectHandler(name, where) {
    const routes = this.#expected.get(name) ?? [];
    routes.push(where);
    this.#expected.set(name, routes);
    if (this.#handlers) this.#logLines(this.#missing([name]));
  }

  #failureText(lines) {
    return `[lootless] wasm: ${this.#report.file} did not load: ${lines.join('\n')}`;
  }

  #missing(names = [...this.#expected.keys()]) {
    if (!this.#handlers) return [];
    const defined = summarize([...this.#handlers]);
    return names
      .filter((n) => !this.#handlers.has(n))
      .map((n) => `[lootless] wasm: ${this.#expected.get(n).join(', ')}: no handler "${n}" in ${this.#report.file} (defined: ${defined})`);
  }

  // Each runner loads the file when it starts. A runner whose load failed refuses requests (fail closed); the others,
  // and runners started later, are unaffected, so a load that failed on a busy machine does not disable the pool.
  // Reports are untrusted (the runner may be compromised): names are filtered and every line is sanitized and budgeted.
  #onLoaded(runner, m) {
    const top = consoleLines(m.logs).map((l) => `[lootless] wasm ${this.#report.file} (loading): ${l}`);
    if (top.length && !this.#handlers && !this.#failure) this.#emit(top);
    const names = m.error === undefined ? handlerNames(m.handlers) : null;
    if (names) {
      if (!this.#handlers) {
        this.#handlers = new Set(names);
        this.#logLines(this.#missing());
      }
      return;
    }
    runner.loadError = m.error === 'no_handlers'
      ? ['the file defines no handlers (const handlers = { name: async (ctx) => ... }, or a bundle built with --global-name=handlers)']
      : this.#report.format(typeof m.error === 'string' ? m.error : 'unknown error', [m.at === 'input' ? 'input' : 'handler']);
    const text = this.#failureText(runner.loadError);
    if (text !== this.#failure) {
      this.#failure = text;
      this.#emitOwn(text.split('\n'));
    }
  }

  #logLines(problems) {
    for (const p of problems) for (const line of p.split('\n')) this.#o.log(line);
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

  /** Every request already starts from the snapshot; nothing to release. */
  release() {}

  #pick() {
    const i = this.#next++ % this.#runners.length;
    if (this.#runners[i].dead) this.#runners[i] = this.#spawn(i);
    return this.#runners[i];
  }

  /** The engine starts to run for a request: if nothing more is heard from the runner, it is stopped. */
  #watch(runner, id) {
    clearTimeout(runner.watch);
    runner.running = id;
    runner.watch = setTimeout(() => this.#ask(runner, id), Math.max(this.#cfg.cpuMs * 20, 2_000));
    runner.watch.unref();
  }

  /** No word may also mean that the request waits for a broker call: asked, a runner that is not held answers. */
  #ask(runner, id) {
    const session = runner.pending.get(id)?.session ?? runner.expired.get(id);
    this.#send(runner, { t: 'ping' });
    runner.watch = setTimeout(() => {
      this.#emitOwn([`[lootless] wasm runner #${runner.index} does not answer (one long native call in a handler): stopped`]);
      this.#onEvent({ type: 'wasm_runner_stalled', session });
      if (session !== undefined) this.#refuse(session);
      runner.dead = true; // the next request starts another
      runner.child.kill('SIGKILL');
    }, ANSWER_MS);
    runner.watch.unref();
  }

  /**
   * A request came back that long after its CPU budget was spent: long native calls, during which the runner serves no
   * one else. A session's overruns add up (and are forgotten at OVERRUN_DECAY ms a second); past the limit it is refused.
   */
  #overran(session, ms) {
    if (session === undefined || !Number.isFinite(ms) || ms <= this.#cfg.cpuMs) return;
    const now = Date.now();
    const last = this.#overruns.get(session);
    const sum = (last ? Math.max(0, last.sum - ((now - last.at) / 1000) * OVERRUN_DECAY) : 0) + ms;
    this.#overruns.delete(session);
    if (sum <= Math.max(this.#cfg.cpuMs * 10, 1_000)) {
      this.#overruns.set(session, { sum, at: now });
      if (this.#overruns.size > MAX_REFUSED) this.#overruns.delete(this.#overruns.keys().next().value);
      return;
    }
    if (!(this.#refused.get(session) > now)) this.#onEvent({ type: 'wasm_limit', session, reason: 'held the runner past its cpu budget' });
    this.#refuse(session);
    // what it has waiting is not run either
    for (const runner of this.#runners) {
      const ids = [...runner.pending].filter(([, p]) => p.session === session).map(([id]) => id);
      if (ids.length) this.#send(runner, { t: 'drop', ids });
    }
  }

  #refuse(session) {
    this.#refused.delete(session);
    this.#refused.set(session, Date.now() + REFUSE_MS);
    if (this.#refused.size > MAX_REFUSED) this.#refused.delete(this.#refused.keys().next().value);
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

  async run({ user, session, handler, ops, request, label }) {
    const known = sandboxUser(user);
    if (this.#closed) throw new HttpError(503, 'Service unavailable');
    const until = this.#refused.get(session);
    if (until !== undefined) {
      if (until > Date.now()) throw new HttpError(503, 'Service unavailable');
      this.#refused.delete(session);
    }
    const runner = this.#pick();
    // A runner that never reports ready (hung, or a compromised sandbox host) must not hold requests forever
    let startTimer;
    await Promise.race([
      runner.ready,
      new Promise((_, reject) => {
        startTimer = setTimeout(() => reject(new HttpError(503, 'Service unavailable')), this.#cfg.timeoutMs);
      }),
    ]).finally(() => clearTimeout(startTimer));
    if (runner.loadError) throw new HttpError(500, 'Internal Server Error'); // logged when the runner loaded the file
    // The capability stays in this process: runners only see op names. No ops (a transformer): no token at all, and
    // broker calls are refused here without reaching the broker.
    const cap = ops.length ? this.#issue({ sub: known.id, sid: session, ops, aud: 'data-broker', ttlMs: this.#cfg.timeoutMs + 1_000 }) : null;
    const id = ++this.#seq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        runner.pending.delete(id);
        runner.expired.set(id, session); // whose it was, should it have held the runner
        if (runner.expired.size > MAX_EXPIRED) runner.expired.delete(runner.expired.keys().next().value);
        reject(new HttpError(503, 'Service unavailable'));
        if (!runner.dead && !runner.watch) this.#ask(runner, null); // it said nothing of this request: is it there?
      }, this.#cfg.timeoutMs + 1_000);
      runner.pending.set(id, { resolve, reject, timer, cap, session, handler, label: label === undefined ? null : sanitizeLogText(String(label)).slice(0, 100) });
      // ttl: the runner drops a request that waited past it in its queue instead of running it for nobody
      if (!this.#send(runner, { t: 'req', id, handler, user: known, request, ttl: this.#cfg.timeoutMs, deadline: Date.now() + this.#cfg.timeoutMs })) {
        clearTimeout(timer);
        runner.pending.delete(id);
        reject(new HttpError(503, 'Service unavailable'));
      }
    });
  }

  async #onMessage(runner, m) {
    if (!m || typeof m !== 'object') return;
    if (m.t === 'run') return this.#watch(runner, m.id);
    clearTimeout(runner.watch); // it answers
    runner.watch = null;
    const p = runner.pending.get(m.id);
    if (m.t === 'res') {
      this.#overran(p?.session ?? runner.expired.get(m.id), m.over);
      runner.expired.delete(m.id);
    }
    if (!p) return;
    if (m.t === 'call') {
      let reply;
      try {
        if (!p.cap) throw Object.assign(new Error('no capability'), { status: 403, reason: 'op_not_granted' });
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
      const tag = `[lootless] wasm ${String(p.handler).slice(0, 100)}${p.label ? ` (${p.label})` : ''}`;
      const out = consoleLines(m.logs).map((l) => `${tag}: ${l}`);
      const own = [];
      if (m.ok !== true && typeof m.error === 'string') {
        const [message, ...frames] = this.#report.format(m.error);
        own.push(`${tag} failed: ${message}`, ...frames);
      } else if (m.ok !== true && typeof m.limit === 'string') {
        own.push(`${tag} stopped at a limit (cpuMs, memoryLimitMb): ${sanitizeLogText(m.limit.slice(0, 80))}`);
      }
      if (out.length) this.#emit(out);
      if (own.length) this.#emitOwn(own);
      if (m.ok === true) p.resolve(m.value ?? null);
      else {
        if (typeof m.limit === 'string') this.#onEvent({ type: 'wasm_limit', session: p.session, reason: sanitizeLogText(m.limit.slice(0, 80)) });
        p.reject(new HttpError(m.status === 503 ? 503 : 500));
      }
    }
  }

  async close() {
    this.#closed = true;
    await Promise.all(this.#runners.map((r) => (r.dead ? null : new Promise((done) => { r.child.once('exit', done); r.child.kill('SIGKILL'); }))));
  }
}
