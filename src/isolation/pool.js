// Per-user sandbox pool.
// - Assigns pre-warmed processes to users; a sandbox once assigned is never reused for another user.
// - A compromised sandbox can see only that user's requests ("if breached, only its own data").
// - Discarded after a request-count cap or idle timeout (prevents persistence).
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
import { HttpError } from '../errors.js';
import { positiveInt } from '../ratelimit.js';
import { problems as collectProblems, didYouMean } from '../errors.js';
import { assertNoSecretsReadable, sandboxStatus, sanitizeLogText, minimalEnv } from './util.js';
import { remoteLauncher } from './remote.js';
import { startSandbox } from './child.js';

const RUNTIME = fileURLToPath(new URL('./runtime.js', import.meta.url));
const SRC_DIR = fileURLToPath(new URL('..', import.meta.url));
const POOL_KEYS = new Set(['module', 'allowRead', 'size', 'maxRequests', 'idleMs', 'timeoutMs', 'startTimeoutMs', 'maxMessageBytes', 'env', 'memoryLimitMb', 'logBytes', 'log', 'remote', 'unsafeLocal']);
let sandboxSeq = 0;
/** Messages nobody asked for that a sandbox may send (a call that ends late, an answer after its timeout). */
const MAX_STRAYS = 100;
const STRAY_BYTES = 64 * 1024; // a long one counts once more for each of these

export class SandboxPool {
  #opts;
  #issue;
  #startFailures = 0;
  #backoffUntil = 0;
  #backoffTimer = null;
  #broker;
  #onEvent;
  #idle = [];
  #bySession = new Map();
  #all = new Set();
  #reqSeq = 0;
  #closed = false;
  #sweeper;
  #launch;

  // production defaults to true: constructing a pool directly must not skip the production safeguards
  constructor(options, { issue, broker, onEvent, production = true }) {
    // every problem at once, each with its fix (src/errors.js)
    const problems = collectProblems('sandbox pool');
    for (const k of Object.keys(options)) {
      if (POOL_KEYS.has(k)) continue;
      const near = didYouMean(k, POOL_KEYS);
      problems.add(`unknown sandbox pool option "${k}"`, near ? `did you mean "${near}"?` : `known options: ${[...POOL_KEYS].join(', ')}`);
    }
    if (typeof options.module !== 'string' && !(options.module instanceof URL)) {
      problems.add('pool.module must be the handler file', "module: new URL('./handlers.js', import.meta.url)");
    }
    const modulePath = options.module instanceof URL ? fileURLToPath(options.module) : path.resolve(String(options.module));
    if (options.allowRead !== undefined && (!Array.isArray(options.allowRead) || options.allowRead.some((p) => typeof p !== 'string'))) {
      problems.add('pool.allowRead must be an array of paths', "allowRead: ['./data/templates']");
    }
    const extraRead = Array.isArray(options.allowRead) ? options.allowRead.filter((p) => typeof p === 'string').map((p) => path.resolve(p)) : [];
    problems.check(() => assertNoSecretsReadable([path.dirname(modulePath), ...extraRead], { warn: typeof options.log === 'function' ? options.log : undefined }), 'move the handler file (and allowRead paths) to a folder without secrets, such as ./sandbox');
    const int = (name, value, example) => problems.check(() => positiveInt(`pool.${name}`, value), `${name}: ${example}`).value;
    this.#opts = {
      modulePath,
      allowRead: [...new Set([SRC_DIR, path.dirname(modulePath), ...extraRead])],
      size: options.size ?? 2,
      maxRequests: int('maxRequests', options.maxRequests ?? 1_000, '1000'),
      idleMs: int('idleMs', options.idleMs ?? 300_000, '300_000'),
      timeoutMs: int('timeoutMs', options.timeoutMs ?? 5_000, '5000'),
      // how long a sandbox may take to load the handler module
      startTimeoutMs: int('startTimeoutMs', options.startTimeoutMs ?? 60_000, '60_000'),
      maxMessageBytes: int('maxMessageBytes', options.maxMessageBytes ?? 256 * 1024, '256 * 1024'),
      env: { ...minimalEnv(), ...(options.env ?? {}) },
      // Heap cap so a compromised sandbox cannot allocate unbounded memory and OOM the host.
      memoryLimitMb: int('memoryLimitMb', options.memoryLimitMb ?? 64, '64'),
      // Sandbox output is attacker-controlled: per-sandbox total cap + control-character stripping + prefix (prevents log injection and flooding)
      logBytes: int('logBytes', options.logBytes ?? 16 * 1024, '16 * 1024'),
      log: options.log ?? ((line) => process.stderr.write(`${line}\n`)),
    };
    // remote: socket path of the remote sandbox host (runs in a container with no network; src/isolation/remote.js)
    if (options.remote !== undefined && typeof options.remote !== 'string') problems.add('pool.remote must be a socket path', "remote: '/run/lootless/sandbox.sock'");
    if (production && !options.remote && options.unsafeLocal !== true) {
      problems.add(
        'local isolation is not a security boundary in production: the Node permission model does not stop malicious code. Run sandboxes on a remote sandbox host (remote: socketPath; see "Production: a sandbox host without a network" in docs/ISOLATION.md), or pass unsafeLocal: true to accept the risk',
        "remote: '/run/lootless/sandbox.sock'   (a sandbox host in a container without a network)\nor unsafeLocal: true   (accepting that a sandbox escape reaches this host)\nor the wasm tier, which needs neither: iso.wasm({ source })",
      );
    }
    if (typeof this.#opts.log !== 'function') problems.add('pool.log must be a function', 'log: (line) => logger.warn(line)');
    if (!Number.isSafeInteger(this.#opts.size) || this.#opts.size < 0) problems.add('pool.size must be a non-negative integer', 'size: 2');
    problems.done();
    this.#launch = options.remote ? remoteLauncher(options.remote) : null;
    this.#issue = issue;
    this.#broker = broker;
    this.#onEvent = onEvent;
    this.#refill();
    this.#sweeper = setInterval(() => this.#sweepIdle(), Math.min(this.#opts.idleMs, 30_000));
    this.#sweeper.unref();
  }

  /** Broker op access ('read' | 'write' | undefined), used to validate routes at definition time */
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
    return 'process';
  }

  /** Dispose of the sandbox assigned to a session (fresh sandboxes, transformers) */
  release(session) {
    const sb = this.#bySession.get(session);
    if (sb) this.#retire(sb);
  }

  /** Wait until all pre-warmed sandboxes are ready (for benchmarks/tests) */
  async warm() {
    await Promise.all(this.#idle.map((sb) => sb.ready));
  }

  get stats() {
    return { idle: this.#idle.length, assigned: this.#bySession.size, total: this.#all.size };
  }

  #spawn() {
    const execArgv = [
      '--permission',
      ...this.#opts.allowRead.map((p) => `--allow-fs-read=${p}`),
      `--max-old-space-size=${this.#opts.memoryLimitMb}`,
    ];
    // remote mode: execution flags are built by the sandbox host from its own config (execArgv computed here is not used)
    const child = this.#launch
      ? this.#launch('sandbox', this.#opts.modulePath)
      : startSandbox('sandbox', RUNTIME, [pathToFileURL(this.#opts.modulePath).href], { env: this.#opts.env, execArgv });
    const sb = { id: ++sandboxSeq, child, session: null, requests: 0, lastUsed: Date.now(), pending: new Map(), waiting: 0, dead: false, logLeft: this.#opts.logBytes, strays: 0 };
    for (const stream of [child.stdout, child.stderr]) stream.on('data', (chunk) => this.#log(sb, chunk));
    let startFailed;
    sb.ready = new Promise((resolve, reject) => {
      startFailed = reject;
      const onMsg = (m) => {
        if (m?.t === 'ready') {
          child.off('message', onMsg);
          resolve();
        }
      };
      child.on('message', onMsg);
      child.once('exit', (code) => reject(new Error(`sandbox exited during startup (code ${code})`)));
    });
    // a handler module whose top-level await never settles: requests assigned to it would wait for ever
    const startTimer = setTimeout(() => {
      this.#opts.log(`[sandbox#${sb.id}] did not start within ${this.#opts.startTimeoutMs}ms (pool.startTimeoutMs): stopped`);
      this.#kill(sb);
      // not left to its exit event, which a sandbox host that hangs never sends
      startFailed(new Error('sandbox did not start in time'));
      this.#onExit(sb);
    }, this.#opts.startTimeoutMs);
    startTimer.unref();
    sb.ready.then(() => {
      clearTimeout(startTimer);
      this.#startFailures = 0;
    }, () => {
      clearTimeout(startTimer);
      this.#startFailed();
    });
    child.on('message', (m, length) => {
      this.#onMessage(sb, m, length).catch(() => this.#kill(sb));
    });
    child.on('exit', () => this.#onExit(sb));
    child.on('error', () => this.#kill(sb));
    this.#all.add(sb);
    return sb;
  }

  #log(sb, chunk) {
    if (sb.logLeft <= 0) return;
    const text = chunk.toString('utf8', 0, Math.min(chunk.length, sb.logLeft));
    sb.logLeft -= chunk.length;
    // strip control characters (ANSI escapes, CR, etc.) to prevent fake log lines or terminal manipulation
    const clean = sanitizeLogText(text);
    for (const line of clean.split('\n')) if (line) this.#opts.log(`[sandbox#${sb.id}] ${line}`);
    if (sb.logLeft <= 0) this.#opts.log(`[sandbox#${sb.id}] (log limit reached; further output dropped)`);
  }

  // A handler module that fails to load (a syntax error, missing configuration) made the pool restart sandboxes in a
  // loop, about 20 processes a second with no requests. After 3 failed starts in a row: back off (0.5s doubling to 30s),
  // log once per streak, and answer requests with 503 meanwhile.
  #startFailed() {
    if (this.#closed) return;
    this.#startFailures++;
    if (this.#startFailures < 3) return;
    const delay = Math.min(30_000, 500 * 2 ** (this.#startFailures - 3));
    if (this.#startFailures === 3) this.#opts.log(`[lootless] sandboxes keep failing to start (${this.#opts.modulePath}); retrying with backoff, up to 30s`);
    this.#backoffUntil = Date.now() + delay;
    clearTimeout(this.#backoffTimer);
    this.#backoffTimer = setTimeout(() => this.#refill(), delay);
    this.#backoffTimer.unref?.();
  }

  #refill() {
    if (this.#closed) return;
    if (Date.now() < this.#backoffUntil) return;
    while (this.#idle.length < this.#opts.size) this.#idle.push(this.#spawn());
  }

  #acquire(session) {
    let sb = this.#bySession.get(session);
    if (sb && !sb.dead) return sb;
    sb = this.#idle.shift() ?? this.#spawn(); // cold start if the pool is empty
    sb.session = session;
    this.#bySession.set(session, sb);
    queueMicrotask(() => this.#refill());
    return sb;
  }

  /**
   * Run a handler in the sandbox.
   * user: the authenticated user. Only the id is passed to the sandbox (other user-object fields such as hashes or tokens are not).
   */
  async run({ user, session, handler, ops, request }) {
    if (this.#closed) throw new HttpError(503, 'Service unavailable');
    if (Date.now() < this.#backoffUntil && !this.#bySession.get(session)) throw new HttpError(503, 'Service unavailable');
    const sb = this.#acquire(session);
    // counted while it waits for the start: a session released meanwhile must not take the sandbox from this request
    sb.waiting++;
    try {
      await sb.ready;
    } catch {
      throw new HttpError(503, 'Service unavailable'); // it did not start (the log says why)
    } finally {
      sb.waiting--;
    }
    // the token lives as long as the request may (a broker call after a slow step must not find it expired)
    const cap = this.#issue({ sub: user.id, sid: session, ops, aud: 'data-broker', ttlMs: this.#opts.timeoutMs + 1_000 });
    const id = ++this.#reqSeq;
    sb.requests++;
    sb.lastUsed = Date.now();

    const result = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        // if unresponsive (infinite loop, etc.), discard the sandbox itself
        this.#onEvent({ type: 'sandbox_timeout', session });
        this.#kill(sb);
        reject(new HttpError(503, 'Service unavailable'));
      }, this.#opts.timeoutMs);
      sb.pending.set(id, { resolve, reject, timer });
      try {
        sb.child.send({ t: 'req', id, cap, payload: { handler, user: { id: user.id }, ...request } });
      } catch (e) {
        clearTimeout(timer);
        sb.pending.delete(id);
        reject(new HttpError(e?.code === 'ERR_LOOTLESS_FRAME' ? 413 : 503));
      }
    });

    try {
      return await result;
    } finally {
      if (sb.requests >= this.#opts.maxRequests || sb.retiring) this.#retire(sb); // retiring: the request may have ended without an answer
    }
  }

  async #onMessage(sb, m, length = 0) {
    // nothing asked for it: a sandbox that keeps sending such messages does it to keep this process busy
    if ((m?.t !== 'call' || sb.pending.size === 0) && !sb.pending.has(m?.id) && (sb.strays += 1 + length / STRAY_BYTES) > MAX_STRAYS) return this.#kill(sb);
    if (!m || typeof m !== 'object') return;
    if (m.t === 'res') {
      const p = sb.pending.get(m.id);
      if (!p) return;
      sb.pending.delete(m.id);
      clearTimeout(p.timer);
      // a sandbox retired while busy is killed once its last request finishes (found by an internal audit, 2026-12-18)
      if (sb.retiring && sb.pending.size === 0 && sb.waiting === 0) this.#kill(sb);
      if (m.ok) p.resolve(m.value);
      else {
        const status = sandboxStatus(m.status);
        p.reject(new HttpError(status, status < 500 ? 'Request failed' : undefined));
      }
      return;
    }
    if (m.t === 'call') {
      // No field sent by the sandbox is trusted. Scope is determined only by the signed cap and this sandbox's assigned session.
      let reply;
      try {
        if (JSON.stringify(m.args ?? null).length > this.#opts.maxMessageBytes) throw Object.assign(new Error('too large'), { status: 413 });
        const value = await this.#broker.call(m.cap, m.op, m.args, { expectSid: sb.session });
        reply = { t: 'ret', id: m.id, ok: true, value: value === undefined ? null : value };
      } catch (e) {
        const status = Number.isInteger(e?.status) ? e.status : 500;
        reply = { t: 'ret', id: m.id, ok: false, status, error: status < 500 ? e.reason ?? 'denied' : 'internal error' };
      }
      if (sb.dead) return;
      try {
        sb.child.send(reply);
      } catch (e) {
        // what the op returned does not become JSON (a BigInt from a database driver, a cycle): thrown from this handler
        // it ended the app's process
        this.#opts.log(`[lootless] broker op ${sanitizeLogText(String(m.op)).slice(0, 100)}: its result cannot be sent to the sandbox (${sanitizeLogText(String(e?.message)).slice(0, 200)})`);
        try {
          sb.child.send({ t: 'ret', id: m.id, ok: false, status: 500, error: 'internal error' });
        } catch {}
      }
    }
  }

  #retire(sb) {
    if (this.#bySession.get(sb.session) === sb) this.#bySession.delete(sb.session);
    if (sb.pending.size === 0 && sb.waiting === 0) this.#kill(sb);
    else sb.retiring = true;
  }

  #kill(sb) {
    if (sb.dead) return;
    sb.dead = true;
    sb.child.kill('SIGKILL');
  }

  #onExit(sb) {
    sb.dead = true;
    this.#all.delete(sb);
    this.#idle = this.#idle.filter((x) => x !== sb);
    if (this.#bySession.get(sb.session) === sb) this.#bySession.delete(sb.session);
    for (const p of sb.pending.values()) {
      clearTimeout(p.timer);
      p.reject(new HttpError(503, 'Service unavailable'));
    }
    sb.pending.clear();
    this.#refill();
  }

  #sweepIdle() {
    const now = Date.now();
    for (const sb of this.#bySession.values()) {
      if (now - sb.lastUsed > this.#opts.idleMs && sb.pending.size === 0) this.#retire(sb);
    }
  }

  async close() {
    this.#closed = true;
    clearInterval(this.#sweeper);
    clearTimeout(this.#backoffTimer);
    const exits = [...this.#all].map((sb) => new Promise((r) => (sb.dead && sb.child.exitCode !== null ? r() : sb.child.once('exit', r))));
    for (const sb of this.#all) this.#kill(sb);
    await Promise.all(exits);
  }
}
