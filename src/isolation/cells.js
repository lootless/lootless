// Cell tier isolation: N shard processes × per-user cells (worker isolates).
//
//   Process tier (pool.js): one OS process per user. Strongest, but about 38MB per user.
//   Cell tier (this file):  one V8 isolate per user. About 9MB, ~3ms to create, ~0.05ms round trip.
//
// If a cell escape (V8 bug, etc.) happens, the damage is confined to that shard process: the users currently assigned to that shard,
// and their short-lived capabilities only. More shards shrink the blast radius; with 1 user per shard
// the boundary equals the process tier.
import { fork } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
import { HttpError } from '../errors.js';
import { positiveInt } from '../ratelimit.js';
import { minimalEnv, sanitizeLogText, assertNoSecretsReadable, sandboxStatus } from './util.js';
import { SecureChannel } from './channel.js';
import { remoteLauncher } from './remote.js';

const SHARD_RUNTIME = fileURLToPath(new URL('./shard-runtime.js', import.meta.url));
const ISOLATION_DIR = fileURLToPath(new URL('.', import.meta.url));
const SRC_DIR = fileURLToPath(new URL('..', import.meta.url));
const KEYS = new Set([
  'module', 'allowRead', 'shards', 'cellMemoryMb', 'externalMemoryMb', 'maxCellsPerShard', 'shardMemoryMb',
  'idleMs', 'maxRequests', 'timeoutMs', 'maxMessageBytes', 'logBytes', 'log', 'wasm', 'watchdogMs', 'warmCells', 'remote', 'unsafeLocal',
]);

/** djb2: session -> shard assignment (users cannot choose the session value: session = authenticated user id) */
function hash(s) {
  let h = 5381;
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) >>> 0;
  return h;
}

export class CellPool {
  #o;
  #issue;
  #broker;
  #onEvent;
  #shards;
  #seq = 0;
  #closed = false;
  #launch;

  constructor(options, { issue, broker, onEvent, production = false }) {
    for (const k of Object.keys(options)) if (!KEYS.has(k)) throw new Error(`[lootless] unknown cell pool option "${k}"`);
    const modulePath = options.module instanceof URL ? fileURLToPath(options.module) : path.resolve(String(options.module));
    const allowRead = [...new Set([SRC_DIR, path.dirname(modulePath), ...(options.allowRead ?? []).map((p) => path.resolve(p))])];
    assertNoSecretsReadable(allowRead.filter((d) => d !== SRC_DIR));
    if (options.wasm !== undefined && typeof options.wasm !== 'boolean') throw new TypeError('[lootless] cells.wasm must be a boolean');
    if (options.log !== undefined && typeof options.log !== 'function') throw new TypeError('[lootless] cells.log must be a function');
    this.#o = {
      modulePath,
      allowRead,
      shards: positiveInt('cells.shards', options.shards ?? 2),
      cellMemoryMb: positiveInt('cells.cellMemoryMb', options.cellMemoryMb ?? 32),
      externalMemoryMb: positiveInt('cells.externalMemoryMb', options.externalMemoryMb ?? 64),
      maxCellsPerShard: positiveInt('cells.maxCellsPerShard', options.maxCellsPerShard ?? 1_000),
      shardMemoryMb: positiveInt('cells.shardMemoryMb', options.shardMemoryMb ?? 256),
      idleMs: positiveInt('cells.idleMs', options.idleMs ?? 300_000),
      maxRequests: positiveInt('cells.maxRequests', options.maxRequests ?? 10_000),
      timeoutMs: positiveInt('cells.timeoutMs', options.timeoutMs ?? 5_000),
      maxMessageBytes: positiveInt('cells.maxMessageBytes', options.maxMessageBytes ?? 256 * 1024),
      logBytes: positiveInt('cells.logBytes', options.logBytes ?? 16 * 1024),
      watchdogMs: positiveInt('cells.watchdogMs', options.watchdogMs ?? 100),
      warmCells: options.warmCells ?? 2,
      wasm: options.wasm === true,
      log: options.log ?? ((line) => process.stderr.write(`${line}\n`)),
    };
    if (!Number.isSafeInteger(this.#o.warmCells) || this.#o.warmCells < 0) throw new TypeError('[lootless] cells.warmCells must be a non-negative integer');
    if (options.remote !== undefined && typeof options.remote !== 'string') throw new TypeError('[lootless] cells.remote must be a socket path');
    this.#launch = options.remote ? remoteLauncher(options.remote) : null;
    if (production && !options.remote && options.unsafeLocal !== true) throw new Error('[lootless] local isolation is not a security boundary in production: the Node permission model does not stop malicious code. Run sandboxes on a remote sandbox host (remote: socketPath; see the README section "Production: a sandbox host without a network"), or pass unsafeLocal: true to accept the risk');
    this.#issue = issue;
    this.#broker = broker;
    this.#onEvent = onEvent;
    this.#shards = Array.from({ length: this.#o.shards }, (_, i) => this.#spawn(i));
  }

  /** Broker op access ('read' | 'write' | undefined), used to validate routes at definition time */
  accessOf(op) {
    return this.#broker.accessOf(op);
  }

  /** Dispose of the cell assigned to a session (fresh sandboxes, transformers) */
  release(session) {
    const shard = this.#shards[hash(session) % this.#shards.length];
    if (!shard || shard.dead) return;
    shard.sessions.delete(session);
    this.#send(shard, { t: 'kill', session, reason: 'released' });
  }

  async warm() {
    await Promise.all(this.#shards.map((s) => s.ready));
  }

  get stats() {
    return { shards: this.#shards.length, cells: this.#shards.reduce((n, s) => n + s.sessions.size, 0) };
  }

  #spawn(index) {
    const o = this.#o;
    const shardConfig = {
      cellMemoryMb: o.cellMemoryMb, externalMemoryMb: o.externalMemoryMb, maxCells: o.maxCellsPerShard,
      idleMs: o.idleMs, maxRequests: o.maxRequests, logBytes: o.logBytes, watchdogMs: o.watchdogMs, wasm: o.wasm, warmCells: o.warmCells,
    };
    // remote mode: execution flags are built by the sandbox host from its own config
    const child = this.#launch ? this.#launch('shard', o.modulePath, shardConfig) : fork(SHARD_RUNTIME, [pathToFileURL(o.modulePath).href, JSON.stringify(shardConfig)], {
      env: minimalEnv(),
      execArgv: [
        '--permission',
        '--allow-worker',
        ...o.allowRead.map((p) => `--allow-fs-read=${p}`),
        `--allow-fs-read=${ISOLATION_DIR}`,
        `--max-old-space-size=${o.shardMemoryMb}`,
        '--disable-warning=SecurityWarning',
        '--disable-warning=ExperimentalWarning', // suppress the warning (which includes the PID) when sealing node:wasi
      ],
      serialization: 'json',
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    });
    const shard = { index, child, sessions: new Set(), pending: new Map(), dead: false, logWindow: 0, logLeft: 0, logNotice: false, channel: new SecureChannel('app') };
    for (const s of [child.stdout, child.stderr]) {
      s.on('data', (c) => {
        if (!this.#allowLog(shard, c.length)) return;
        for (const line of sanitizeLogText(c.toString('utf8', 0, 4096)).split('\n')) if (line) o.log(`[shard#${index}] ${line}`);
      });
    }
    shard.ready = new Promise((resolve, reject) => {
      shard.onReady = resolve;
      child.once('exit', (code) => reject(new Error(`shard exited during startup (code ${code})`)));
    });
    shard.ready.catch(() => {});
    child.on('message', (frame) => this.#onFrame(shard, frame));
    child.on('exit', () => this.#onExit(shard));
    child.on('error', () => child.kill('SIGKILL'));
    return shard;
  }

  /** Per-shard log limit (logBytes × 8 per minute). Protects host logs even if a path around the per-cell limit appears. */
  #allowLog(shard, bytes) {
    const now = Date.now();
    if (now - shard.logWindow >= 60_000) {
      shard.logWindow = now;
      shard.logLeft = this.#o.logBytes * 8;
      shard.logNotice = false;
    }
    if (shard.logLeft <= 0) {
      if (!shard.logNotice) {
        shard.logNotice = true;
        this.#o.log(`[shard#${shard.index}] (log rate limit reached; dropping output for up to 60s)`);
      }
      return false;
    }
    shard.logLeft -= bytes;
    return true;
  }

  #shardFor(session) {
    const i = hash(session) % this.#shards.length;
    if (this.#shards[i].dead) this.#shards[i] = this.#spawn(i);
    return this.#shards[i];
  }

  async run({ user, session, handler, ops, request }) {
    if (this.#closed) throw new HttpError(503, 'Service unavailable');
    const shard = this.#shardFor(session);
    await shard.ready;
    const cap = this.#issue({ sub: user.id, sid: session, ops, aud: 'data-broker' });
    const id = ++this.#seq;
    shard.sessions.add(session);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        // infinite loop: terminate only that cell (worker.terminate also stops running JS)
        shard.pending.delete(id);
        this.#onEvent({ type: 'cell_timeout', session });
        this.#send(shard, { t: 'kill', session, reason: 'timeout' });
        reject(new HttpError(503, 'Service unavailable'));
      }, this.#o.timeoutMs);
      shard.pending.set(id, { resolve, reject, timer, cap, session });
      if (!this.#send(shard, { t: 'req', id, session, payload: { handler, user: { id: user.id }, ...request } })) {
        clearTimeout(timer);
        shard.pending.delete(id);
        reject(new HttpError(503, 'Service unavailable'));
      }
    });
  }

  #send(shard, msg) {
    if (shard.dead || !shard.child.connected) return false;
    try {
      shard.child.send(shard.channel.seal(msg));
      return true;
    } catch {
      return false;
    }
  }

  #onFrame(shard, frame) {
    if (shard.dead) return;
    try {
      if (!shard.channel.established) {
        if (frame?.t !== 'hello') throw new Error('expected hello');
        shard.channel.establish(frame.pub);
        shard.child.send({ t: 'hello', pub: shard.channel.publicKey });
        return;
      }
      const m = shard.channel.open(frame);
      if (m?.t === 'ready') return shard.onReady();
      this.#onMessage(shard, m);
    } catch {
      // A forged, replayed, or garbled frame: a cell is writing to the shard's IPC descriptor. Kill the shard.
      this.#onEvent({ type: 'shard_channel_tampered', shard: shard.index });
      shard.dead = true;
      shard.child.kill('SIGKILL');
    }
  }

  async #onMessage(shard, m) {
    if (!m || typeof m !== 'object') return;
    if (m.t === 'res') {
      const p = shard.pending.get(m.id);
      if (!p) return;
      shard.pending.delete(m.id);
      clearTimeout(p.timer);
      if (m.ok === true) p.resolve(m.value ?? null);
      else {
        const status = sandboxStatus(m.status);
        p.reject(new HttpError(status, status < 500 ? 'Request failed' : undefined));
      }
    } else if (m.t === 'call') {
      // The shard is not fully trusted either: the claimed session must actually be assigned to this shard and must equal cap.sid.
      let reply;
      try {
        if (typeof m.session !== 'string' || !shard.sessions.has(m.session)) throw Object.assign(new Error('session'), { status: 403, reason: 'session_not_on_shard' });
        // the capability comes from the app's own record of that request, never from the shard
        const req = shard.pending.get(m.req);
        if (!req || req.session !== m.session) throw Object.assign(new Error('request'), { status: 403, reason: 'request_not_pending' });
        if (JSON.stringify(m.args ?? null).length > this.#o.maxMessageBytes) throw Object.assign(new Error('too large'), { status: 413 });
        const value = await this.#broker.call(req.cap, m.op, m.args, { expectSid: m.session });
        reply = { t: 'ret', id: m.id, session: m.session, ok: true, value: value === undefined ? null : value };
      } catch (e) {
        const status = Number.isInteger(e?.status) ? e.status : 500;
        reply = { t: 'ret', id: m.id, session: m.session, ok: false, status, error: status < 500 ? e.reason ?? 'denied' : 'internal error' };
      }
      this.#send(shard, reply);
    } else if (m.t === 'cell-exit') {
      shard.sessions.delete(m.session);
      if (m.reason === 'external_memory') this.#onEvent({ type: 'cell_memory_exceeded', session: m.session });
    } else if (m.t === 'log' && typeof m.line === 'string') {
      // the shard already sanitized and limited this, but do it again in case the shard is compromised (sanitize + per-shard per-minute limit)
      if (this.#allowLog(shard, m.line.length)) this.#o.log(sanitizeLogText(m.line.slice(0, 2000)));
    }
  }

  #onExit(shard) {
    shard.dead = true;
    for (const p of shard.pending.values()) {
      clearTimeout(p.timer);
      p.reject(new HttpError(503, 'Service unavailable'));
    }
    shard.pending.clear();
    shard.sessions.clear();
  }

  async close() {
    this.#closed = true;
    await Promise.all(this.#shards.map((s) => (s.dead ? null : new Promise((r) => { s.child.once('exit', r); s.child.kill('SIGKILL'); }))));
  }
}
