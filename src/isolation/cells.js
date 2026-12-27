// Cell tier isolation: N shard processes × per-user cells (worker isolates).
//
//   Process tier (pool.js): one OS process per user. Strongest, but about 38MB per user.
//   Cell tier (this file):  one V8 isolate per user. About 9MB, ~3ms to create, ~0.05ms round trip.
//
// If a cell escape (V8 bug, etc.) happens, the damage is confined to that shard process: the users currently assigned to that shard,
// and their short-lived capabilities only. More shards shrink the blast radius; with 1 user per shard
// the boundary equals the process tier.
//
// Crash quarantine: a cell that escapes its isolate, tampers with the shard's channel, or exhausts the sandbox host's memory
// can kill its shard, and with fixed hash placement it could do so again and again to the same neighbours. So when a shard
// dies unexpectedly, every session it held is moved to a randomly chosen quarantine shard. Each further crash clears the
// suspects that were elsewhere and splits the rest again, so the attacker keeps fewer neighbours; a quarantine shard that dies holding a single suspect points at
// that session, which is then refused for quarantineMs. Suspects leave quarantine after quarantineMs without another crash.
import { randomInt } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { HttpError } from '../errors.js';
import { positiveInt } from '../ratelimit.js';
import { sandboxUser } from '../identity.js';
import { sanitizeLogText, assertNoSecretsReadable, sandboxStatus } from './util.js';
import { SecureChannel } from './channel.js';
import { remoteLauncher } from './remote.js';
import { startSandbox } from './child.js';

const SRC_DIR = fileURLToPath(new URL('..', import.meta.url));
const KEYS = new Set([
  'module', 'allowRead', 'shards', 'cellMemoryMb', 'externalMemoryMb', 'maxCellsPerShard', 'shardMemoryMb',
  'idleMs', 'maxRequests', 'timeoutMs', 'maxMessageBytes', 'logBytes', 'log', 'wasm', 'watchdogMs', 'warmCells', 'remote', 'unsafeLocal',
  'quarantineShards', 'quarantineMs', 'nativeMemoryMb', 'shardExternalMemoryMb',
]);
/** How long a shard may take to start. */
const START_MS = 60_000;
/**
 * A cell can read the shard's pipe too, and what it takes the shard never gets: the app's messages, the one that ends
 * that cell among them. So a shard that is sent work is asked now and then whether it still hears the app. Its main
 * thread runs no one's code and answers at once; ANSWER_MS is for a busy machine, and LONGEST_MS for one whose answer is
 * behind long results.
 */
const ASK_MS = 1_000;
const ANSWER_MS = 5_000;
const LONGEST_MS = 20_000;
/** How long a shard that is to end may wait to know which of its cells are held (the shard takes at most 15 seconds). */
const JUDGE_MS = 16_000;
/** Upper bound on remembered suspects and refused sessions (oldest forgotten first). */
const MAX_TRACKED = 100_000;
/** Shard deaths this close together are treated as one infrastructure failure when deciding whom to refuse. */
const CRASH_WINDOW_MS = 1_000;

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
  /** quarantine shards, spawned on first use */
  #quarantine;
  /** session -> { q: quarantine shard index, until } */
  #suspects = new Map();
  /** session -> until: proven to have crashed a shard on its own */
  #refused = new Map();
  #caseSeq = 0;
  /** suspects per quarantine shard */
  #qCount;
  /** recent shard deaths: { shard, sessions, at } */
  #crashes = [];
  #seq = 0;
  /** shards that get no more work and end when what they have is done (a killed cell keeps a thread there) */
  #leaving = new Set();
  #closed = false;
  #launch;

  // production defaults to true: constructing a pool directly must not skip the production safeguards
  constructor(options, { issue, broker, onEvent, production = true }) {
    for (const k of Object.keys(options)) if (!KEYS.has(k)) throw new Error(`[lootless] unknown cell pool option "${k}"`);
    const modulePath = options.module instanceof URL ? fileURLToPath(options.module) : path.resolve(String(options.module));
    const allowRead = [...new Set([SRC_DIR, path.dirname(modulePath), ...(options.allowRead ?? []).map((p) => path.resolve(p))])];
    if (options.wasm !== undefined && typeof options.wasm !== 'boolean') throw new TypeError('[lootless] cells.wasm must be a boolean');
    if (options.log !== undefined && typeof options.log !== 'function') throw new TypeError('[lootless] cells.log must be a function');
    assertNoSecretsReadable(allowRead.filter((d) => d !== SRC_DIR), { warn: options.log });
    this.#o = {
      modulePath,
      allowRead,
      shards: positiveInt('cells.shards', options.shards ?? 2),
      cellMemoryMb: positiveInt('cells.cellMemoryMb', options.cellMemoryMb ?? 32),
      externalMemoryMb: positiveInt('cells.externalMemoryMb', options.externalMemoryMb ?? 64),
      // the default is the shard's own: a sandbox host of an earlier version refuses an option it does not know
      shardExternalMemoryMb: options.shardExternalMemoryMb === undefined ? undefined : positiveInt('cells.shardExternalMemoryMb', options.shardExternalMemoryMb),
      nativeMemoryMb: positiveInt('cells.nativeMemoryMb', options.nativeMemoryMb ?? 512),
      maxCellsPerShard: positiveInt('cells.maxCellsPerShard', options.maxCellsPerShard ?? 1_000),
      shardMemoryMb: positiveInt('cells.shardMemoryMb', options.shardMemoryMb ?? 256),
      idleMs: positiveInt('cells.idleMs', options.idleMs ?? 300_000),
      maxRequests: positiveInt('cells.maxRequests', options.maxRequests ?? 10_000),
      timeoutMs: positiveInt('cells.timeoutMs', options.timeoutMs ?? 5_000),
      maxMessageBytes: positiveInt('cells.maxMessageBytes', options.maxMessageBytes ?? 256 * 1024),
      logBytes: positiveInt('cells.logBytes', options.logBytes ?? 16 * 1024),
      watchdogMs: positiveInt('cells.watchdogMs', options.watchdogMs ?? 100),
      warmCells: options.warmCells ?? 2,
      quarantineShards: positiveInt('cells.quarantineShards', options.quarantineShards ?? 4),
      quarantineMs: positiveInt('cells.quarantineMs', options.quarantineMs ?? 15 * 60_000),
      wasm: options.wasm === true,
      log: options.log ?? ((line) => process.stderr.write(`${line}\n`)),
    };
    if (!Number.isSafeInteger(this.#o.warmCells) || this.#o.warmCells < 0) throw new TypeError('[lootless] cells.warmCells must be a non-negative integer');
    if (options.remote !== undefined && typeof options.remote !== 'string') throw new TypeError('[lootless] cells.remote must be a socket path');
    this.#launch = options.remote ? remoteLauncher(options.remote) : null;
    if (production && !options.remote && options.unsafeLocal !== true) throw new Error('[lootless] local isolation is not a security boundary in production: the Node permission model does not stop malicious code. Run sandboxes on a remote sandbox host (remote: socketPath; see "Production: a sandbox host without a network" in docs/ISOLATION.md), or pass unsafeLocal: true to accept the risk');
    this.#issue = issue;
    this.#broker = broker;
    this.#onEvent = onEvent;
    this.#shards = Array.from({ length: this.#o.shards }, (_, i) => this.#spawn(i));
    this.#quarantine = new Array(this.#o.quarantineShards).fill(null);
    this.#qCount = new Array(this.#o.quarantineShards).fill(0);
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
    return 'cell';
  }

  /** Dispose of the cell assigned to a session (fresh sandboxes, transformers) */
  release(session) {
    const shard = this.#placed(session);
    if (!shard || shard.dead) return;
    shard.sessions.delete(session);
    this.#send(shard, { t: 'kill', session, reason: 'released' });
  }

  async warm() {
    await Promise.all(this.#shards.map((s) => s.ready));
  }

  get stats() {
    const live = [...new Set([...this.#shards, ...this.#quarantine, ...this.#leaving])].filter(Boolean);
    return { shards: this.#shards.length, cells: live.reduce((n, s) => n + s.sessions.size, 0), suspects: this.#suspects.size, refused: this.#refused.size };
  }

  #spawn(index, quarantined = false) {
    const o = this.#o;
    const shardConfig = {
      cellMemoryMb: o.cellMemoryMb, externalMemoryMb: o.externalMemoryMb, maxCells: o.maxCellsPerShard,
      idleMs: o.idleMs, maxRequests: o.maxRequests, logBytes: o.logBytes, watchdogMs: o.watchdogMs, wasm: o.wasm, warmCells: o.warmCells,
      maxMessageBytes: o.maxMessageBytes, nativeMemoryMb: o.nativeMemoryMb, ...(o.shardExternalMemoryMb && { shardExternalMemoryMb: o.shardExternalMemoryMb }),
    };
    // remote mode: the sandbox host builds Node's options from its own config
    const child = this.#launch ? this.#launch('shard', o.modulePath, shardConfig) : startSandbox('shard', o.modulePath, { config: shardConfig, read: o.allowRead, heapMb: o.shardMemoryMb });
    const shard = { index, quarantined, child, sessions: new Set(), seen: new Map(), pending: new Map(), dead: false, retired: false, judging: false, tampered: false, logWindow: 0, logLeft: 0, logNotice: false, asking: null, askedAt: 0, heardAt: 0, channel: new SecureChannel('app') };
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
    child.on('exit', (code, signal) => this.#onExit(shard, code, signal));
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

  /** The shard a session is placed on now, without spawning (expired quarantine entries are dropped). */
  #placed(session) {
    const s = this.#suspects.get(session);
    if (s && s.until <= Date.now()) this.#clear(session, s);
    else if (s) return this.#quarantine[s.q];
    return this.#shards[hash(session) % this.#shards.length];
  }

  #shardFor(session) {
    const until = this.#refused.get(session);
    if (until !== undefined) {
      if (until > Date.now()) throw new HttpError(503, 'Service unavailable');
      this.#refused.delete(session);
    }
    this.#placed(session);
    const s = this.#suspects.get(session);
    if (s) {
      if (!this.#quarantine[s.q] || this.#quarantine[s.q].dead || this.#quarantine[s.q].retired) this.#quarantine[s.q] = this.#spawn(`q${s.q}`, true);
      return this.#quarantine[s.q];
    }
    const i = hash(session) % this.#shards.length;
    if (this.#shards[i].dead || this.#shards[i].retired) this.#shards[i] = this.#spawn(i);
    return this.#shards[i];
  }

  /**
   * A shard died without being asked to. Its sessions become one case of suspects, scattered over quarantine shards.
   * When a quarantine shard dies, the culprit was among its sessions: suspects of the same case placed elsewhere are
   * cleared, and the shard's sessions are scattered again, so every crash shrinks the group the culprit can hurt.
   * Membership comes from the app's own record of what it sent to the shard, never from the shard's reports.
   */
  #quarantineAfterCrash(shard, sessions, crash) {
    if (sessions.length === 0) return;
    const until = Date.now() + this.#o.quarantineMs;
    const crashed = new Set(sessions);
    const cases = new Set(sessions.map((x) => this.#suspects.get(x)?.case).filter((c) => c !== undefined));
    for (const [session, s] of [...this.#suspects]) {
      if (cases.has(s.case) && !crashed.has(session)) this.#clear(session, s);
    }
    // Alone on a shard that died after an earlier crash already pointed at it: refused at once, so it cannot keep
    // crashing shards. If another shard it was not on died around the same time, the cause was not this session
    // (a sandbox host restart or out of memory kills many shards), and the refusal is lifted.
    if (sessions.length === 1 && this.#suspects.has(sessions[0])) {
      const session = sessions[0];
      this.#dropSuspect(session);
      this.#refuse(session, until);
      this.#onEvent({ type: 'cell_session_refused', session, shard: shard.index });
      setTimeout(() => {
        if (this.#closed || this.#refused.get(session) !== until) return;
        const exculpated = this.#crashes.some((c) => c !== crash && Math.abs(c.at - crash.at) <= CRASH_WINDOW_MS && !c.sessions.has(session));
        if (!exculpated) return;
        this.#refused.delete(session);
        this.#setSuspect(session, { q: randomInt(this.#o.quarantineShards), until, case: ++this.#caseSeq });
        this.#onEvent({ type: 'cell_session_refusal_lifted', session, reason: 'other_shards_failed' });
      }, CRASH_WINDOW_MS + 50).unref();
      return;
    }
    const kase = ++this.#caseSeq;
    for (const session of sessions) this.#setSuspect(session, { q: randomInt(this.#o.quarantineShards), until, case: kase });
    this.#onEvent({ type: 'shard_crashed', shard: shard.index, quarantined: sessions.length });
  }

  #refuse(session, until) {
    this.#refused.delete(session);
    this.#refused.set(session, until);
    if (this.#refused.size > MAX_TRACKED) this.#refused.delete(this.#refused.keys().next().value);
  }

  #setSuspect(session, entry) {
    this.#dropSuspect(session);
    this.#suspects.set(session, entry);
    this.#qCount[entry.q]++;
    if (this.#suspects.size > MAX_TRACKED) this.#dropSuspect(this.#suspects.keys().next().value);
  }

  /** Forget a suspect; a quarantine shard nobody is placed on any more is shut down. */
  #dropSuspect(session) {
    const s = this.#suspects.get(session);
    if (!s) return;
    this.#suspects.delete(session);
    if (--this.#qCount[s.q] > 0) return;
    const q = this.#quarantine[s.q];
    this.#quarantine[s.q] = null;
    if (q && !q.dead) {
      q.retired = true;
      q.child.kill('SIGKILL');
    }
  }

  /** Take a session out of quarantine; its cell on the quarantine shard is disposed of. */
  #clear(session, s) {
    const old = this.#quarantine[s.q];
    if (old && !old.dead && old.sessions.delete(session)) this.#send(old, { t: 'kill', session, reason: 'released' });
    this.#dropSuspect(session);
  }



  async run({ user, session, handler, ops, request }) {
    const known = sandboxUser(user);
    if (this.#closed) throw new HttpError(503, 'Service unavailable');
    const shard = this.#shardFor(session);
    // a shard that never reports ready (a sandbox host that hangs) must not hold requests forever
    let startTimer;
    try {
      await Promise.race([shard.ready, new Promise((_, reject) => { startTimer = setTimeout(reject, START_MS); })]);
    } catch {
      throw new HttpError(503, 'Service unavailable');
    } finally {
      clearTimeout(startTimer);
    }
    const cap = this.#issue({ sub: known.id, sid: session, ops, aud: 'data-broker', ttlMs: this.#o.timeoutMs + 1_000 });
    const id = ++this.#seq;
    shard.sessions.add(session);
    shard.seen.delete(session);
    shard.seen.set(session, Date.now());
    if (shard.seen.size > this.#o.maxCellsPerShard * 2) {
      const stale = Date.now() - this.#o.idleMs;
      for (const [k, t] of shard.seen) if (t < stale) shard.seen.delete(k); else break;
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        // infinite loop: terminate only that cell (worker.terminate also stops running JS)
        shard.pending.delete(id);
        this.#onEvent({ type: 'cell_timeout', session });
        this.#send(shard, { t: 'kill', session, reason: 'timeout' });
        reject(new HttpError(503, 'Service unavailable'));
        if (shard.retired) this.#leave(shard);
      }, this.#o.timeoutMs);
      shard.pending.set(id, { resolve, reject, timer, cap, session });
      if (!this.#send(shard, { t: 'req', id, session, payload: { handler, user: known, ...request } })) {
        clearTimeout(timer);
        shard.pending.delete(id);
        reject(new HttpError(503, 'Service unavailable'));
      } else this.#ask(shard);
    });
  }

  /** Ask the shard for an answer soon, unless that is under way. */
  #ask(shard) {
    if (shard.asking) return;
    const later = (fn, ms) => { shard.asking = setTimeout(fn, ms).unref(); };
    const missing = () => {
      const now = performance.now();
      if (now - shard.askedAt >= LONGEST_MS) return true;
      return now - Math.max(shard.askedAt, shard.heardAt) >= ANSWER_MS && !shard.child.receiving;
    };
    const look = () => {
      if (shard.dead) return;
      // this thread may have been busy: what has come meanwhile is read first
      if (missing()) later(() => (missing() ? this.#stalled(shard) : later(look, 500)), 250);
      else later(look, 500);
    };
    later(() => {
      shard.askedAt = performance.now();
      if (this.#send(shard, { t: 'ping' })) later(look, ANSWER_MS);
      else shard.asking = null;
    }, ASK_MS);
  }

  /**
   * A cell that was ended is still there: one native call holds its thread, and a part of the machine, for as long as it
   * takes. Its session is refused, and the shard ends when the others' requests on it are done.
   */
  #stuck(shard, session, more) {
    shard.judging = more;
    this.#name(shard, session);
    this.#leave(shard);
  }

  #name(shard, session) {
    // named by the shard, checked against this side's own record
    if (typeof session !== 'string' || !shard.seen.has(session) || this.#refused.has(session)) return;
    this.#dropSuspect(session);
    this.#refuse(session, Date.now() + this.#o.quarantineMs);
    this.#onEvent({ type: 'cell_stuck', session, shard: shard.index });
    if (shard.dead || shard.retired) return;
    shard.retired = true;
    this.#leaving.add(shard);
    setTimeout(() => {
      shard.judging = false;
      this.#leave(shard);
    }, JUDGE_MS).unref();
    setTimeout(() => shard.child.kill('SIGKILL'), Math.max(this.#o.timeoutMs + 1_000, JUDGE_MS)).unref();
  }

  #leave(shard) {
    if (this.#leaving.has(shard) && !shard.judging && shard.pending.size === 0 && !shard.dead) shard.child.kill('SIGKILL');
  }

  /** what: 'thread_pool' or 'memory', from a shard that says so itself; undefined for one that does not answer. */
  #stalled(shard, what) {
    if (shard.dead) return;
    this.#onEvent({ type: 'shard_stalled', shard: shard.index, ...(what ? { what } : {}) });
    shard.tampered = true;
    shard.dead = true;
    shard.child.kill('SIGKILL');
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
      shard.heardAt = performance.now();
      if (m?.t === 'pong') {
        clearTimeout(shard.asking);
        shard.asking = null;
        if (shard.pending.size > 0) this.#ask(shard);
        return;
      }
      this.#onMessage(shard, m).catch(() => shard.child.kill('SIGKILL'));
    } catch {
      // A forged, replayed, or garbled frame: a cell is writing to the shard's IPC descriptor. Kill the shard.
      this.#onEvent({ type: 'shard_channel_tampered', shard: shard.index });
      shard.tampered = true;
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
      if (shard.retired) this.#leave(shard);
      if (m.ok === true) {
        // text of the cell's own, which the shard passes on unread
        let value;
        try {
          value = JSON.parse(m.json);
        } catch {
          return p.reject(new HttpError(500));
        }
        p.resolve(value);
      } else {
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
        if (typeof m.json !== 'string') throw Object.assign(new Error('not JSON'), { status: 400 });
        if (m.json.length > this.#o.maxMessageBytes) throw Object.assign(new Error('too large'), { status: 413 });
        let args;
        try {
          args = JSON.parse(m.json);
        } catch {
          throw Object.assign(new Error('not JSON'), { status: 400, reason: 'arguments are not JSON' });
        }
        const value = await this.#broker.call(req.cap, m.op, args, { expectSid: m.session });
        reply = { t: 'ret', id: m.id, req: m.req, session: m.session, ok: true, value: value === undefined ? null : value };
      } catch (e) {
        const status = Number.isInteger(e?.status) ? e.status : 500;
        reply = { t: 'ret', id: m.id, req: m.req, session: m.session, ok: false, status, error: status < 500 ? e.reason ?? 'denied' : 'internal error' };
      }
      if (!this.#send(shard, reply) && !shard.dead && shard.child.connected) {
        // what the op returned does not become JSON (a BigInt from a database driver, a cycle)
        this.#o.log(`[lootless] broker op ${sanitizeLogText(String(m.op)).slice(0, 100)}: its result cannot be sent to the sandbox (not JSON: a BigInt, a cycle)`);
        this.#send(shard, { t: 'ret', id: m.id, req: m.req, session: m.session, ok: false, status: 500, error: 'internal error' });
      }
    } else if (m.t === 'cell-exit') {
      // a request may be on its way to the session's next cell already
      if (![...shard.pending.values()].some((p) => p.session === m.session)) shard.sessions.delete(m.session);
      if (m.reason === 'flood') this.#onEvent({ type: 'cell_flood', session: m.session });
      if (m.reason === 'external_memory') this.#onEvent({ type: 'cell_memory_exceeded', session: m.session });
    } else if (m.t === 'stuck') this.#stuck(shard, m.session, m.more === true);
    else if (m.t === 'judged') {
      shard.judging = false;
      this.#leave(shard);
    } else if (m.t === 'evicted' && Number.isSafeInteger(m.cells) && m.cells > 0) this.#onEvent({ type: 'cells_evicted', shard: shard.index, cells: m.cells });
    else if (m.t === 'held') this.#stalled(shard, m.what === 'memory' ? 'memory' : 'thread_pool');
    else if (m.t === 'log' && typeof m.line === 'string') {
      // the shard already sanitized and limited this, but do it again in case the shard is compromised (sanitize + per-shard per-minute limit)
      if (this.#allowLog(shard, m.line.length)) this.#o.log(sanitizeLogText(m.line.slice(0, 2000)));
    }
  }

  #onExit(shard, code, signal) {
    shard.dead = true;
    this.#leaving.delete(shard);
    clearTimeout(shard.asking);
    if (!this.#closed && !shard.retired) {
      // Who could have caused it: sessions the app sent work to recently (their cells may still be alive) and those
      // with requests in flight. The shard's own reports are not used: a compromised shard could lie.
      const now = Date.now();
      const stale = now - this.#o.idleMs;
      const sessions = new Set([...shard.pending.values()].map((p) => p.session));
      for (const [k, t] of shard.seen) if (t >= stale) sessions.add(k);
      const crash = { shard, sessions, at: now };
      this.#crashes = this.#crashes.filter((c) => now - c.at <= 2 * CRASH_WINDOW_MS);
      this.#crashes.push(crash);
      // A remote shard whose sandbox host connection dropped reports no exit code or signal: the host went away
      // (restart, network), which says nothing about who was on the shard.
      if (shard.tampered || code !== null || signal !== null) this.#quarantineAfterCrash(shard, [...sessions], crash);
      else this.#onEvent({ type: 'shard_lost', shard: shard.index });
    }
    for (const p of shard.pending.values()) {
      clearTimeout(p.timer);
      p.reject(new HttpError(503, 'Service unavailable'));
    }
    shard.pending.clear();
    shard.sessions.clear();
  }

  async close() {
    this.#closed = true;
    await Promise.all([...new Set([...this.#shards, ...this.#quarantine, ...this.#leaving])].filter(Boolean).map((s) => (s.dead ? null : new Promise((r) => { s.child.once('exit', r); s.child.kill('SIGKILL'); }))));
  }
}
