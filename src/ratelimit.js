import { isIP } from 'node:net';

// Fixed-window rate limiter. Counts live in a store: by default one in this process's memory (MemoryStore), capped in
// keys so that it resists memory exhaustion; with several instances, a shared store (`rateLimit: { store }`) makes one
// limit of all of them, instead of one per instance.
//
// A store counts: increment(key, windowMs) adds one request to the key's current window and returns
// { count, resetMs } (requests so far in the window, milliseconds until it ends), or a promise of it. When it throws,
// rejects, answers late (storeTimeoutMs), or answers something else, this process counts the request in its own memory
// instead, and says so: a store that is down neither lifts the limit nor refuses every client.

const KEYS = new Set(['windowMs', 'max', 'maxKeys', 'store', 'storeTimeoutMs']);
// how often a failing store is reported (an event per request would flood the log while it is down)
const REPORT_EVERY_MS = 10_000;
// after a failure the store is left alone this long: a store that hangs would otherwise hold every request for
// storeTimeoutMs, and leave a call pending for each
const RETRY_AFTER_MS = 1_000;
// requests waiting for the store at once, per limiter: more are counted here (a slow store under a flood)
const MAX_WAITING = 10_000;

/** Security limits are fail-closed: an invalid value throws immediately instead of becoming unlimited (body-parser CVE-2026-12590 class) */
export function positiveInt(name, value) {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new TypeError(`[lootless] ${name} must be a positive integer (got ${typeof value === 'string' ? JSON.stringify(value) : String(value)})`);
  }
  return value;
}

export function checkKeys(name, obj, allowed) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) throw new TypeError(`[lootless] ${name} must be an object`);
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) throw new Error(`[lootless] unknown option "${name}.${k}" (typos in security config are fatal)`);
  }
}

/**
 * Rate-limit key for a client address. One IPv6 client usually controls a whole /64, so IPv6 addresses are grouped by
 * /64 (found by an internal audit, 2026-12-18: rotating addresses inside a /64 bypassed per-address limits).
 */
/** A client address from X-Forwarded-For: "1.2.3.4:5678" and "[::1]:5678" lose the port; anything not an IP is null. */
export function normalizeIp(value) {
  let s = String(value ?? '').trim();
  const bracket = /^\[([^\]]+)\](?::\d+)?$/.exec(s);
  if (bracket) s = bracket[1];
  else if (/^\d{1,3}(\.\d{1,3}){3}:\d+$/.test(s)) s = s.slice(0, s.lastIndexOf(':'));
  return isIP(s.split('%')[0]) ? s : null;
}

export function rateKey(ip) {
  const s = String(ip).split('%')[0];
  if (!s.includes(':')) return s;
  // Expand to eight 16-bit groups first, so every spelling of one address (compressed or not, with a dotted IPv4 tail
  // counting as two groups) gives one key.
  const groups = (part) => part ? part.split(':').flatMap((g) => {
    if (!g.includes('.')) return [parseInt(g, 16) || 0];
    const [a, b, c, d] = g.split('.').map(Number);
    return [(a << 8) | b, (c << 8) | d];
  }) : [];
  const [head, tail] = s.split('::');
  const h = groups(head);
  const t = groups(tail);
  const g = tail === undefined ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill(0), ...t];
  // an IPv4-mapped address (::ffff:0:0/96) is its IPv4 client, however it is written
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return `${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`;
  return `${g.slice(0, 4).map((x) => x.toString(16)).join(':')}::/64`;
}

/**
 * The default store: counts in this process's memory, at most maxKeys clients per window length (the oldest windows go
 * first).
 */
export class MemoryStore {
  // one map per window length: keys are inserted only when new or expired, so within one length insertion order is
  // expiry order (limiters with different windows may share a store)
  #maps = new Map();
  constructor({ maxKeys = 100_000 } = {}) {
    this.maxKeys = positiveInt('rateLimit.maxKeys', maxKeys);
  }

  // Expired entries are at the front. Stopping at the first live one keeps this O(1) amortized (scanning the whole map
  // on every new key capped a full limiter near 1,000 new clients per second per core).
  #sweep(map, now) {
    for (const [k, e] of map) {
      if (e.reset > now) break;
      map.delete(k);
    }
    while (map.size >= this.maxKeys) map.delete(map.keys().next().value);
  }

  increment(key, windowMs) {
    let map = this.#maps.get(windowMs);
    if (!map) this.#maps.set(windowMs, (map = new Map()));
    const now = performance.now(); // monotonic: a wall clock set back an hour extended every block by an hour
    let e = map.get(key);
    if (!e || e.reset <= now) {
      if (e) map.delete(key);
      if (map.size >= this.maxKeys) this.#sweep(map, now);
      e = { count: 0, reset: now + windowMs };
      map.set(key, e);
    }
    e.count++;
    return { count: e.count, resetMs: e.reset - now };
  }
}

/** { count, resetMs } read once from a store's answer, or null when it is not one (a getter that throws included). */
function readAnswer(r) {
  try {
    const { count, resetMs } = r;
    return Number.isSafeInteger(count) && count > 0 && typeof resetMs === 'number' && Number.isFinite(resetMs) && resetMs >= 0 ? { count, resetMs } : null;
  } catch {
    return null;
  }
}
function messageOf(e) {
  try {
    return String(e?.message ?? e).slice(0, 200);
  } catch {
    return 'unknown error';
  }
}
const NOT_AN_ANSWER = new TypeError('the store answered something other than { count, resetMs }');

export class RateLimiter {
  #local;
  #store;
  #scope;
  #reported = -Infinity;
  #retryAt = -Infinity;
  #failed = false; // since the last failure, no answer has come: one request at a time asks
  #waiting = 0;
  /**
   * scope: what this limiter counts ('app', 'route GET /login', 'shield'), in the key given to a shared store, so that
   * limiters sharing one count apart: lootless:<scope>:<client>.
   */
  constructor(options = {}, { scope = 'app' } = {}) {
    checkKeys('rateLimit', options, KEYS);
    const { windowMs = 60_000, max = 300, maxKeys = 100_000, store, storeTimeoutMs = 100 } = options;
    this.windowMs = positiveInt('rateLimit.windowMs', windowMs);
    this.max = positiveInt('rateLimit.max', max);
    this.maxKeys = positiveInt('rateLimit.maxKeys', maxKeys);
    this.storeTimeoutMs = positiveInt('rateLimit.storeTimeoutMs', storeTimeoutMs);
    // a timer past 2^31 ms fires at once: the store would never be waited for
    if (this.storeTimeoutMs > 60_000) throw new TypeError('[lootless] rateLimit.storeTimeoutMs must be at most 60000');
    if (store !== undefined && (store === null || typeof store !== 'object' || typeof store.increment !== 'function')) {
      throw new TypeError('[lootless] rateLimit.store must be an object with increment(key, windowMs) returning { count, resetMs } (or a promise of it)');
    }
    // this process's count: the store, when there is none; the fallback while a shared one fails
    this.#local = new MemoryStore({ maxKeys: this.maxKeys });
    this.#store = store ?? null;
    this.#scope = String(scope);
  }

  /**
   * Count one request of this client. { ok: true } or { ok: false, retryAfter } (seconds; repeat after the first
   * refusal of a window), and storeError when the
   * shared store failed and this process counted instead (at most once every 10 s, to report). A promise when the
   * store answers with one.
   */
  hit(ip) {
    const key = rateKey(ip);
    if (!this.#store) return this.#count(key);
    // left alone after a failure, then asked by one request at a time until it answers
    if (performance.now() < this.#retryAt || (this.#failed && this.#waiting > 0)) return this.#count(key);
    if (this.#waiting >= MAX_WAITING) return this.#fallback(key, new Error(`${MAX_WAITING} requests are waiting for the store`));
    let answer;
    let thenable;
    try {
      answer = this.#store.increment(`lootless:${this.#scope}:${key}`, this.windowMs);
      thenable = answer !== null && (typeof answer === 'object' || typeof answer === 'function') && typeof answer.then === 'function';
    } catch (e) {
      return this.#fallback(key, e);
    }
    if (!thenable) return this.#answered(key, answer);
    this.#waiting++;
    return new Promise((resolve) => {
      // settled once: an answer or an error after the timeout is not counted a second time
      let done = false;
      const settle = (result) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        this.#waiting--;
        resolve(result());
      };
      const timer = setTimeout(() => {
        // when this process was busy, the answer may be here already, behind this timer: read it first
        setImmediate(() => settle(() => this.#fallback(key, new Error(`the store did not answer within ${this.storeTimeoutMs}ms`))));
      }, this.storeTimeoutMs);
      Promise.resolve(answer).then(
        (r) => settle(() => this.#answered(key, r)),
        (e) => settle(() => this.#fallback(key, e)),
      );
    });
  }

  #answered(key, answer) {
    const r = readAnswer(answer);
    if (!r) return this.#fallback(key, NOT_AN_ANSWER);
    this.#failed = false;
    return this.#verdict(r);
  }

  #count(key) {
    return this.#verdict(this.#local.increment(key, this.windowMs));
  }

  #verdict({ count, resetMs }) {
    if (count > this.max) {
      const r = { ok: false, retryAfter: Math.max(1, Math.ceil(Math.min(resetMs, this.windowMs) / 1000)) };
      if (count > this.max + 1) r.repeat = true; // refused in this window already: the first one is the event
      return r;
    }
    return { ok: true };
  }

  #fallback(key, error) {
    const r = this.#count(key);
    const now = performance.now();
    this.#failed = true;
    this.#retryAt = now + RETRY_AFTER_MS;
    if (now - this.#reported >= REPORT_EVERY_MS) {
      this.#reported = now;
      r.storeError = messageOf(error);
    }
    return r;
  }
}
