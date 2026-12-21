// In-memory fixed-window rate limiter. A cap on the number of keys makes it resist memory exhaustion attacks.
// For multi-instance deployments, replace it with a shared-store implementation such as Redis.

const KEYS = new Set(['windowMs', 'max', 'maxKeys']);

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

export class RateLimiter {
  #map = new Map();
  constructor(options = {}) {
    checkKeys('rateLimit', options, KEYS);
    const { windowMs = 60_000, max = 300, maxKeys = 100_000 } = options;
    this.windowMs = positiveInt('rateLimit.windowMs', windowMs);
    this.max = positiveInt('rateLimit.max', max);
    this.maxKeys = positiveInt('rateLimit.maxKeys', maxKeys);
  }

  // Keys are inserted only when new or expired, with a fixed window, so insertion order is expiry order: expired
  // entries are at the front. Stopping at the first live one keeps this O(1) amortized (scanning the whole map on every
  // new key capped a full limiter near 1,000 new clients per second per core).
  #sweep(now) {
    for (const [k, e] of this.#map) {
      if (e.reset > now) break;
      this.#map.delete(k);
    }
    while (this.#map.size >= this.maxKeys) this.#map.delete(this.#map.keys().next().value);
  }

  hit(ip) {
    const key = rateKey(ip);
    const now = performance.now(); // monotonic: a wall clock set back an hour extended every block by an hour
    let e = this.#map.get(key);
    if (!e || e.reset <= now) {
      if (e) this.#map.delete(key);
      if (this.#map.size >= this.maxKeys) this.#sweep(now);
      e = { count: 0, reset: now + this.windowMs };
      this.#map.set(key, e);
    }
    e.count++;
    if (e.count > this.max) return { ok: false, retryAfter: Math.ceil((e.reset - now) / 1000) };
    return { ok: true };
  }
}import { isIP } from 'node:net';

