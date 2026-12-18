// 메모리 기반 고정 윈도우 rate limiter. 키 개수 상한이 있어 메모리 고갈 공격에 버틴다.
// 다중 인스턴스 배포 시에는 Redis 등 공유 저장소 구현으로 교체해야 한다.

const KEYS = new Set(['windowMs', 'max', 'maxKeys']);

/** 보안 한도는 fail-closed: 잘못된 값이면 무제한이 되는 대신 즉시 throw (body-parser CVE-2026-12590 클래스) */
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

export class RateLimiter {
  #map = new Map();
  constructor(options = {}) {
    checkKeys('rateLimit', options, KEYS);
    const { windowMs = 60_000, max = 300, maxKeys = 100_000 } = options;
    this.windowMs = positiveInt('rateLimit.windowMs', windowMs);
    this.max = positiveInt('rateLimit.max', max);
    this.maxKeys = positiveInt('rateLimit.maxKeys', maxKeys);
  }

  #sweep(now) {
    for (const [k, e] of this.#map) if (e.reset <= now) this.#map.delete(k);
    while (this.#map.size >= this.maxKeys) this.#map.delete(this.#map.keys().next().value);
  }

  hit(key) {
    const now = Date.now();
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
}
