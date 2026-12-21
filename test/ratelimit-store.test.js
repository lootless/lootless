// Rate-limit stores: one limit across instances with a shared store, and a store that fails neither lifts the limit
// nor refuses every client (this process counts instead, and says so).
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { RateLimiter, MemoryStore } from '../src/ratelimit.js';
import { MemoryStore as Exported } from '../src/index.js';
import { start } from './helpers.js';

/** A shared store, as Redis would be: counts by key, async, and records the keys it was given. */
function sharedStore({ delayMs = 0, fail = null } = {}) {
  const counts = new Map();
  const keys = [];
  return {
    keys,
    async increment(key, windowMs) {
      keys.push(key);
      if (delayMs) await new Promise((r) => setTimeout(r, delayMs));
      if (fail) throw new Error(fail);
      const n = (counts.get(key) ?? 0) + 1;
      counts.set(key, n);
      return { count: n, resetMs: windowMs };
    },
  };
}

describe('[ratelimit] stores', () => {
  test('the default store is this process\'s memory, exported for reuse', () => {
    assert.equal(Exported, MemoryStore);
    const l = new RateLimiter({ max: 2 });
    assert.deepEqual([l.hit('1.2.3.4'), l.hit('1.2.3.4'), l.hit('1.2.3.4')], [{ ok: true }, { ok: true }, { ok: false, retryAfter: 60 }]);
    const m = new MemoryStore({ maxKeys: 2 });
    assert.equal(m.increment('a', 1000).count, 1);
    assert.equal(m.increment('a', 1000).count, 2);
  });

  test('a store must count: increment(key, windowMs), checked when the limiter is made', () => {
    for (const store of [null, {}, { increment: 1 }, 'redis']) assert.throws(() => new RateLimiter({ store }), /rateLimit\.store must be an object with increment/);
    assert.throws(() => new RateLimiter({ store: sharedStore(), storeTimeoutMs: 0 }), /rateLimit\.storeTimeoutMs must be a positive integer/);
  });

  test('a shared store: keys name the limiter, a sync answer stays sync, an async one is awaited', async () => {
    const store = sharedStore();
    const app = new RateLimiter({ max: 1, store }, { scope: 'app' });
    const route = new RateLimiter({ max: 1, store }, { scope: 'route POST /login' });
    assert.deepEqual(await app.hit('1.2.3.4'), { ok: true });
    assert.deepEqual(await route.hit('1.2.3.4'), { ok: true }, 'another limiter counts apart');
    assert.deepEqual(await app.hit('2001:db8::1'), { ok: true });
    assert.deepEqual(await app.hit('1.2.3.4'), { ok: false, retryAfter: 60 });
    assert.deepEqual(store.keys, ['lootless:app:1.2.3.4', 'lootless:route POST /login:1.2.3.4', 'lootless:app:2001:db8:0:0::/64', 'lootless:app:1.2.3.4']);
    const sync = new RateLimiter({ max: 1, store: { increment: (k, w) => ({ count: 2, resetMs: 1500 }) } });
    assert.deepEqual(sync.hit('1.2.3.4'), { ok: false, retryAfter: 2 });
  });

  test('a store that throws, rejects, answers late, or answers something else: this process counts, reported every 10 s', async () => {
    const cases = {
      throws: { increment() { throw new Error('connection refused'); } },
      rejects: sharedStore({ fail: 'ECONNRESET' }),
      late: sharedStore({ delayMs: 200 }),
      wrong: { increment: () => ({ count: 'many' }) },
      wrongAsync: { increment: async () => null },
    };
    for (const [name, store] of Object.entries(cases)) {
      const l = new RateLimiter({ max: 2, store, storeTimeoutMs: 50 });
      const first = await l.hit('1.2.3.4');
      assert.equal(first.ok, true, name);
      assert.equal(typeof first.storeError, 'string', name);
      const second = await l.hit('1.2.3.4');
      assert.deepEqual(second, { ok: true }, `${name}: reported once, not on every request`);
      // still limited, by this process's count
      assert.equal((await l.hit('1.2.3.4')).ok, false, name);
    }
  });

  test('audit: a request is counted once, whenever the store fails', async () => {
    const wait = (ms) => new Promise((r) => setTimeout(r, ms));
    // the store rejects after the timeout: the fallback has counted these already
    const late = { increment: () => new Promise((_, reject) => setTimeout(() => reject(new Error('late')), 80)) };
    const l = new RateLimiter({ max: 10, store: late, storeTimeoutMs: 20 });
    await Promise.all(Array.from({ length: 6 }, () => l.hit('1.2.3.4')));
    await wait(120);
    const rest = [];
    for (let i = 0; i < 5; i++) rest.push((await l.hit('1.2.3.4')).ok);
    assert.deepEqual(rest, [true, true, true, true, false]);
  });

  test('audit: an answer that arrived while this process was busy is read, not timed out', async () => {
    const { Worker } = await import('node:worker_threads');
    // an answer through another thread, as one from the network: it waits in the event loop's queue. The flag says
    // that it was sent, whatever else keeps this machine busy
    const flag = new Int32Array(new SharedArrayBuffer(4));
    const w = new Worker("const { parentPort, workerData } = require('node:worker_threads'); parentPort.on('message', (n) => { parentPort.postMessage(n); Atomics.store(workerData, 0, n); });", { eval: true, workerData: flag });
    let n = 1;
    const store = { increment: (key, windowMs) => new Promise((resolve) => { w.once('message', (count) => resolve({ count, resetMs: windowMs })); w.postMessage(++n); }) };
    try {
      const l = new RateLimiter({ max: 1, store, storeTimeoutMs: 100 });
      const hit = l.hit('1.2.3.4'); // the store counts 2: over the limit; this process alone would count 1
      const start = performance.now();
      while (Atomics.load(flag, 0) !== 2 || performance.now() - start < 200);
      assert.deepEqual(await hit, { ok: false, retryAfter: 60 });
    } finally {
      await w.terminate();
    }
  });

  test('audit: whatever a store answers or rejects with, nothing is thrown', async () => {
    const cases = [
      () => Promise.reject(Object.create(null)),
      () => Promise.reject(undefined),
      async () => ({ get count() { throw new Error('getter'); }, resetMs: 1 }),
      () => { throw Object.create(null); },
      () => ({ get then() { throw new Error('then'); } }),
      async () => ({ count: 1, resetMs: NaN }),
    ];
    for (const increment of cases) assert.equal((await new RateLimiter({ store: { increment } }).hit('1.2.3.4')).ok, true, String(increment));
    assert.deepEqual(new RateLimiter({ max: 1, store: { increment: () => ({ count: 2, resetMs: 1e300 }) } }).hit('1.2.3.4'), { ok: false, retryAfter: 60 });
    assert.throws(() => new RateLimiter({ store: cases[0], storeTimeoutMs: 2 ** 31 }), /storeTimeoutMs must be at most 60000/);
  });

  test('audit: after a failure one request at a time asks the store again', async () => {
    let calls = 0;
    const store = { increment: () => { calls++; return new Promise(() => {}); } };
    const l = new RateLimiter({ max: 1e6, store, storeTimeoutMs: 20 });
    await l.hit('1.2.3.4');
    await new Promise((r) => setTimeout(r, 1050));
    await Promise.all(Array.from({ length: 50 }, () => l.hit('1.2.3.4')));
    assert.equal(calls, 2);
  });

  test('audit: limiters with different windows can share a MemoryStore: a full one drops the expired, not the live', async () => {
    const m = new MemoryStore({ maxKeys: 100 });
    for (let i = 0; i < 2; i++) m.increment('login', 900_000);
    for (let i = 0; i < 99; i++) m.increment(`k${i}`, 5);
    await new Promise((r) => setTimeout(r, 20));
    m.increment('new', 5);
    m.increment('new2', 5);
    assert.equal(m.increment('login', 900_000).count, 3);
  });

  test('a store that hangs is left alone for a second, then asked again', async () => {
    let calls = 0;
    let up = false;
    const store = { increment: () => { calls++; return up ? { count: 1, resetMs: 1000 } : new Promise(() => {}); } };
    const l = new RateLimiter({ max: 100, store, storeTimeoutMs: 20 });
    await l.hit('1.2.3.4');
    for (let i = 0; i < 20; i++) assert.deepEqual(l.hit('1.2.3.4'), { ok: true }, 'at once: no request waits for the store');
    assert.equal(calls, 1);
    up = true;
    await new Promise((r) => setTimeout(r, 1100));
    assert.deepEqual(l.hit('1.2.3.4'), { ok: true });
    assert.equal(calls, 2);
  });
});

describe('[ratelimit] a shared store in the app', () => {
  test('two instances of the app share one limit, and a failing store is an event', async () => {
    const store = sharedStore();
    const events = [];
    const options = { rateLimit: { max: 3, store }, onSecurityEvent: (e) => events.push(e.type) };
    const a = await start((app) => app.get('/', { public: true }, () => ({ ok: true })), options);
    const b = await start((app) => app.get('/', { public: true }, () => ({ ok: true })), options);
    try {
      const statuses = [];
      for (const s of [a, b, a, b]) statuses.push((await s.request('GET', '/')).status);
      assert.deepEqual(statuses, [200, 200, 200, 429], 'three requests in all, whichever instance took them');
      assert.ok(store.keys.every((k) => k.startsWith('lootless:app:')), store.keys.join());
    } finally {
      await a.close();
      await b.close();
    }
    const broken = await start((app) => app.get('/', { public: true }, () => ({ ok: true })), { rateLimit: { max: 1, store: { increment() { throw new Error('down'); } } }, onSecurityEvent: (e) => events.push(e.type) });
    try {
      assert.equal((await broken.request('GET', '/')).status, 200);
      assert.equal((await broken.request('GET', '/')).status, 429, 'the limit holds in this process while the store is down');
      assert.ok(events.includes('rate_limit_store_error'), events.join());
    } finally {
      await broken.close();
    }
  });

  test('a route\'s limiter counts apart from the app\'s in the same store', async () => {
    const store = sharedStore();
    const s = await start((app) => app.post('/login', { public: true, csrf: false, rateLimit: { max: 1, store } }, () => ({ ok: true })), { rateLimit: { max: 100, store } });
    try {
      assert.equal((await s.request('POST', '/login', { body: {} })).status, 200);
      assert.equal((await s.request('POST', '/login', { body: {} })).status, 429);
      assert.ok(store.keys.some((k) => k.startsWith('lootless:route POST /login:')), store.keys.join());
      assert.ok(store.keys.some((k) => k.startsWith('lootless:app:')), store.keys.join());
    } finally {
      await s.close();
    }
  });
});
