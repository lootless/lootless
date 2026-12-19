// Wasm tier: the same threats as test/attack-suite.js, written for an environment with no Node APIs.
// Every success condition is checked against a real value, so a payload that merely crashes cannot pass a test.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { s } from '../src/index.js';
import { createIsolation, ENGINE_SHA256 } from '../src/isolation/index.js';
import { start } from './helpers.js';

const SOURCE = new URL('./fixtures/wasm-handlers.js', import.meta.url);

describe('[wasm] RCE attack scenarios', () => {
  const notes = [
    { id: 1, owner: '1', text: 'user1 note' },
    { id: 2, owner: '2', text: 'user2 private diary' },
  ];
  const comments = [];
  const events = [];
  let t;
  let iso;
  let pool;

  before(async () => {
    iso = createIsolation({ env: 'production', onEvent: (e) => events.push(e) });
    const owner = (row) => row.owner;
    iso.broker.define('notes.list', { access: 'read', owner }, (cap) => notes.filter((n) => n.owner === cap.sub));
    iso.broker.define('notes.create', { access: 'write', owner, args: { text: s.string({ max: 200 }) } }, (cap, { text }) => {
      const n = { id: notes.length + 1, owner: cap.sub, text };
      notes.push(n);
      return n;
    });
    iso.broker.define('notes.buggy', { access: 'read', owner }, () => notes);
    iso.broker.define('admin.dump', { access: 'read', shared: true }, () => notes);
    iso.broker.define('comments.list', { access: 'read', shared: true }, () => comments);
    iso.broker.define('comments.create', { access: 'write', owner: (c) => c.author, args: { text: s.string({ max: 4000 }) } }, (cap, { text }) => {
      const c = { id: comments.length + 1, author: cap.sub, text };
      comments.push(c);
      return c;
    });
    // local runners in production must be acknowledged, as for the other tiers (tested below)
    pool = iso.wasm({ source: SOURCE, instances: 4, cpuMs: 100, timeoutMs: 3_000, unsafeLocal: true });
    await pool.warm();
    t = await start(
      (app) => {
        app.get('/notes', { isolate: { pool, handler: 'listNotes', ops: ['notes.list'] } });
        app.post('/notes', { csrf: false, body: { text: s.string({ max: 200 }) }, isolate: { pool, handler: 'createNote', ops: ['notes.create'] } });
        app.post('/rce', { csrf: false, body: s.object({ code: s.string({ max: 5000 }) }), isolate: { pool, handler: 'rce', ops: ['notes.list'] } });
        app.get('/buggy', { isolate: { pool, handler: 'buggyNotes', ops: ['notes.buggy'] } });
        app.post('/comments', { csrf: false, body: { text: s.string({ max: 4000 }) }, isolate: { pool, handler: 'postComment', ops: ['comments.create'] } });
        app.get('/feed', { isolate: { pool, handler: 'renderFeed', ops: ['comments.list'] } });
        app.get('/ping', { public: true }, () => ({ ok: true }));
        app.post('/upload', { csrf: false, upload: { types: ['text/plain'] }, isolate: { pool, handler: 'fileInfo', ops: [] } });
      },
      { authenticate: (ctx) => ({ 'Bearer u1': { id: 1, passwordHash: 'argon2$...' }, 'Bearer u2': { id: 2 } })[ctx.req.headers.authorization] ?? null, rateLimit: false },
    );
  });
  after(async () => {
    await t.close();
    await iso.close();
  });

  const as = (u) => ({ authorization: `Bearer u${u}` });
  const attack = (code, u = 1) => t.request('POST', '/rce', { headers: as(u), body: { code } });

  test('the engine binary matches the reproducible build hash', () => {
    const bytes = readFileSync(fileURLToPath(new URL('../src/isolation/vendor/quickjs.wasm', import.meta.url)));
    assert.equal(createHash('sha256').update(bytes).digest('hex'), ENGINE_SHA256);
  });

  test('normal operation: each user sees only their own notes', async () => {
    assert.deepEqual((await t.request('GET', '/notes', { headers: as(1) })).json.map((n) => n.text), ['user1 note']);
    assert.deepEqual((await t.request('GET', '/notes', { headers: as(2) })).json.map((n) => n.text), ['user2 private diary']);
  });

  test('no ambient authority: Node, timers, network, wasm, and module loading do not exist', async () => {
    const r = await attack(`
      const out = {};
      for (const k of ['process', 'require', 'module', 'Buffer', 'fetch', 'XMLHttpRequest', 'WebSocket', 'setTimeout', 'setInterval',
        'queueMicrotask', 'WebAssembly', 'SharedArrayBuffer', 'Atomics', 'Worker', 'std', 'os', 'console', 'navigator'])
        out[k] = typeof globalThis[k];
      try { await import('fs'); out.import = 'LOADED'; } catch (e) { out.import = 'FAILED'; }
      out.globals = Object.getOwnPropertyNames(globalThis).filter((k) => !/^[A-Z]/.test(k)).sort();
      return out;`);
    assert.equal(r.status, 200, r.text);
    for (const k of ['process', 'require', 'module', 'Buffer', 'fetch', 'XMLHttpRequest', 'WebSocket', 'setTimeout', 'setInterval', 'WebAssembly', 'Worker', 'std', 'os', 'navigator']) {
      assert.equal(r.json[k], 'undefined', k);
    }
    assert.equal(r.json.import, 'FAILED');
  });

  test('the capability token never enters the sandbox', async () => {
    const r = await attack(`return { input: typeof __input === "undefined" ? null : __input, ctx: JSON.stringify(ctx), keys: Object.keys(ctx) };`);
    assert.equal(r.status, 200, r.text);
    assert.equal(r.json.input, null, "the load input (seed) is removed before the file runs");
    assert.ok(!/hcap|v1\.cap/.test(r.text), 'no token anywhere inside');
    assert.deepEqual(r.json.keys.sort(), ['body', 'broker', 'files', 'method', 'params', 'query', 'user'].sort());
  });

  test('broker: own data only; ops outside the route grant are denied; raw __call gains nothing', async () => {
    const r = await attack(`
      const out = { own: await ctx.broker.call('notes.list') };
      try { out.dump = await ctx.broker.call('admin.dump'); } catch (e) { out.dump = 'DENIED'; }
      try { out.write = await ctx.broker.call('notes.create', { text: 'x' }); } catch (e) { out.write = 'DENIED'; }
      try { out.raw = await __call('admin.dump', '{}'); } catch (e) { out.raw = 'DENIED'; }
      return out;`);
    assert.deepEqual(r.json.own.map((n) => n.owner), ['1']);
    assert.equal(r.json.dump, 'DENIED');
    assert.equal(r.json.write, 'DENIED');
    assert.equal(r.json.raw, 'DENIED');
    assert.ok(!r.text.includes('diary'));
  });

  test('no persistence: every request gets a fresh runtime', async () => {
    await attack('globalThis.backdoor = "planted"; Object.prototype.polluted = 1; return 1;');
    for (const u of [1, 2]) {
      const r = await attack('return { backdoor: typeof globalThis.backdoor, polluted: typeof ({}).polluted };', u);
      assert.deepEqual(r.json, { backdoor: 'undefined', polluted: 'undefined' }, `user ${u}`);
    }
  });

  test('memory bombs stop at the runtime limit; the host stays small', async () => {
    const rss0 = process.memoryUsage().rss;
    const bombs = [
      'const a = []; for (;;) a.push(new Array(1e5).fill(1));',
      'const a = []; for (;;) a.push(new Uint8Array(1 << 24));',
      'let s = "x"; for (;;) s += s;',
    ];
    for (const code of bombs) {
      const t0 = Date.now();
      const r = await attack(code);
      assert.equal(r.status, 503, code);
      assert.ok(Date.now() - t0 < 2_000, `${code}: ${Date.now() - t0}ms`);
    }
    assert.ok(process.memoryUsage().rss - rss0 < 150 * 2 ** 20, 'host memory did not balloon');
    assert.equal((await t.request('GET', '/notes', { headers: as(2) })).status, 200);
  });

  test('CPU: infinite loops and deep recursion are cut off within the cpu budget', async () => {
    for (const code of ['for (;;) {}', 'const f = () => f(); f();', 'while (true) JSON.stringify({ a: [1, 2, 3] });']) {
      const t0 = Date.now();
      assert.equal((await attack(code)).status, 503, code);
      assert.ok(Date.now() - t0 < 1_000, `${code}: ${Date.now() - t0}ms`);
    }
  });

  // Found by an internal audit (2026-12-18): the CPU budget was re-armed on every resume after a broker call, so a
  // payload that spins and then calls a (rejected) op in a loop ran for about 50x its budget.
  test('the CPU budget covers the whole request, across broker calls', async () => {
    const t0 = Date.now();
    const r = await attack(`
      const spin = (ms) => { const e = Date.now() + ms; while (Date.now() < e); };
      for (let i = 0; i < 60; i++) { spin(80); try { await ctx.broker.call('no.such.op'); } catch {} }
      return 'finished';`);
    assert.equal(r.status, 503);
    assert.ok(Date.now() - t0 < 1_000, `took ${Date.now() - t0}ms`);
  });

  test('a CPU-bound payload runs in a runner process and does not stall the app', async () => {
    const bomb = attack('for (;;) {}');
    await new Promise((r) => setTimeout(r, 20));
    const t0 = Date.now();
    assert.equal((await t.request('GET', '/ping')).status, 200);
    assert.ok(Date.now() - t0 < 50, `app stalled for ${Date.now() - t0}ms`);
    assert.equal((await bomb).status, 503);
  });

  test('second-order: a stored payload runs as the victim, cannot use other ops, and cannot persist', async () => {
    comments.length = 0;
    const payload = `JS:
      const out = { ranAs: ctx.user.id };
      try { out.notes = await ctx.broker.call('notes.list'); } catch (e) { out.notes = 'DENIED'; }
      try { await ctx.broker.call('comments.create', { text: 'LEAK-direct' }); out.write = 'WROTE'; } catch (e) { out.write = 'DENIED'; }
      globalThis.hook = true;
      return out;`;
    assert.equal((await t.request('POST', '/comments', { headers: as(1), body: { text: payload } })).status, 200);
    const r = await t.request('GET', '/feed', { headers: as(2) });
    assert.equal(r.status, 200, r.text);
    const ran = r.json.find((c) => c.author === '1').rendered;
    assert.deepEqual(ran, { ranAs: 2, notes: 'DENIED', write: 'DENIED' });
    // the victim's next request starts clean, even without fresh: true
    await t.request('POST', '/comments', { headers: as(2), body: { text: 'hello' } });
    assert.equal((await attack('return typeof globalThis.hook;', 2)).json, 'undefined');
    assert.ok(!comments.some((c) => c.text.startsWith('LEAK')));
  });

  test('broker owner check catches an IDOR bug in a broker function', async () => {
    const r = await t.request('GET', '/buggy', { headers: as(1) });
    assert.equal(r.status, 500);
    assert.ok(!r.text.includes('diary'));
    assert.ok(events.some((e) => e.type === 'broker_cross_user_result'));
  });

  test('concurrency: parallel requests from different users never mix data', async () => {
    const rs = await Promise.all(Array.from({ length: 40 }, (_, i) => t.request('GET', '/notes', { headers: as((i % 2) + 1) })));
    rs.forEach((r, i) => assert.deepEqual(r.json.map((n) => n.owner), [String((i % 2) + 1)]));
  });

  test('uploads reach wasm handlers as data', async () => {
    const B = 'b0undary';
    const body = Buffer.from(`--${B}\r\nContent-Disposition: form-data; name="f"; filename="a.txt"\r\n\r\nhello wasm\r\n--${B}--\r\n`);
    const r = await t.request('POST', '/upload', { headers: { ...as(1), 'content-type': `multipart/form-data; boundary=${B}` }, body });
    assert.equal(r.status, 200, r.text);
    assert.deepEqual(r.json, [{ field: 'f', type: 'text/plain', size: 10, base64Length: 16 }]);
  });

  test('regression: sequential reuse of one instance never parses leftovers from the previous request', async () => {
    // A missing NUL terminator once let QuickJS read past the source into an earlier request's bytes.
    const single = iso.wasm({ source: SOURCE, instances: 1, runners: 1, unsafeLocal: true });
    const big = 'x'.repeat(3000);
    for (let i = 0; i < 300; i++) {
      const handler = i % 2 ? 'postComment' : 'listNotes';
      const ops = i % 2 ? ['comments.create'] : ['notes.list'];
      const value = await single.run({ user: { id: 1 }, session: '1', handler, ops, request: { body: { text: i % 2 ? big.slice(0, 1 + (i * 37) % 3000) : '' } } });
      assert.ok(value !== undefined, `iteration ${i}`);
    }
  });
});

test('local wasm runners in production need remote or unsafeLocal', async () => {
  const iso = createIsolation({ env: 'production' });
  try {
    assert.throws(() => iso.wasm({ source: SOURCE }), /local wasm runners in production/);
  } finally {
    await iso.close();
  }
});
