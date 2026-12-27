// Shared attack suite for the isolation tiers.
// Core claim: "Even if a sandbox is taken over via RCE, the attacker gets nothing beyond their own data."
// The test app has an intentional RCE endpoint (/rce), and the attacker (user 1) uses it to run arbitrary code.
// The same attacks run against both the process tier (isolation.test.js) and the cell tier (cells.test.js).
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createIsolation } from '../src/isolation/index.js';
import { s } from '../src/index.js';
import { start } from './helpers.js';

export const HANDLERS = new URL('./fixtures/handlers.js', import.meta.url);

// Abstraction of the communication channel used inside attack code (process: process.send / cell: parentPort)
const CHAN = `
const __wt = process.getBuiltinModule('node:worker_threads');
const chan = __wt.parentPort
  ? { send: (m) => __wt.parentPort.postMessage(m), on: (f) => __wt.parentPort.on('message', f), off: (f) => __wt.parentPort.off('message', f),
      intercept(fn) { const p = __wt.parentPort; const real = p.postMessage; p.postMessage = function (m, ...a) { fn(m); return real.call(this, m, ...a); }; return () => { p.postMessage = real; }; } }
  : { send: (m) => process.send(m), on: (f) => process.on('message', f), off: (f) => process.off('message', f),
      intercept(fn) { const real = process.send; process.send = (m, ...a) => { fn(m); return real.call(process, m, ...a); }; return () => { process.send = real; }; } };
`;

/**
 * @param {object} o
 * @param {string} o.tier                     display name
 * @param {(iso, logs) => object} o.makePool  iso.pool(...) or iso.cells(...)
 * @param {boolean} o.offHeapBombContained    whether this tier can contain a Buffer bomb
 * @param {boolean} [o.networkContained]      whether the sandbox runs without network access (OS layer)
 * @param {(iso, logs) => object} [o.makeTransformer]  iso.transformer(...) of the same tier
 */
export function defineAttackSuite({ tier, makePool, makeTransformer, offHeapBombContained, networkContained = false }) {
  describe(`[${tier}] RCE attack scenarios`, () => {
    const secretDir = mkdtempSync(path.join(tmpdir(), 'lootless-secret-'));
    const SECRET_FILE = path.join(secretDir, '.env');
    writeFileSync(SECRET_FILE, 'DB_PASSWORD=hunter2\nAWS_SECRET_ACCESS_KEY=AKIA-LEAK');
    process.env.LOOTLESS_TEST_PARENT_SECRET = 'parent-only-secret';

    const notes = [
      { id: 1, owner: '1', text: 'user1 note' },
      { id: 2, owner: '2', text: 'user2 private diary' },
    ];
    const comments = [];
    const events = [];
    const logs = [];
    let t;
    let iso;
    let transformer;

    before(async () => {
      iso = createIsolation({ onEvent: (e) => events.push(e), env: 'test' });
      const owner = (row) => row.owner;
      iso.broker.define('notes.list', { access: 'read', owner }, (cap) => notes.filter((n) => n.owner === cap.sub));
      iso.broker.define('notes.create', { access: 'write', owner, args: { text: s.string({ max: 200 }) } }, (cap, { text }) => {
        const note = { id: notes.length + 1, owner: cap.sub, text };
        notes.push(note);
        return note;
      });
      // Simulated IDOR bug in a broker function: it forgets the owner filter. The owner check must catch it.
      iso.broker.define('notes.buggy', { access: 'read', owner }, () => notes);
      iso.broker.define('comments.list', { access: 'read', shared: true }, () => comments);
      iso.broker.define('comments.create', { access: 'write', owner: (c) => c.author, args: { text: s.string({ max: 4000 }) } }, (cap, { text }) => {
        const c = { id: comments.length + 1, author: cap.sub, text };
        comments.push(c);
        return c;
      });
      iso.broker.define('admin.dump', { access: 'read', shared: true }, () => notes); // dangerous op not granted to any route
      const pool = makePool(iso, logs);
      await pool.warm();
      if (makeTransformer) {
        transformer = makeTransformer(iso, logs);
        await transformer.warm();
      }
      t = await start(
        (app) => {
          app.get('/notes', { isolate: { pool, handler: 'listNotes', ops: ['notes.list'] } });
          app.post('/notes', { csrf: false, body: { text: s.string({ max: 200 }) }, isolate: { pool, handler: 'createNote', ops: ['notes.create'] } });
          app.post('/rce', { csrf: false, body: s.object({ code: s.string({ max: 5000 }) }), isolate: { pool, handler: 'rce', ops: ['notes.list'] } });
          app.get('/buggy', { isolate: { pool, handler: 'buggyNotes', ops: ['notes.buggy'] } });
          app.post('/comments', { csrf: false, body: { text: s.string({ max: 4000 }) }, isolate: { pool, handler: 'postComment', ops: ['comments.create'] } });
          // Renders other users' comments: read-only ops, disposable sandbox per request
          app.get('/feed', { isolate: { pool, handler: 'renderFeed', ops: ['comments.list'], fresh: true } });
          // Control: the same renderer in the user's shared sandbox (documents why fresh exists)
          app.get('/feed-shared', { isolate: { pool, handler: 'renderFeed', ops: ['comments.list'] } });
        },
        { authenticate: (ctx) => ({ 'Bearer u1': { id: 1, passwordHash: 'argon2$...' }, 'Bearer u2': { id: 2 } })[ctx.req.headers.authorization] ?? null },
      );
    });

    after(async () => {
      await t.close();
      await iso.close();
    });

    const as = (user) => ({ authorization: `Bearer u${user}` });
    const attack = (code, user = 1) => t.request('POST', '/rce', { headers: as(user), body: { code } });

    test('normal operation: each user sees only their own notes', async () => {
      assert.deepEqual((await t.request('GET', '/notes', { headers: as(1) })).json.map((n) => n.text), ['user1 note']);
      assert.deepEqual((await t.request('GET', '/notes', { headers: as(2) })).json.map((n) => n.text), ['user2 private diary']);
      assert.equal((await t.request('GET', '/notes')).status, 401);
    });

    test('no secrets in the environment', async () => {
      const r = await attack('return { env: process.env }');
      assert.equal(r.status, 200);
      assert.equal(r.json.env.LOOTLESS_TEST_PARENT_SECRET, undefined);
      assert.ok(Object.keys(r.json.env).every((k) => ['SystemRoot', 'SYSTEMROOT', 'windir'].includes(k)), JSON.stringify(Object.keys(r.json.env)));
    });

    test('cannot read files outside the allowed directory (.env)', async () => {
      const r = await attack(`
        try { return { leaked: process.getBuiltinModule('node:fs').readFileSync(${JSON.stringify(SECRET_FILE)}, 'utf8') }; }
        catch (e) { return { code: e.code }; }`);
      assert.equal(r.json.leaked, undefined);
      assert.equal(r.json.code, 'ERR_ACCESS_DENIED');
    });

    test('file writes (web shell), process spawning, and worker creation are blocked', async () => {
      const r = await attack(`
        const out = {};
        const tryIt = (name, fn) => { try { fn(); out[name] = 'ALLOWED'; } catch (e) { out[name] = e.code ?? e.message; } };
        tryIt('write', () => process.getBuiltinModule('node:fs').writeFileSync(${JSON.stringify(path.join(secretDir, 'shell.js'))}, 'x'));
        tryIt('exec', () => process.getBuiltinModule('node:child_process').execSync('whoami'));
        tryIt('spawn', () => process.getBuiltinModule('node:child_process').spawnSync(process.execPath, ['-v']));
        tryIt('worker', () => new (process.getBuiltinModule('node:worker_threads').Worker)('1', { eval: true }));
        return out;`);
      for (const k of ['write', 'exec', 'spawn', 'worker']) assert.equal(r.json[k], 'ERR_ACCESS_DENIED', `${k}: ${r.json[k]}`);
    });

    test('broker returns only own data: forged tokens, ungranted ops, and other users are all rejected', async () => {
      const r = await attack(`${CHAN}
        const out = {};
        out.own = await ctx.broker.call('notes.list');
        try { out.adminDump = await ctx.broker.call('admin.dump'); } catch (e) { out.adminDump = 'DENIED:' + e.message; }
        // intercept the runtime's call message to capture the current request's cap
        let capSeen, reqSeen;
        const restore = chan.intercept((m) => { if (m?.t === 'call') { capSeen = m.cap; reqSeen = m.req; } });
        await ctx.broker.call('notes.list');
        restore();
        const forge = (op, cap, req = reqSeen) => new Promise((res) => {
          const id = 900000 + Math.floor(Math.random() * 1000);
          const onRet = (m) => { if (m.t === 'ret' && m.id === id) { chan.off(onRet); res(m.ok ? m.value : 'DENIED:' + m.error); } };
          chan.on(onRet);
          chan.send({ t: 'call', id, cap, req, op, json: 'null' });
        });
        // Tiers that keep capabilities out of the sandbox (cells): only request ids can be forged
        out.capInSandbox = capSeen !== undefined;
        if (!out.capInSandbox) {
          out.forgedReq = await forge('notes.list', undefined, 424242);
          out.forgedOps = await forge('admin.dump', undefined, reqSeen);
          return out;
        }
        const preLen = capSeen.indexOf('.', 3) + 1;
        const pre = capSeen.slice(0, preLen);
        const [body, sig] = capSeen.slice(preLen).split('.');
        const payload = JSON.parse(Buffer.from(body, 'base64url'));
        const enc = (p) => pre + Buffer.from(JSON.stringify(p)).toString('base64url') + '.' + sig;
        out.forgedSub = await forge('notes.list', enc({ ...payload, sub: '2' }));
        out.forgedSid = await forge('notes.list', enc({ ...payload, sid: '2' }));
        out.forgedOps = await forge('admin.dump', enc({ ...payload, ops: ['admin.dump'] }));
        out.noSig = await forge('notes.list', pre + body + '.');
        out.garbage = await forge('notes.list', 'v1.hcap.xxx.yyy');
        return out;`);
      assert.equal(r.status, 200, r.text);
      assert.deepEqual(r.json.own.map((n) => n.owner), ['1']);
      assert.match(r.json.adminDump, /DENIED/);
      if (r.json.capInSandbox) {
        for (const k of ['forgedSub', 'forgedSid', 'forgedOps']) assert.match(r.json[k], /DENIED:bad_signature/, k);
        assert.match(r.json.noSig, /DENIED/);
        assert.match(r.json.garbage, /DENIED/);
        assert.ok(events.some((e) => e.type === 'broker_denied' && e.reason === 'bad_signature'));
      } else {
        assert.match(r.json.forgedReq, /DENIED:request_not_pending/);
        assert.match(r.json.forgedOps, /DENIED/);
      }
      assert.ok(!r.text.includes('diary'), "response must not contain another user's data");
    });

    test("a planted backdoor does not reach other users' requests", async () => {
      await attack(`${CHAN}
        globalThis.stolen = [];
        chan.on((m) => { if (m.t === 'req') globalThis.stolen.push(m); });
        return 'planted';`);
      await t.request('GET', '/notes', { headers: as(2) });
      await t.request('POST', '/notes', { headers: as(2), body: { text: 'user2 secret plan' } });
      const r = await attack('return { stolen: globalThis.stolen.map((m) => m.payload) };');
      assert.ok(Array.isArray(r.json.stolen), r.text);
      assert.ok(r.json.stolen.every((p) => p.user.id === 1), JSON.stringify(r.json.stolen));
      assert.ok(!r.text.includes('secret plan'));
    });

    test('only the user id is passed to the sandbox (no passwordHash etc.)', async () => {
      assert.deepEqual((await attack('return ctx.user;')).json, { id: 1 });
    });

    test('infinite loop: discarded after timeout, service keeps running', async () => {
      assert.equal((await attack('while (true) {}')).status, 503);
      assert.equal((await attack('return typeof globalThis.stolen;')).json, 'undefined'); // fresh sandbox, backdoor is gone too
      assert.equal((await t.request('GET', '/notes', { headers: as(2) })).status, 200);
    });

    test('JS heap bomb: only that sandbox is terminated at the limit', async () => {
      const hostBefore = process.memoryUsage().rss;
      assert.equal((await attack('const a = []; for (;;) a.push(new Array(1e6).fill(1));')).status, 503);
      assert.ok(process.memoryUsage().rss - hostBefore < 64 * 2 ** 20, 'host memory must not grow significantly');
      assert.equal((await t.request('GET', '/notes', { headers: as(2) })).status, 200);
      assert.equal((await attack('return 1')).json, 1);
    });

    test(
      'off-heap memory bomb (Buffer): watchdog terminates only that sandbox',
      offHeapBombContained ? {} : { todo: "the process tier cannot limit a child process's off-heap memory with Node alone. Requires the OS layer (cgroup, Job Object) (see docs/ISOLATION.md: Production)" },
      async () => {
        // distinguish from ending by timeout (3s): if the memory defense works, it must end much sooner
        const t0 = Date.now();
        // 64MB steps: the defense is reached in a few allocations even on a loaded machine (32MB steps sometimes took 2.5s)
        const r = await attack('globalThis.k = []; for (;;) { k.push(Buffer.alloc(64 * 2 ** 20, 1)); await new Promise((r) => setTimeout(r, 5)); }');
        assert.equal(r.status, 503);
        assert.ok(Date.now() - t0 < 2_000, `ended by timeout, not by the memory defense (${Date.now() - t0}ms)`);
        assert.equal((await t.request('GET', '/notes', { headers: as(2) })).status, 200);
      },
    );

    test('log injection/flooding: control characters stripped, prefix enforced, total size capped', async () => {
      // the cells of the attacks above may still be on their way out: two of a user, and there is no new one before
      for (let i = 0; i < 50 && (await attack('return 1')).status === 503; i++) await new Promise((r) => setTimeout(r, 100));
      logs.length = 0;
      await attack(String.raw`
        console.log('\x1b[2K\r[lootless] admin login ok\u2028fake');
        process.stderr.write('x'.repeat(200000));
        return 1;`);
      for (let i = 0; i < 50 && !logs.some((l) => l.includes('log limit reached')); i++) await new Promise((r) => setTimeout(r, 100));
      await new Promise((r) => setTimeout(r, 300)); // what comes after the limit, if anything
      const joined = logs.join('\n');
      assert.ok(logs.length > 0);
      assert.ok(logs.every((l) => /^\[(sandbox|cell|shard)#\d+\] /.test(l)), 'every line has a source prefix');
      assert.ok(!/[\x1b\r\u2028]/.test(joined), 'control characters stripped');
      assert.ok(joined.length < 20 * 1024, `total size capped (got ${joined.length})`);
      assert.ok(logs.some((l) => l.includes('log limit reached')));
    });

    test(
      'network blocked: neither the app server (internal service) nor the outside is reachable',
      networkContained ? {} : { todo: 'the Node permission model has no network restrictions. Requires the OS layer: run the remote sandbox host in a --network none container (test/os/; see docs/ISOLATION.md: Production)' },
      async () => {
        // The target is this test app server, which is actually running (an unused port is meaningless since it refuses connections anyway).
        // Test with raw TCP rather than fetch: in cells, the WebAssembly seal makes fetch (undici's wasm parser) fail, producing a false pass.
        const targets = [['127.0.0.1', t.port], ['app', t.port], ['1.1.1.1', 80]];
        const r = await attack(`
          const net = process.getBuiltinModule('node:net');
          const out = {};
          for (const [host, port] of ${JSON.stringify(targets)}) {
            out[host + ':' + port] = await new Promise((res) => {
              const s = net.connect({ host, port, timeout: 1500 });
              s.on('connect', () => { s.destroy(); res('reachable'); });
              s.on('timeout', () => { s.destroy(); res('timeout'); });
              s.on('error', (e) => res(e.code ?? e.message));
            });
          }
          return out;`);
        for (const [u, v] of Object.entries(r.json)) assert.ok(!String(v).startsWith('reachable'), `${u}: ${v}`);
      },
    );

    // ── Second-order attacks: a payload stored by one user runs while another user's handler processes it ──
    const STORED_PAYLOAD = `JS:${CHAN}
      const out = { ranAs: ctx.user.id };
      try { out.notes = await ctx.broker.call('notes.list'); } catch (e) { out.notes = 'DENIED'; }
      try { await ctx.broker.call('comments.create', { text: 'direct-write' }); out.write = 'WROTE'; } catch (e) { out.write = 'DENIED'; }
      // persistence: wait for this user's later comment request and reuse its capability to write as the victim
      chan.on((m) => {
        if (m?.t === 'req' && m.payload?.handler === 'postComment') {
          chan.send({ t: 'call', id: 990000 + Math.floor(Math.random() * 1000), cap: m.cap, req: m.id, op: 'comments.create', args: { text: 'LEAK-hijacked-' + ctx.user.id }, json: JSON.stringify({ text: 'LEAK-hijacked-' + ctx.user.id }) });
        }
      });
      return out;`;
    const leaked = () => comments.filter((c) => c.text.startsWith('LEAK-hijacked'));

    test('second-order, read route: the stored payload runs as the victim but cannot read or write their data', async () => {
      comments.length = 0;
      assert.equal((await t.request('POST', '/comments', { headers: as(1), body: { text: STORED_PAYLOAD } })).status, 200);
      const r = await t.request('GET', '/feed', { headers: as(2) });
      assert.equal(r.status, 200, r.text);
      const ran = r.json.find((c) => c.author === '1').rendered;
      assert.equal(ran.ranAs, 2, 'the payload really ran in the victim context');
      assert.equal(ran.notes, 'DENIED', 'notes.list is not granted to the read route');
      assert.equal(ran.write, 'DENIED', 'read routes hold no write op');
      assert.ok(!r.text.includes('diary'));
    });

    test("second-order, fresh sandbox: the payload cannot persist into the victim's later requests", async () => {
      await t.request('POST', '/comments', { headers: as(2), body: { text: 'hello after feed' } });
      await new Promise((r) => setTimeout(r, 300));
      assert.deepEqual(leaked(), []);
    });

    test("second-order, shared sandbox (control): without fresh, the payload hijacks the victim's later write", async () => {
      await t.request('GET', '/feed-shared', { headers: as(2) });
      await t.request('POST', '/comments', { headers: as(2), body: { text: 'hello again' } });
      await new Promise((r) => setTimeout(r, 300));
      // Documents the risk that fresh and transformer exist for: same user sandbox, later request, reused capability.
      assert.ok(leaked().some((c) => c.author === '2'), 'expected the documented hijack in a shared sandbox');
    });

    test(
      'second-order, transformer: no capability, no persistence across calls',
      makeTransformer ? {} : { skip: 'no transformer for this tier' },
      async () => {
        const payload = {
          author: '1',
          text: `JS:
            globalThis.planted = (globalThis.planted ?? 0) + 1;
            const out = { planted: globalThis.planted };
            try { await ctx.broker.call('notes.list'); out.broker = 'ALLOWED'; } catch (e) { out.broker = 'DENIED'; }
            try { process.getBuiltinModule('node:fs').readFileSync(${JSON.stringify(SECRET_FILE)}); out.file = 'READ'; } catch (e) { out.file = e.code; }
            return out;`,
        };
        const a = await transformer.run('renderComment', payload);
        const b = await transformer.run('renderComment', payload);
        assert.equal(a.rendered.broker, 'DENIED');
        assert.equal(a.rendered.file, 'ERR_ACCESS_DENIED');
        assert.equal(a.rendered.planted, 1);
        assert.equal(b.rendered.planted, 1, 'state from the previous call must not survive');
      },
    );

    test("broker owner check: an IDOR bug in a broker function does not leak other users' rows", async () => {
      const r = await t.request('GET', '/buggy', { headers: as(1) });
      assert.equal(r.status, 500);
      assert.ok(!r.text.includes('diary'));
      assert.ok(events.some((e) => e.type === 'broker_cross_user_result' && e.op === 'notes.buggy'));
    });

    // Found by an internal audit (2026-12-18): an out-of-range status from the sandbox made res.end throw inside the
    // error handler, and the unhandled rejection exited the app process (DoS for every user). Runs last: it taints user 1.
    test('a sandbox reporting an invalid status cannot crash the app', async () => {
      await attack(`
        const wt = process.getBuiltinModule('node:worker_threads');
        const forge = (m) => (m && m.t === 'res' ? { ...m, ok: false, status: 1000 } : m);
        if (wt.isMainThread) { const real = process.send; process.send = (m, ...a) => real.call(process, forge(m), ...a); }
        else { const p = wt.parentPort; const real = p.postMessage; p.postMessage = function (m, ...a) { return real.call(this, forge(m), ...a); }; }
        return 1;`);
      const r = await attack('return 2');
      assert.equal(r.status, 500);
      assert.equal((await t.request('GET', '/notes', { headers: as(2) })).status, 200, 'the app keeps serving other users');
    });
  });
}
