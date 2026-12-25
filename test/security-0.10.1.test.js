// Regressions of the 0.10.1 security release: each fails on 0.10.0.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createIsolation } from '../src/isolation/index.js';
import { leaves } from '../src/paths.js';
import { packageOf, inside } from '../src/policy.js';
import { createVault, generateVaultKey, memoryKeyStore, startKeyServer } from '../src/vault.js';
import { start } from './helpers.js';

const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
const src = (f) => JSON.stringify(new URL(`../src/${f}`, import.meta.url).href);
const closers = [];
after(async () => {
  for (const c of closers.reverse()) await c();
});

function run(args, cwd) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, args, { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('close', (code) => resolve({ code, out, err }));
  });
}
const script = (code) => run(['--input-type=module', '-e', code]);

test('a name that starts with .. is inside its folder', async () => {
  const root = path.resolve('root');
  assert.equal(leaves('..'), true);
  assert.equal(leaves(path.join('..', 'x')), true);
  assert.equal(leaves('..x'), false);
  assert.equal(inside(path.join(root, '..d', 'x.mjs'), root), true);
  assert.equal(inside(path.join(root, '..', 'x.mjs'), root), false);
  assert.equal(packageOf(path.join(root, 'node_modules', 'a', '..b.js'), root), 'a');

  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-dots-')));
  try {
    const write = (name, text) => {
      mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      writeFileSync(path.join(dir, name), text);
    };
    write('package.json', '{"type":"module"}');
    write('package-lock.json', '{}');
    write('lootless.policy.json', JSON.stringify({ version: 1, allow: { write: [{ path: './data', reason: 'uploads' }], worker: { reason: 'background jobs' } } }));
    const files = ['data/evil.mjs', 'data/..evil.mjs', 'data/..d/evil.mjs'];
    for (const f of files) write(f, 'export default 1;');
    write('app.mjs', `
      import { Worker } from 'node:worker_threads';
      const out = [];
      for (const f of ${JSON.stringify(files)}) {
        out.push(await import('./' + f).then(() => 'ran', (e) => e.code));
        try { await new Worker(new URL('./' + f, import.meta.url)).terminate(); out.push('started'); } catch (e) { out.push(e.code); }
      }
      console.log(JSON.stringify(out));`);
    const r = await run([START, 'app.mjs'], dir);
    assert.deepEqual(JSON.parse(r.out), Array(6).fill('ERR_LOOTLESS_LOCKDOWN'), r.err);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a cookie whose name only looks like __Host- after trimming other whitespace is another cookie', async () => {
  const s = await start((app) => app.get('/', { public: true }, (ctx) => ({ sid: ctx.cookies.get('sid') ?? null })));
  try {
    const sid = async (cookie) => (await s.request('GET', '/', { headers: { cookie } })).json.sid;
    assert.equal(await sid('\u00a0__Host-sid=attacker; __Host-sid=victim'), 'victim');
    assert.equal(await sid('__Host-sid\u00a0=attacker'), null);
    assert.equal(await sid('a=1; \t__Host-sid \t= victim \t'), 'victim', 'spaces and tabs are still optional whitespace');
  } finally {
    await s.close();
  }
});

// in a process of its own: a failure ends the process
test('Shield: clients that leave before the upstream answers neither end the process nor hold upstream connections', async () => {
  const r = await script(`
    import http from 'node:http';
    import net from 'node:net';
    import { createShield } from ${src('shield.js')};
    const wait = (ms) => new Promise((r) => setTimeout(r, ms));
    let open = 0;
    const up = http.createServer((q, res) => {
      open++;
      res.on('close', () => { open--; });
      setTimeout(() => { if (q.url === '/500') res.statusCode = 500; res.end('ok'); }, q.url === '/slow' ? 5000 : 60);
    });
    await new Promise((r) => up.listen(0, '127.0.0.1', r));
    const s = await createShield({ upstream: 'http://127.0.0.1:' + up.address().port, env: 'test', onEvent() {} }).listen(0);
    const leave = (url, after) => new Promise((r) => {
      const c = net.connect(s.address().port, '127.0.0.1', () => { c.write('GET ' + url + ' HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n'); setTimeout(() => { c.destroy(); r(); }, after); });
      c.on('error', () => {});
    });
    for (const url of ['/', '/500']) for (const ms of [5, 30, 58, 60, 62]) await leave(url, ms);
    await Promise.all(Array.from({ length: 20 }, () => leave('/slow', 100)));
    await wait(300);
    const status = await new Promise((r) => http.get({ port: s.address().port, host: '127.0.0.1', headers: { host: 'localhost' } }, (res) => { res.resume(); r(res.statusCode); }));
    await wait(100);
    console.log(JSON.stringify({ open, status }));
    process.exit(0);`);
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(JSON.parse(r.out), { open: 0, status: 200 });
});

test('Shield: a body it checks as UTF-8 must say so, or say nothing', async () => {
  const r = await script(`
    import http from 'node:http';
    import { createShield } from ${src('shield.js')};
    const up = http.createServer((q, res) => { q.resume(); q.on('end', () => res.end('ok')); });
    await new Promise((r) => up.listen(0, '127.0.0.1', r));
    const s = await createShield({ upstream: 'http://127.0.0.1:' + up.address().port, env: 'test', onEvent() {} }).listen(0);
    const post = (type, body) => new Promise((r) => {
      const q = http.request({ port: s.address().port, host: '127.0.0.1', method: 'POST', headers: { host: 'localhost', 'content-type': type, 'content-length': body.length } }, (res) => { res.resume(); r(res.statusCode); });
      q.end(body);
    });
    const J = '{"a":1}';
    const out = {};
    for (const t of ['application/json', 'application/json; charset=utf-8', 'application/json;charset="UTF-8"', 'application/problem+json; profile=x; charset=utf8', 'application/json; charset=us-ascii', 'application/json; charset=ISO-8859-1']) out[t] = await post(t, J);
    for (const t of ['application/json; charset=utf-7', 'application/json; charset="utf-7"', 'application/json; charset="ut\\\\f-7"', 'application/json; charset=utf-8; charset=utf-7', "application/json; charset*=utf-8''utf-7", 'application/json; CHARSET = utf-16le', 'application/json; charset=']) out[t] = await post(t, J);
    for (const t of ['application/x-www-form-urlencoded; charset=iso-8859-1', 'application/x-www-form-urlencoded; charset=utf-16']) out[t] = await post(t, 'a=1');
    out.plain = await post('text/plain; charset=utf-7', 'x');
    console.log(JSON.stringify(Object.values(out)));
    process.exit(0);`);
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(JSON.parse(r.out), [200, 200, 200, 200, 200, 200, 415, 415, 415, 415, 415, 415, 415, 200, 415, 415]);
});

test('Shield: pipelined requests of a client that left release their upstream connections', async () => {
  const r = await script(`
    import http from 'node:http';
    import net from 'node:net';
    import { createShield } from ${src('shield.js')};
    const wait = (ms) => new Promise((r) => setTimeout(r, ms));
    const warnings = [];
    process.on('warning', (w) => warnings.push(w.name));
    const big = Buffer.alloc(2 ** 21);
    const up = http.createServer((q, res) => {
      res.on('error', () => {}); setTimeout(() => res.end(big), q.url === '/slow' ? 6000 : 700);
    });
    await new Promise((r) => up.listen(0, '127.0.0.1', r));
    const s = await createShield({ upstream: 'http://127.0.0.1:' + up.address().port, env: 'test', onEvent() {} }).listen(0);
    const get = (url) => 'GET ' + url + ' HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n';
    const c = net.connect(s.address().port, '127.0.0.1', () => c.write(get('/slow') + get('/big').repeat(15)));
    c.on('error', () => {});
    await wait(500);
    const connections = () => new Promise((r) => up.getConnections((e, n) => r(n)));
    const during = await connections();
    c.destroy(); // the upstream answers the queued requests after this
    await wait(800);
    const after = await connections();
    // and a client that leaves once they are answered, and queued behind the slow one
    const d = net.connect(s.address().port, '127.0.0.1', () => d.write(get('/slow') + get('/big').repeat(15)));
    d.on('error', () => {});
    await wait(1200);
    d.destroy();
    await wait(300);
    console.log(JSON.stringify({ during, after, answered: await connections(), warnings }));
    process.exit(0);`);
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(JSON.parse(r.out), { during: 16, after: 0, answered: 0, warnings: [] });
});

test('Shield: an upstream answer that cannot be passed on is a 502', async () => {
  const r = await script(`
    import http from 'node:http';
    import net from 'node:net';
    import { createShield } from ${src('shield.js')};
    const up = net.createServer((c) => {
      c.on('error', () => {});
      c.once('data', (d) => c.write(String(d).includes('/101') ? 'HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: x\\r\\nConnection: upgrade\\r\\n\\r\\n' : 'HTTP/1.1 099 Odd\\r\\nContent-Length: 0\\r\\n\\r\\n'));
    });
    await new Promise((r) => up.listen(0, '127.0.0.1', r));
    const s = await createShield({ upstream: 'http://127.0.0.1:' + up.address().port, env: 'test', onEvent() {} }).listen(0);
    const get = (path) => new Promise((r) => {
      const q = http.get({ port: s.address().port, host: '127.0.0.1', path, headers: { host: 'localhost' }, timeout: 3000 }, (res) => { res.resume(); r(res.statusCode); });
      q.on('timeout', () => { q.destroy(); r('no answer'); }).on('error', () => r('error'));
    });
    console.log(JSON.stringify([await get('/099'), await get('/101')]));
    process.exit(0);`);
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(JSON.parse(r.out), [502, 502]);
});

test('static files: a client that leaves early leaves no file open, pipelined or not', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'lootless-static-'));
  try {
    writeFileSync(path.join(dir, 'big.txt'), 'x'.repeat(3 * 2 ** 20));
    const r = await script(`
      import fs from 'node:fs';
      import net from 'node:net';
      const wait = (ms) => new Promise((r) => setTimeout(r, ms));
      let open = 0;
      let opened = 0;
      const { open: fsOpen, close: fsClose } = fs;
      fs.open = (...a) => { const cb = a.pop(); return fsOpen(...a, (e, fd) => { if (!e) { open++; opened++; } cb(e, fd); }); };
      fs.close = (fd, cb) => { open--; return fsClose(fd, cb); };
      const { createApp } = await import(${src('index.js')});
      const app = createApp({ secret: 'x'.repeat(48), allowedHosts: ['app.test'], env: 'test', rateLimit: false, egress: false, logger: { warn() {}, error() {} } });
      app.static('/files', ${JSON.stringify(dir)});
      const port = (await app.listen(0)).address().port;
      const get = 'GET /files/big.txt HTTP/1.1\\r\\nHost: app.test\\r\\n\\r\\n';
      const leave = (text, ms) => new Promise((r) => {
        const c = net.connect(port, '127.0.0.1', () => { c.write(text); setTimeout(() => { c.destroy(); r(); }, ms); });
        c.on('error', () => {});
      });
      for (let i = 0; i < 160; i++) await leave(get, i % 8);
      await leave(get.repeat(10), 200);
      await wait(500);
      console.log(JSON.stringify({ some: opened > 10, open }));
      process.exit(0);`);
    assert.equal(r.code, 0, r.err);
    assert.deepEqual(JSON.parse(r.out), { some: true, open: 0 });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('vault: forget() that could not reach the key server can be retried, and a key it refuses does not stay', async () => {
  const [K1, indexKey] = [generateVaultKey(), generateVaultKey()];
  const store = memoryKeyStore();
  const socketPath = process.platform === 'win32' ? `\\\\.\\pipe\\lootless-keyd-${randomUUID()}` : path.join(tmpdir(), `lk-${randomBytes(6).toString('hex')}.sock`);
  const token = generateVaultKey();
  const serve = () => startKeyServer({ socketPath, token, keys: [{ id: 'k1', key: K1 }], indexKey, fields: { 'notes.text': {} }, logger: { info() {}, warn() {}, error() {} } });
  let server = await serve();
  const vault = createVault({ remote: { socketPath, token }, store });
  const sealed = await vault.for('alice').seal('notes.text', 'r', 'diary');
  const backup = await store.get('alice');
  // a value that is not JSON fails its own call, and no other on the connection
  const calls = await Promise.allSettled([vault.for('alice').open('notes.text', 'r', sealed), vault.for('alice').open('notes.text', 'r', 10n), vault.for('alice').open('notes.text', 'r', sealed)]);
  assert.deepEqual(calls.map((c) => c.status), ['fulfilled', 'rejected', 'fulfilled']);
  await server.close();
  await assert.rejects(vault.forget('alice'));
  assert.equal(await store.get('alice'), backup, 'still there for the retry to name');
  server = await serve();
  closers.push(() => server.close(), () => vault.close());
  let done = false;
  for (let i = 0; i < 40 && !done; i++) done = await vault.forget('alice').then(() => true, () => new Promise((r) => setTimeout(() => r(false), 100)));
  assert.ok(done);
  await store.create('alice', backup);
  await assert.rejects(vault.for('alice').open('notes.text', 'r', sealed), (e) => e.reason === 'key_forgotten');
  assert.ok(!(await store.get('alice')), 'the refused key is dropped from the store');
  await store.create('alice', backup);
  assert.ok(await vault.for('alice').seal('notes.text', 'r2', 'a new start'), 'the user id is not locked');
  assert.notEqual(await store.get('alice'), backup);
});

test('vault: forget() on one instance does not take the new key another one stored, nor leave one it was re-wrapping', async () => {
  const [K1, K2, indexKey, token] = [1, 2, 3, 4].map(() => generateVaultKey());
  const socketPath = process.platform === 'win32' ? `\\\\.\\pipe\\lootless-keyd-${randomUUID()}` : path.join(tmpdir(), `lk-${randomBytes(6).toString('hex')}.sock`);
  const fields = { 'notes.text': {} };
  const server = await startKeyServer({ socketPath, token, keys: [{ id: 'k2', key: K2 }, { id: 'k1', key: K1 }], indexKey, fields, logger: { info() {}, warn() {}, error() {} } });
  closers.push(() => server.close());
  const instance = (store) => {
    const v = createVault({ remote: { socketPath, token }, store });
    closers.push(() => v.close());
    return v;
  };
  const gate = () => {
    let go;
    let reached;
    const at = new Promise((r) => (reached = r));
    const open = new Promise((r) => (go = r));
    return { at, go: () => go(), pass: async () => { reached(); await open; } };
  };
  // the user is back, on B, while A's forget() is at any of its steps; with a store that deletes only the key it was
  // given, and with one that ignores which (as stores written for 0.10.0 do)
  for (const legacy of [false, true]) {
    for (const step of ['get', 'delete']) {
      const store = memoryKeyStore();
      const g = gate();
      let gated = false;
      const pass = async (name) => {
        if (name !== step || gated) return;
        gated = true;
        await g.pass();
      };
      const a = instance({
        ...store,
        get: async (sub) => { const w = await store.get(sub); await pass('get'); return w; },
        delete: async (sub, wrapped) => { await store.delete(sub, legacy ? undefined : wrapped); await pass('delete'); },
      });
      const b = instance(store);
      await b.for('alice').seal('notes.text', 'r', 'old');
      const forgetting = a.forget('alice');
      await g.at;
      const c = instance(store); // nothing cached: after the delete it makes a new key
      const during = step === 'delete' ? await c.for('alice').seal('notes.text', '1', 'during') : null;
      g.go();
      await forgetting;
      const later = await b.for('alice').seal('notes.text', '2', 'after');
      const fresh = instance(store);
      const label = `${step}, legacy ${legacy}`;
      if (during) assert.equal(await fresh.for('alice').open('notes.text', '1', during), 'during', label);
      assert.equal(await fresh.for('alice').open('notes.text', '2', later), 'after', label);
    }
  }

  // B writes the re-wrapped key only after A has forgotten it
  const store2 = memoryKeyStore();
  const sealed = await createVault({ env: 'test', keys: [{ id: 'k1', key: K1 }], indexKey, fields, store: store2 }).for('bob').seal('notes.text', 'r', 'diary');
  const h = gate();
  const slow = instance({ ...store2, replace: async (...args) => { await h.pass(); return store2.replace(...args); } });
  const opening = slow.for('bob').open('notes.text', 'r', sealed);
  await h.at;
  await instance(store2).forget('bob');
  h.go();
  await opening;
  assert.equal(await store2.get('bob'), null, 'the forgotten key does not stay in the store');
});

test('process: a sandbox host that hangs does not hold a request past the start limit', { timeout: 20_000 }, async () => {
  const net = await import('node:net');
  const socketPath = process.platform === 'win32' ? `\\\\.\\pipe\\lootless-host-${randomUUID()}` : path.join(tmpdir(), `lh-${randomBytes(6).toString('hex')}.sock`);
  const sockets = [];
  const host = net.createServer({ allowHalfOpen: true }, (c) => { sockets.push(c); c.on('error', () => {}).resume(); });
  await new Promise((r) => host.listen(socketPath, r));
  const iso = createIsolation({ env: 'test' });
  const pool = iso.pool({ module: new URL('./fixtures/edge/bigint-handlers.js', import.meta.url), remote: socketPath, size: 1, startTimeoutMs: 500, log() {} });
  try {
    const t = Date.now();
    await assert.rejects(pool.run({ user: { id: 'u' }, session: 'u', handler: 'good', ops: [], request: {} }), { status: 503 });
    assert.ok(Date.now() - t < 5000);
  } finally {
    await iso.close();
    for (const c of sockets) c.destroy();
    host.close();
  }
});

test('vault: forget() refuses a backup of the key from before a KEK rotation, local and behind a key server', async () => {
  const [K1, K2, indexKey] = [generateVaultKey(), generateVaultKey(), generateVaultKey()];
  const fields = { 'notes.text': {} };
  const both = [{ id: 'k2', key: K2 }, { id: 'k1', key: K1 }];
  for (const mode of ['local', 'remote']) {
    const store = memoryKeyStore();
    const old = createVault({ env: 'test', keys: [{ id: 'k1', key: K1 }], indexKey, fields, store });
    const sealed = await old.for('alice').seal('notes.text', 'r', 'diary');
    const bobs = await old.for('bob').seal('notes.text', 'r', 'bob stays');
    const backup = await store.get('alice');
    let vault;
    if (mode === 'local') vault = createVault({ env: 'test', keys: both, indexKey, fields, store });
    else {
      const socketPath = process.platform === 'win32' ? `\\\\.\\pipe\\lootless-keyd-${randomUUID()}` : path.join(tmpdir(), `lk-${randomBytes(6).toString('hex')}.sock`);
      const token = generateVaultKey();
      const server = await startKeyServer({ socketPath, token, keys: both, indexKey, fields, logger: { info() {}, warn() {}, error() {} } });
      vault = createVault({ remote: { socketPath, token }, store });
      closers.push(() => server.close(), () => vault.close());
    }
    assert.equal(await vault.for('alice').open('notes.text', 'r', sealed), 'diary');
    for (let i = 0; i < 50 && (await store.get('alice')) === backup; i++) await new Promise((r) => setTimeout(r, 20));
    assert.notEqual(await store.get('alice'), backup, 're-wrapped under k2');
    await vault.forget('alice');
    await store.replace('alice', backup);
    await assert.rejects(vault.for('alice').open('notes.text', 'r', sealed), (e) => e.reason === 'key_forgotten', mode);
    assert.equal(await vault.for('bob').open('notes.text', 'r', bobs), 'bob stays');
  }
});

for (const tier of ['process', 'cells']) {
  test(`${tier}: a broker op whose result is not JSON fails that call, and nothing else`, async () => {
    const iso = createIsolation({ env: 'test' });
    iso.broker.define('x.big', { access: 'read', shared: true }, () => ({ n: 10n }));
    iso.broker.define('x.ok', { access: 'read', shared: true }, () => ({ n: 10 }));
    const lines = [];
    const options = { module: new URL('./fixtures/edge/bigint-handlers.js', import.meta.url), timeoutMs: 5000, log: (l) => lines.push(l) };
    const pool = tier === 'process' ? iso.pool({ ...options, size: 1 }) : iso.cells({ ...options, shards: 1 });
    const call = (handler) => pool.run({ user: { id: 'u' }, session: 'u', handler, ops: ['x.big', 'x.ok'], request: {} });
    try {
      assert.equal(await call('bad'), 'failed');
      assert.deepEqual(await call('good'), { n: 10 }, 'the channel is still in step');
      assert.ok(lines.some((l) => l.includes('broker op x.big: its result cannot be sent')), lines.join('\n'));
    } finally {
      await iso.close();
    }
  });
}

test('cells: a handler that returns or passes on something that is not JSON fails alone', async () => {
  const iso = createIsolation({ env: 'test' });
  iso.broker.define('x.ok', { access: 'read', shared: true }, () => ({ n: 10 }));
  const pool = iso.cells({ module: new URL('./fixtures/edge/bigint-handlers.js', import.meta.url), timeoutMs: 5000, shards: 1, log() {} });
  const call = (id, handler) => pool.run({ user: { id }, session: id, handler, ops: ['x.ok'], request: {} }).catch((e) => e.status);
  try {
    assert.deepEqual(await Promise.all([call('bob', 'slow'), call('alice', 'returnsBig'), call('alice', 'passesBig')]), ['done', 500, 'failed']);
    assert.deepEqual(await call('alice', 'good'), { n: 10 });
  } finally {
    await iso.close();
  }
});

test('process: a handler module that never finishes loading does not hold a request for ever', { timeout: 30_000 }, async () => {
  const iso = createIsolation({ env: 'test' });
  const pool = iso.pool({ module: new URL('./fixtures/edge/hanging-handlers.js', import.meta.url), size: 1, timeoutMs: 1000, startTimeoutMs: 700, log() {} });
  try {
    await assert.rejects(pool.run({ user: { id: 'u' }, session: 'u', handler: 'any', ops: [], request: {} }), { status: 503 });
  } finally {
    await iso.close();
  }
});

test('egress: metadata addresses inside SIIT, Teredo, and ISATAP addresses are refused', async () => {
  const r = await script(`
    import net from 'node:net';
    import { guardEgress } from ${src('egress.js')};
    guardEgress({ log() {} });
    const out = [];
    for (const host of ['169.254.169.254', '::ffff:0:a9fe:a9fe', '2001:0:1:2:3:4:5601:5601', '64:ff9b::a83f:8110', '::5efe:a9fe:a9fe', '2001:db8::200:5efe:a9fe:a9fe']) {
      out.push(await new Promise((r) => { const s = net.connect({ host, port: 80, timeout: 300 }); const d = (x) => { s.destroy(); r(x); }; s.on('error', (e) => d(e.code)).on('timeout', () => d('dialled')).on('connect', () => d('connected')); }));
    }
    console.log(JSON.stringify(out));
    process.exit(0);`);
  assert.deepEqual(JSON.parse(r.out), Array(6).fill('ERR_LOOTLESS_EGRESS'), r.err);
});
