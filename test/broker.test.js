// Definition-time checks: broker op declarations, route op grants, and production fail-closed for local isolation.
import http from 'node:http';
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/index.js';
import { createIsolation } from '../src/isolation/index.js';
import { identity, sandboxUser } from '../src/identity.js';
import { HANDLERS } from './attack-suite.js';
import { SECRET, HOST, silent } from './helpers.js';

const fn = () => [];

test('broker ops must declare access and exactly one of owner or shared', () => {
  const { broker } = createIsolation({ env: 'test' });
  assert.throws(() => broker.define('a.one', {}, fn), /access must be 'read' or 'write'/);
  assert.throws(() => broker.define('a.two', { access: 'admin', shared: true }, fn), /access must be/);
  assert.throws(() => broker.define('a.three', { access: 'read' }, fn), /exactly one of owner/);
  assert.throws(() => broker.define('a.four', { access: 'read', owner: (r) => r.o, shared: true }, fn), /exactly one of owner/);
  assert.throws(() => broker.define('a.five', { access: 'read', owner: 'ownerId' }, fn), /owner must be a function/);
  assert.throws(() => broker.define('a.six', { access: 'read', shared: true, publc: true }, fn), /unknown option "publc"/);
  broker.define('a.ok', { access: 'read', shared: true }, fn);
  assert.equal(broker.accessOf('a.ok'), 'read');
  assert.equal(broker.accessOf('a.missing'), undefined);
});

test('routes: GET may only hold read ops, and every granted op must exist', async () => {
  const iso = createIsolation({ env: 'test' });
  iso.broker.define('notes.list', { access: 'read', owner: (n) => n.owner }, fn);
  iso.broker.define('notes.create', { access: 'write', owner: (n) => n.owner }, fn);
  const pool = iso.pool({ module: HANDLERS, size: 0 });
  const app = createApp({ secret: SECRET, allowedHosts: [HOST], logger: silent, env: 'production', authenticate: () => ({ id: 1 }) });
  try {
    assert.throws(() => app.get('/a', { isolate: { pool, handler: 'x', ops: ['notes.create'] } }), /GET routes may only be granted read ops/);
    assert.throws(() => app.get('/b', { isolate: { pool, handler: 'x', ops: ['notes.lsit'] } }), /unknown broker op "notes.lsit"/);
    assert.throws(() => app.post('/c', { isolate: { pool, handler: 'x', ops: ['notes.create'], fresh: 'yes' } }), /fresh must be a boolean/);
    assert.throws(() => app.post('/d', { isolate: { pool, handler: 'x', ops: [], fresh: true, session: () => 's' } }), /cannot be combined/);
    app.get('/ok', { isolate: { pool, handler: 'x', ops: ['notes.list'], fresh: true } });
    app.post('/ok', { isolate: { pool, handler: 'x', ops: ['notes.list', 'notes.create'] } });
  } finally {
    await iso.close();
  }
});

test('production: local isolation is refused unless remote or explicitly unsafeLocal', async () => {
  const iso = createIsolation({ env: 'production' });
  try {
    assert.throws(() => iso.pool({ module: HANDLERS, size: 0 }), /not a security boundary in production/);
    assert.throws(() => iso.cells({ module: HANDLERS, shards: 1 }), /not a security boundary in production/);
    assert.throws(() => iso.transformer({ module: HANDLERS }), /not a security boundary in production/);
    assert.ok(iso.pool({ module: HANDLERS, size: 0, unsafeLocal: true }));
  } finally {
    await iso.close();
  }
  // The default env follows NODE_ENV, and like the app it is production when unset
  const saved = process.env.NODE_ENV;
  delete process.env.NODE_ENV;
  try {
    assert.throws(() => createIsolation().pool({ module: HANDLERS, size: 0 }), /not a security boundary/);
  } finally {
    if (saved !== undefined) process.env.NODE_ENV = saved;
  }
});

describe('who a request is for', () => {
  class Named { constructor(id) { this.id = id; } toString() { return this.id; } }
  class Nameless { constructor(id) { this.id = id; } }

  test('an id or session that would read the same for every user is refused; those with a text of their own are kept', () => {
    for (const [value, text] of [['u1', 'u1'], [7, '7'], [0, '0'], [9n, '9'], [new Named('507f1f77'), '507f1f77']]) assert.equal(identity(value, 'the user id'), text);
    for (const value of [undefined, null, '', NaN, Infinity, true, {}, { tenant: 1, id: 2 }, new Nameless('u1'), [], ['u1'], [{}], Symbol('u1'), () => {}, new Map(), Promise.resolve('u1'), new Named(''), Buffer.from('u1'), new Uint8Array([1]), new ArrayBuffer(1)]) {
      assert.throws(() => identity(value, 'the user id'), /the user id must be a non-empty string/, typeof value);
    }
    // what a sandbox is given is that text; a number stays one
    assert.deepEqual([{ id: 'u1' }, { id: 7 }, { id: 9n }, { id: new Named('a') }].map(sandboxUser), [{ id: 'u1' }, { id: 7 }, { id: '9' }, { id: 'a' }]);
    const { issuer } = createIsolation({ env: 'test' });
    assert.throws(() => issuer.issue({ sub: { id: 1 }, sid: 's', ops: [], aud: 'data-broker' }), /the user id must be/);
    assert.throws(() => issuer.issue({ sub: 'u1', sid: undefined, ops: [], aud: 'data-broker' }), /the session must be/);
  });

  test('two users whose ids are objects share no sandbox: the route answers 500 and says why', async () => {
    const ran = [];
    const pool = { run: async (r) => (ran.push(r.session), {}), release() {}, accessOf: () => 'read' };
    const logged = [];
    const app = createApp({ env: 'test', secret: 'x'.repeat(48), allowedHosts: ['app.test'], logger: { info() {}, warn() {}, error: (...a) => logged.push(a.map((x) => x?.stack ?? x).join(' ')) }, authenticate: ({ req }) => ({ id: req.headers['x-named'] ? new Named(req.headers['x-named']) : new Nameless(req.headers['x-user']) }) });
    app.get('/user', { isolate: { pool, handler: 'x', ops: [] } });
    app.get('/session', { isolate: { pool, handler: 'x', ops: [], session: (ctx) => ctx.user.sessionId } });
    const server = http.createServer(app.handle);
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const get = (path, headers) => new Promise((r, j) => http.get({ port: server.address().port, path, headers: { host: 'app.test', ...headers }, agent: false }, (res) => res.resume().on('end', () => r(res.statusCode))).on('error', j));
    try {
      assert.deepEqual([await get('/user', { 'x-user': 'a' }), await get('/user', { 'x-user': 'b' }), await get('/session', { 'x-named': 'a' })], [500, 500, 500]);
      assert.deepEqual(ran, []);
      assert.match(logged.join('\n'), /the user id \(authenticate\) must be/);
      assert.match(logged.join('\n'), /the session \(isolate\.session\) must be/);
      assert.equal(await get('/user', { 'x-named': 'a' }), 200);
      assert.deepEqual(ran, ['a']);
    } finally {
      server.close();
    }
  });
});
