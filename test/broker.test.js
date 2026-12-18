// Definition-time checks: broker op declarations, route op grants, and production fail-closed for local isolation.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/index.js';
import { createIsolation } from '../src/isolation/index.js';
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
