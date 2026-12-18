// Declarative resources, the permission report, and the cross-user test helper, against a real SQLite database
// (node:sqlite). The question: can a developer who never writes "AND owner = ?" still ship an IDOR?
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { createIsolation, dbAdapters } from '../src/isolation/index.js';
import { createApp, s } from '../src/index.js';
import { createVault, memoryKeyStore, generateVaultKey } from '../src/vault.js';
import { asUser, checkCrossUser } from '../src/testing.js';
import { HANDLERS } from './attack-suite.js';
import { SECRET, HOST, silent } from './helpers.js';

function database() {
  const db = new DatabaseSync(':memory:');
  db.exec(`CREATE TABLE notes (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, title TEXT, body TEXT, password_hash TEXT, created_at INTEGER DEFAULT 0)`);
  return db;
}
const notes = (iso, db, extra = {}) => iso.broker.resource('notes', {
  db: dbAdapters.sqlite(db),
  owner: 'owner_id',
  columns: { title: s.string({ max: 200 }), body: s.string({ max: 5000 }).optional() },
  ...extra,
});

describe('broker.resource', () => {
  test('defines scoped CRUD ops; only declared columns are read or written', async () => {
    const iso = createIsolation({ env: 'test' });
    const db = database();
    assert.deepEqual(notes(iso, db), ['notes.list', 'notes.get', 'notes.create', 'notes.update', 'notes.delete']);
    const alice = asUser(iso, 'alice');
    const n = await alice.call('notes.create', { title: 'first', body: 'hello' });
    assert.match(n.id, /^[0-9a-f-]{36}$/);
    assert.deepEqual({ ...n, id: undefined }, { id: undefined, owner_id: 'alice', title: 'first', body: 'hello' });
    db.prepare('UPDATE notes SET password_hash = ? WHERE id = ?').run('scrypt$secret', n.id);
    const got = await alice.call('notes.get', { id: n.id });
    assert.equal(got.password_hash, undefined, 'undeclared columns are never selected');
    assert.equal((await alice.call('notes.update', { id: n.id, title: 'renamed' })).title, 'renamed');
    assert.equal((await alice.call('notes.list')).length, 1);
    assert.deepEqual(await alice.call('notes.delete', { id: n.id }), { id: n.id, owner_id: 'alice', deleted: true });
    assert.equal(await alice.call('notes.get', { id: n.id }), null);
  });

  test('the owner and id cannot be set by the caller (no mass assignment)', async () => {
    const iso = createIsolation({ env: 'test' });
    notes(iso, database());
    const mallory = asUser(iso, 'mallory');
    await assert.rejects(mallory.call('notes.create', { title: 'x', owner_id: 'alice' }), /Invalid input/);
    await assert.rejects(mallory.call('notes.create', { title: 'x', id: 'chosen' }), /Invalid input/);
    const n = await mallory.call('notes.create', { title: 'x' });
    await assert.rejects(mallory.call('notes.update', { id: n.id, owner_id: 'alice' }), /Invalid input/);
  });

  test('another user can neither read, change, nor delete the row (checkCrossUser)', async () => {
    const iso = createIsolation({ env: 'test' });
    notes(iso, database());
    assert.deepEqual(await checkCrossUser(iso, { resource: 'notes', sample: { title: 'private title', body: 'dear diary' } }), { ok: true, problems: [] });
  });

  test('list honours limit and order', async () => {
    const iso = createIsolation({ env: 'test' });
    const db = database();
    notes(iso, db, { select: ['created_at'], list: { limit: 3, orderBy: 'created_at', desc: true } });
    const u = asUser(iso, 'u');
    for (let i = 0; i < 5; i++) {
      const n = await u.call('notes.create', { title: `t${i}` });
      db.prepare('UPDATE notes SET created_at = ? WHERE id = ?').run(i, n.id);
    }
    assert.deepEqual((await u.call('notes.list')).map((n) => n.title), ['t4', 't3', 't2']);
    assert.deepEqual((await u.call('notes.list', { limit: 1 })).map((n) => n.title), ['t4']);
    await assert.rejects(u.call('notes.list', { limit: 4 }), /Invalid input/);
  });

  test('encrypted columns: the database holds ciphertext; values do not move between rows', async () => {
    const vault = createVault({ env: 'test', keys: [{ id: 'k1', key: generateVaultKey() }], fields: { 'notes.body': {} }, store: memoryKeyStore() });
    const iso = createIsolation({ env: 'test', vault });
    const db = database();
    notes(iso, db, { encrypted: ['body'] });
    const alice = asUser(iso, 'alice');
    const bob = asUser(iso, 'bob');
    const a = await alice.call('notes.create', { title: 'a', body: 'alice secret' });
    assert.equal(a.body, 'alice secret');
    const stored = db.prepare('SELECT body FROM notes WHERE id = ?').get(a.id).body;
    assert.match(stored, /^lv1\./);
    assert.ok(!JSON.stringify(db.prepare('SELECT * FROM notes').all()).includes('alice secret'));
    const b = await bob.call('notes.create', { title: 'b', body: 'bob' });
    db.prepare('UPDATE notes SET body = ? WHERE id = ?').run(stored, b.id); // DB write access: copy alice's value into bob's row
    await assert.rejects(bob.call('notes.get', { id: b.id }), (e) => e.reason === 'open_failed');
    assert.equal((await alice.call('notes.update', { id: a.id, body: 'changed' })).body, 'changed');
    assert.deepEqual(await checkCrossUser(iso, { resource: 'notes', sample: { title: 'secret title', body: 'secret body' } }), { ok: true, problems: [] });
  });

  test('queries bind every value and quote identifiers per dialect', async () => {
    const seen = [];
    const capture = (dialect) => ({ dialect, query: async (q) => (seen.push({ dialect, text: dialect === 'postgres' ? q.text : q.mysql, values: q.values }), []) });
    for (const dialect of ['postgres', 'mysql', 'sqlite']) {
      const iso = createIsolation({ env: 'test' });
      iso.broker.resource('notes', { db: capture(dialect), owner: 'owner_id', columns: { title: s.string() } });
      await asUser(iso, "o'brien").call('notes.create', { title: "'; DROP TABLE notes; --" });
    }
    const insert = (d) => seen.find((x) => x.dialect === d && x.text.startsWith('INSERT')).text;
    assert.equal(insert('postgres'), 'INSERT INTO "notes" ("id", "owner_id", "title") VALUES ($1, $2, $3)');
    assert.equal(insert('mysql'), 'INSERT INTO `notes` (`id`, `owner_id`, `title`) VALUES (?, ?, ?)');
    assert.equal(insert('sqlite'), 'INSERT INTO "notes" ("id", "owner_id", "title") VALUES (?, ?, ?)');
    for (const x of seen) assert.ok(!x.text.includes('DROP') && !x.text.includes("o'brien"), 'values never appear in SQL text');
    assert.ok(seen.filter((x) => x.text.startsWith('SELECT')).every((x) => /WHERE .*owner_id.* = (\$\d|\?)/.test(x.text)));
  });

  test('configuration fails closed', () => {
    const iso = createIsolation({ env: 'test' });
    const db = dbAdapters.sqlite(database());
    const base = { db, owner: 'owner_id', columns: { title: s.string() } };
    assert.throws(() => iso.broker.resource('a', { ...base, ownr: 'x' }), /unknown option "ownr"/);
    assert.throws(() => iso.broker.resource('b', { ...base, db: {} }), /db must be an adapter/);
    assert.throws(() => iso.broker.resource('c', { ...base, owner: undefined }), /owner/);
    assert.throws(() => iso.broker.resource('d', { ...base, columns: {} }), /at least one column/);
    assert.throws(() => iso.broker.resource('e', { ...base, columns: { owner_id: s.string() } }), /set by the resource/);
    assert.throws(() => iso.broker.resource('f', { ...base, table: 'notes; DROP' }), /invalid identifier/);
    assert.throws(() => iso.broker.resource('g', { ...base, encrypted: ['body'] }), /not in columns/);
    assert.throws(() => iso.broker.resource('h', { ...base, encrypted: ['title'] }), /need createIsolation\(\{ vault \}\)/);
    assert.throws(() => iso.broker.resource('i', { ...base, ops: ['list', 'drop'] }), /unknown op "drop"/);
    assert.throws(() => iso.broker.resource('j', { ...base, list: { orderBy: 'secret' } }), /must be a selected column/);
  });

  test('from inside a sandbox: a handler only reaches its own user\'s rows', async () => {
    const iso = createIsolation({ env: 'test' });
    notes(iso, database());
    await asUser(iso, '2').call('notes.create', { title: 'victim note' });
    const cells = iso.cells({ module: HANDLERS, shards: 1, log: () => {} });
    try {
      await cells.warm();
      const run = (code, ops) => cells.run({ user: { id: 1 }, session: '1', handler: 'rce', ops, request: { body: { code } } });
      await run(`return ctx.broker.call('notes.create', { title: 'mine' })`, ['notes.create']);
      const listed = await run(`return ctx.broker.call('notes.list')`, ['notes.list']);
      assert.deepEqual(listed.map((n) => n.title), ['mine']);
    } finally {
      await iso.close();
    }
  });
});

describe('checkCrossUser for hand-written ops', () => {
  test('finds an op that forgot the owner filter, and one that leaks through a shared declaration', async () => {
    const iso = createIsolation({ env: 'test' });
    const rows = [];
    iso.broker.define('memo.add', { access: 'write', owner: (r) => r.owner, args: { text: s.string() } }, (cap, { text }) => {
      const r = { id: String(rows.length + 1), owner: cap.sub, text };
      rows.push(r);
      return r;
    });
    iso.broker.define('memo.get', { access: 'read', owner: (r) => r.owner, args: { id: s.string() } }, (_cap, { id }) => rows.find((r) => r.id === id) ?? null); // no owner filter
    iso.broker.define('memo.search', { access: 'read', shared: true, args: { q: s.string() } }, (_cap, { q }) => rows.filter((r) => r.text.includes(q))); // wrongly shared
    iso.broker.define('memo.mine', { access: 'read', owner: (r) => r.owner }, (cap) => rows.filter((r) => r.owner === cap.sub)); // correct
    const report = await checkCrossUser(iso, {
      seed: (owner, marker) => owner.call('memo.add', { text: marker }),
      attempts: [
        { op: 'memo.get', args: (seeded) => ({ id: seeded.id }) },
        { op: 'memo.search', args: { q: 'lootless-marker' } },
        { op: 'memo.mine' },
      ],
    });
    assert.equal(report.ok, false);
    assert.equal(report.problems.length, 2);
    assert.match(report.problems[0], /memo\.get: returned another user's rows \(stopped by the owner check/);
    assert.match(report.problems[1], /memo\.search: returned the other user's data/);
  });
});

describe('permission report', () => {
  test('lists what each isolated route may do and flags risky grants; printed in development', async () => {
    const iso = createIsolation({ env: 'test' });
    notes(iso, database());
    const fn = () => [];
    iso.broker.define('comments.list', { access: 'read', shared: true }, fn);
    iso.broker.define('comments.add', { access: 'write', shared: true }, fn);
    iso.broker.define('admin.purge', { access: 'write', shared: true }, fn);
    const pool = iso.pool({ module: HANDLERS, size: 0 });
    const logs = [];
    const app = createApp({ secret: SECRET, allowedHosts: [HOST], logger: { ...silent, info: (l) => logs.push(l) }, env: 'development', authenticate: () => ({ id: 1 }) });
    try {
      app.get('/notes', { isolate: { pool, handler: 'list', ops: ['notes.list'] } });
      app.post('/thread', { isolate: { pool, handler: 'reply', ops: ['comments.list', 'notes.create'] } });
      app.post('/comment', { isolate: { pool, handler: 'comment', ops: ['comments.add'], fresh: true } });
      app.post('/everything', { isolate: { pool, handler: 'x', ops: ['notes.list', 'notes.get', 'notes.create', 'notes.update', 'notes.delete', 'comments.list'], fresh: true } });
      const report = app.permissions();
      const by = (path) => report.find((r) => r.path === path);
      assert.deepEqual(by('/notes').ops, [{ op: 'notes.list', access: 'read', scope: 'owner', resource: 'notes', id: 'id' }]);
      assert.deepEqual(by('/notes').warnings, []);
      assert.match(by('/thread').warnings.join(), /stored payload could act with this user's write access/);
      assert.match(by('/comment').warnings.join(), /comments\.add writes shared data/);
      assert.match(by('/everything').warnings.join(), /grants 6 ops/);
      assert.deepEqual(report.unused, ['admin.purge']);
      const server = await app.listen(0);
      server.close();
      assert.match(logs.join('\n'), /POST \/thread {2}\[process\] handler reply[\s\S]*! reads data other users wrote/);
    } finally {
      await iso.close();
    }
  });
});
