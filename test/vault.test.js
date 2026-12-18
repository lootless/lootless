// Vault: per-user field encryption. The question each test asks: when data leaves by another door (a DB dump, a
// backup, a buggy query, a row edited directly in the database), does anything readable leave with it?
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createVault, memoryKeyStore, generateVaultKey, VaultError } from '../src/vault.js';
import { createIsolation } from '../src/isolation/index.js';
import { HANDLERS } from './attack-suite.js';

const K1 = generateVaultKey();
const K2 = generateVaultKey();
const IDX = generateVaultKey();
const FIELDS = {
  'notes.text': {},
  'users.email': { index: true, normalize: (e) => String(e).trim().toLowerCase() },
  'users.ssn': { pad: 32 },
};
const make = (o = {}) => createVault({ keys: [{ id: 'k1', key: K1 }], indexKey: IDX, store: memoryKeyStore(), fields: FIELDS, ...o });
const rejectsWith = (p, reason) => assert.rejects(p, (e) => e instanceof VaultError && e.reason === reason);

/** A tiny "database": the broker writes and reads it; tests dump it like an attacker would. */
function notesApp(vault, events = []) {
  const db = { notes: [] };
  const iso = createIsolation({ env: 'test', vault, onEvent: (e) => events.push(e) });
  iso.broker.define('notes.create', { access: 'write', owner: (n) => n.owner, args: {} }, async (cap, _args, { vault: v }) => {
    const id = randomUUID();
    const row = { id, owner: cap.sub, text: await v.seal('notes.text', id, `diary of ${cap.sub}: the vault code is 0451`) };
    db.notes.push(row);
    return { id, owner: cap.sub };
  });
  iso.broker.define('notes.list', { access: 'read', owner: (n) => n.owner }, async (cap, _args, { vault: v }) => {
    const rows = db.notes.filter((n) => n.owner === cap.sub);
    return Promise.all(rows.map(async (n) => ({ ...n, text: await v.open('notes.text', n.id, n.text) })));
  });
  // A broker op with an IDOR bug: it forgets the owner filter and was declared shared by mistake.
  iso.broker.define('notes.buggy_all', { access: 'read', shared: true }, async (cap, _args, { vault: v }) =>
    Promise.all(db.notes.map(async (n) => ({ ...n, text: await v.open('notes.text', n.id, n.text) }))));
  const call = (sub, op) => iso.broker.call(iso.issuer.issue({ sub, sid: sub, ops: [op], aud: 'data-broker' }), op, {}, { expectSid: sub });
  return { db, iso, call };
}

describe('vault', () => {
  test('round trip keeps JSON types; null stays null; undefined and undeclared fields are refused', async () => {
    const v = make().for('u1');
    for (const value of ['text', 42, true, { a: [1, 'b'] }, '', 'ünïcödé ✓']) {
      assert.deepEqual(await v.open('notes.text', 'r1', await v.seal('notes.text', 'r1', value)), value);
    }
    assert.equal(await v.seal('notes.text', 'r1', null), null);
    assert.equal(await v.open('notes.text', 'r1', null), null);
    await assert.rejects(v.seal('notes.text', 'r1', undefined), /undefined/);
    await assert.rejects(v.seal('notes.txt', 'r1', 'x'), /undeclared field "notes.txt"/);
    await assert.rejects(v.seal('notes.text', '', 'x'), /record id/);
    const a = await v.seal('notes.text', 'r1', 'same');
    assert.notEqual(a, await v.seal('notes.text', 'r1', 'same'), 'random nonce per value');
  });

  test('a DB and key-store dump contains no plaintext', async () => {
    const store = memoryKeyStore();
    const { db, iso, call } = notesApp(make({ store }));
    try {
      for (const u of ['alice', 'bob']) await call(u, 'notes.create');
      assert.match((await call('alice', 'notes.list'))[0].text, /diary of alice/);
      const dump = JSON.stringify({ db, keys: store.entries() });
      for (const secret of ['diary', '0451', K1, Buffer.from(K1, 'base64').toString('hex')]) assert.ok(!dump.includes(secret), `dump leaks ${secret}`);
    } finally {
      await iso.close();
    }
  });

  test('a broker op that returns other users\' rows cannot decrypt them', async () => {
    const events = [];
    const { iso, call } = notesApp(make({ onEvent: (e) => events.push(e) }), events);
    try {
      await call('alice', 'notes.create');
      await call('bob', 'notes.create');
      await assert.rejects(call('bob', 'notes.buggy_all'), (e) => e.reason === 'open_failed');
      assert.ok(events.some((e) => e.type === 'vault_open_failed' && e.sub === 'bob'));
    } finally {
      await iso.close();
    }
  });

  test('values copied to another user, row, or column do not open', async () => {
    const vault = make();
    const alice = vault.for('alice');
    const bob = vault.for('bob');
    const sealed = await alice.seal('users.ssn', 'row-a', '123-45-6789');
    await bob.seal('users.ssn', 'row-b', 'bob'); // bob has a key of his own
    await rejectsWith(bob.open('users.ssn', 'row-a', sealed), 'open_failed'); // copied into bob's row as-is
    await rejectsWith(alice.open('users.ssn', 'row-other', sealed), 'open_failed'); // moved to another of alice's rows
    await rejectsWith(alice.open('notes.text', 'row-a', sealed), 'open_failed'); // moved to another column
    assert.equal(await alice.open('users.ssn', 'row-a', sealed), '123-45-6789');
  });

  test('tampered, truncated, or foreign values are refused', async () => {
    const v = make().for('u1');
    const sealed = await v.seal('notes.text', 'r', 'hello');
    const body = sealed.split('.')[2];
    const flipped = `${sealed.slice(0, -body.length)}${body[0] === 'A' ? 'B' : 'A'}${body.slice(1)}`;
    await rejectsWith(v.open('notes.text', 'r', flipped), 'open_failed');
    await rejectsWith(v.open('notes.text', 'r', sealed.slice(0, -4)), 'open_failed');
    for (const junk of ['hello', 'lv1..', 'lv2' + sealed.slice(3), 42, {}]) await rejectsWith(v.open('notes.text', 'r', junk), 'malformed');
    // the same value under a different deployment key
    const other = createVault({ keys: [{ id: 'k1', key: K2 }], store: memoryKeyStore(), fields: { 'notes.text': {} } }).for('u1');
    await other.seal('notes.text', 'x', 'x');
    await rejectsWith(other.open('notes.text', 'r', sealed), 'open_failed');
  });

  test('a wrapped key copied to another user in the key store does not unwrap', async () => {
    const store = memoryKeyStore();
    const vault = make({ store });
    const sealed = await vault.for('alice').seal('notes.text', 'r', 'alice secret');
    await store.replace('mallory', await store.get('alice'));
    await assert.rejects(make({ store }).for('mallory').open('notes.text', 'r', sealed), (e) => e.reason === 'key_unwrap_failed');
  });

  test('forget makes a user\'s data unreadable, including copies in old backups', async () => {
    const store = memoryKeyStore();
    const vault = make({ store });
    const v = vault.for('alice');
    const backup = await v.seal('notes.text', 'r', 'old diary');
    await vault.for('bob').seal('notes.text', 'r', 'bob stays');
    await vault.forget('alice');
    await rejectsWith(v.open('notes.text', 'r', backup), 'no_key');
    await rejectsWith(make({ store }).for('alice').open('notes.text', 'r', backup), 'no_key');
    assert.equal(store.entries().length, 1, 'only bob\'s key is left');
  });

  test('forget during a key load does not leave the key cached', async () => {
    const inner = memoryKeyStore();
    let slow = false;
    const store = { ...inner, get: async (sub) => { const v = await inner.get(sub); if (slow) await new Promise((r) => setTimeout(r, 50)); return v; } };
    const vault = make({ store });
    const sealed = await vault.for('alice').seal('notes.text', 'r', 'x');
    const v2 = make({ store }); // a second instance with nothing cached
    slow = true;
    const loading = v2.for('alice').open('notes.text', 'r', sealed);
    await v2.forget('alice');
    assert.equal(await loading, 'x'); // the in-flight call may finish
    slow = false;
    await rejectsWith(v2.for('alice').open('notes.text', 'r', sealed), 'no_key'); // but nothing stays cached
  });

  test('key rotation: old data opens with the new key list and is re-wrapped lazily', async () => {
    const store = memoryKeyStore();
    const events = [];
    const old = createVault({ keys: [{ id: 'k1', key: K1 }], store, fields: FIELDS, indexKey: IDX });
    const sealed = await old.for('alice').seal('notes.text', 'r', 'before rotation');
    assert.match(await store.get('alice'), /^ldk1\.k1\./);
    const rotated = createVault({ keys: [{ id: 'k2', key: K2 }, { id: 'k1', key: K1 }], store, fields: FIELDS, indexKey: IDX, onEvent: (e) => events.push(e) });
    assert.equal(await rotated.for('alice').open('notes.text', 'r', sealed), 'before rotation');
    assert.match(await store.get('alice'), /^ldk1\.k2\./);
    assert.ok(events.some((e) => e.type === 'vault_key_rewrapped' && e.from === 'k1' && e.to === 'k2'));
    const k2only = createVault({ keys: [{ id: 'k2', key: K2 }], store, fields: FIELDS, indexKey: IDX });
    assert.equal(await k2only.for('alice').open('notes.text', 'r', sealed), 'before rotation');
    const k1only = createVault({ keys: [{ id: 'k1', key: K1 }], store, fields: FIELDS, indexKey: IDX });
    await assert.rejects(k1only.for('alice').open('notes.text', 'r', sealed), (e) => e.reason === 'unknown_kek');
  });

  test('blind index: deterministic, normalized, separate per field and per index key', () => {
    const vault = make();
    const a = vault.index('users.email', 'Alice@Example.com ');
    assert.equal(a, vault.index('users.email', 'alice@example.com'));
    assert.notEqual(a, vault.index('users.email', 'bob@example.com'));
    assert.ok(!a.includes('alice'));
    assert.notEqual(a, make({ indexKey: generateVaultKey() }).index('users.email', 'alice@example.com'));
    assert.throws(() => vault.index('notes.text', 'x'), /not declared with index: true/);
    assert.throws(() => createVault({ keys: [{ id: 'k1', key: K1 }], store: memoryKeyStore(), fields: { 'u.e': { index: true } } }), /vault.indexKey must be 32 bytes/);
  });

  test('pad hides length within a bucket', async () => {
    const v = make().for('u1');
    const len = async (s) => (await v.seal('users.ssn', 'r', s)).length;
    assert.equal(await len('1'), await len('123-45-6789'));
    assert.notEqual(await len('1'), await len('x'.repeat(40)));
    assert.equal(await v.open('users.ssn', 'r', await v.seal('users.ssn', 'r', 'abc')), 'abc');
  });

  test('concurrent first use creates one key per user', async () => {
    const store = memoryKeyStore();
    const vault = make({ store });
    const v = vault.for('alice');
    const sealed = await Promise.all(Array.from({ length: 20 }, (_, i) => v.seal('notes.text', `r${i}`, i)));
    // a second instance sharing the store opens everything
    const other = make({ store }).for('alice');
    assert.deepEqual(await Promise.all(sealed.map((s, i) => other.open('notes.text', `r${i}`, s))), [...Array(20).keys()]);
    assert.equal(store.entries().length, 1);
  });

  test('configuration fails closed', () => {
    const base = { keys: [{ id: 'k1', key: K1 }], store: memoryKeyStore(), fields: {} };
    assert.throws(() => createVault({ ...base, kek: 'x' }), /unknown vault option "kek"/);
    assert.throws(() => createVault({ ...base, keys: [] }), /non-empty array/);
    assert.throws(() => createVault({ ...base, keys: [{ id: 'k1', key: 'c2hvcnQ=' }] }), /32 bytes/);
    assert.throws(() => createVault({ ...base, keys: [{ id: 'k 1', key: K1 }] }), /each id/);
    assert.throws(() => createVault({ ...base, keys: [{ id: 'k1', key: K1 }, { id: 'k1', key: K2 }] }), /duplicate id/);
    assert.throws(() => createVault({ ...base, store: {} }), /vault.store must provide/);
    assert.throws(() => createVault({ ...base, fields: undefined }), /declare every encrypted field/);
    assert.throws(() => createVault({ ...base, fields: { 'a.b': { idx: true } } }), /unknown option "idx"/);
    assert.throws(() => createVault({ ...base, fields: { 'a.b': { pad: 0 } } }), /pad/);
    assert.throws(() => createIsolation({ env: 'test', vault: {} }), /vault must come from createVault/);
  });

  test('end to end: a sandboxed handler gets its own user\'s decrypted data through the broker, and nothing else', async () => {
    const vault = make();
    const iso = createIsolation({ env: 'test', vault });
    const db = [];
    for (const owner of ['1', '2']) {
      const id = randomUUID();
      db.push({ id, owner, text: await vault.for(owner).seal('notes.text', id, `private note of ${owner}`) });
    }
    iso.broker.define('notes.list', { access: 'read', owner: (n) => n.owner }, async (cap, _a, { vault: v }) =>
      Promise.all(db.filter((n) => n.owner === cap.sub).map(async (n) => ({ owner: n.owner, text: await v.open('notes.text', n.id, n.text) }))));
    const cells = iso.cells({ module: HANDLERS, shards: 1, log: () => {} });
    try {
      await cells.warm();
      const r = await cells.run({ user: { id: 2 }, session: '2', handler: 'listNotes', ops: ['notes.list'], request: { body: {} } });
      assert.deepEqual(r, [{ owner: '2', text: 'private note of 2' }]);
    } finally {
      await iso.close();
    }
  });
});
