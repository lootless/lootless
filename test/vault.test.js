// Vault: per-user field encryption. The question each test asks: when data leaves by another door (a DB dump, a
// backup, a buggy query, a row edited directly in the database, a takeover of the app process), does anything
// readable leave with it? Every scenario runs twice: keys in the app process, and keys in a separate key server.
import { describe, test, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { spawn } from 'node:child_process';
import { randomUUID, randomBytes } from 'node:crypto';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createVault, startKeyServer, memoryKeyStore, generateVaultKey, generateSealingKeyPair, generateSigningKeyPair, createSealedReader, VaultError } from '../src/vault.js';
import { createIsolation } from '../src/isolation/index.js';
import { HANDLERS } from './attack-suite.js';

const K1 = generateVaultKey();
const K2 = generateVaultKey();
const IDX = generateVaultKey();
const TOKEN = generateVaultKey();
const CLI_SIGNER = generateSigningKeyPair();
const FIELDS = {
  'notes.text': {},
  'users.email': { index: true, normalize: 'email' },
  'users.ssn': { pad: 32 },
};
const quiet = { info() {}, warn() {}, error() {} };
const sockPath = () => (process.platform === 'win32' ? `\\\\.\\pipe\\lootless-keyd-${randomUUID()}` : path.join(tmpdir(), `lk-${randomBytes(6).toString('hex')}.sock`));
const rejectsWith = (p, reason) => assert.rejects(p, (e) => e instanceof VaultError && e.reason === reason);

const closers = [];
after(async () => {
  for (const c of closers.reverse()) await c();
});

/** Build a vault with keys in this process ('local') or behind a key server ('remote'). */
async function makeVault(mode, { keys = [{ id: 'k1', key: K1 }], indexKey = IDX, fields = FIELDS, store = memoryKeyStore(), onEvent, limits, serverEvents } = {}) {
  if (mode === 'local') return createVault({ env: 'test', keys, indexKey, fields, store, onEvent });
  const socketPath = sockPath();
  const server = await startKeyServer({ socketPath, token: TOKEN, keys, indexKey, fields, limits, logger: quiet, onEvent: (e) => serverEvents?.push(e) });
  const vault = createVault({ remote: { socketPath, token: TOKEN }, store, onEvent });
  closers.push(() => server.close(), () => vault.close());
  return vault;
}

/** A tiny "database": the broker writes and reads it; tests dump it like an attacker would. */
function notesApp(vault, events = []) {
  const db = { notes: [] };
  const iso = createIsolation({ env: 'test', vault, onEvent: (e) => events.push(e) });
  iso.broker.define('notes.create', { access: 'write', owner: (n) => n.owner, args: {} }, async (cap, _args, { vault: v }) => {
    const id = randomUUID();
    db.notes.push({ id, owner: cap.sub, text: await v.seal('notes.text', id, `diary of ${cap.sub}: the vault code is zq-0451-zq`) });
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

for (const mode of ['local', 'remote']) {
  const make = (o) => makeVault(mode, o);

  describe(`vault (${mode} keys)`, () => {
    test('round trip keeps JSON types; null stays null; undefined and undeclared fields are refused', async () => {
      const v = (await make()).for('u1');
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
      const { db, iso, call } = notesApp(await make({ store }));
      try {
        for (const u of ['alice', 'bob']) await call(u, 'notes.create');
        assert.match((await call('alice', 'notes.list'))[0].text, /diary of alice/);
        const dump = JSON.stringify({ db, keys: store.entries() });
        // a marker that cannot occur in hex or base64 by chance ('0451' did, in hex key material)
        for (const secret of ['diary', 'zq-0451-zq', K1, Buffer.from(K1, 'base64').toString('hex')]) assert.ok(!dump.includes(secret), `dump leaks ${secret}`);
      } finally {
        await iso.close();
      }
    });

    test("a broker op that returns other users' rows cannot decrypt them", async () => {
      const events = [];
      const { iso, call } = notesApp(await make({ onEvent: (e) => events.push(e) }), events);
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
      const vault = await make();
      const alice = vault.for('alice');
      const bob = vault.for('bob');
      const sealed = await alice.seal('users.ssn', 'row-a', '123-45-6789');
      await bob.seal('users.ssn', 'row-b', 'bob'); // bob has a key of his own
      await rejectsWith(bob.open('users.ssn', 'row-a', sealed), 'open_failed');
      await rejectsWith(alice.open('users.ssn', 'row-other', sealed), 'open_failed');
      await rejectsWith(alice.open('notes.text', 'row-a', sealed), 'open_failed');
      assert.equal(await alice.open('users.ssn', 'row-a', sealed), '123-45-6789');
    });

    test('tampered, truncated, or foreign values are refused', async () => {
      const v = (await make()).for('u1');
      const sealed = await v.seal('notes.text', 'r', 'hello');
      const body = sealed.split('.')[2];
      const flipped = `${sealed.slice(0, -body.length)}${body[0] === 'A' ? 'B' : 'A'}${body.slice(1)}`;
      await rejectsWith(v.open('notes.text', 'r', flipped), 'open_failed');
      await rejectsWith(v.open('notes.text', 'r', sealed.slice(0, -4)), 'open_failed');
      for (const junk of ['hello', 'lv1..', 'lv2' + sealed.slice(3), 42, {}]) await rejectsWith(v.open('notes.text', 'r', junk), 'malformed');
      const other = (await make({ keys: [{ id: 'k1', key: K2 }] })).for('u1');
      await other.seal('notes.text', 'x', 'x');
      await rejectsWith(other.open('notes.text', 'r', sealed), 'open_failed');
    });

    test('a wrapped key copied to another user in the key store does not unwrap', async () => {
      const store = memoryKeyStore();
      const sealed = await (await make({ store })).for('alice').seal('notes.text', 'r', 'alice secret');
      await store.replace('mallory', await store.get('alice'));
      await rejectsWith((await make({ store })).for('mallory').open('notes.text', 'r', sealed), 'key_unwrap_failed');
    });

    test("forget makes a user's data unreadable, including copies in old backups", async () => {
      const store = memoryKeyStore();
      const vault = await make({ store });
      const backup = await vault.for('alice').seal('notes.text', 'r', 'old diary');
      await vault.for('bob').seal('notes.text', 'r', 'bob stays');
      await vault.forget('alice');
      await rejectsWith(vault.for('alice').open('notes.text', 'r', backup), 'no_key');
      await rejectsWith((await make({ store })).for('alice').open('notes.text', 'r', backup), 'no_key');
      assert.equal(store.entries().length, 1, "only bob's key is left");
    });

    test('forget during a key load does not leave the key cached', async () => {
      const inner = memoryKeyStore();
      let slow = false;
      const store = { ...inner, get: async (sub) => { const v = await inner.get(sub); if (slow) await new Promise((r) => setTimeout(r, 50)); return v; } };
      const sealed = await (await make({ store })).for('alice').seal('notes.text', 'r', 'x');
      const v2 = await make({ store }); // a second instance with nothing cached
      slow = true;
      const loading = v2.for('alice').open('notes.text', 'r', sealed);
      await v2.forget('alice');
      assert.equal(await loading, 'x'); // the in-flight call may finish
      slow = false;
      await rejectsWith(v2.for('alice').open('notes.text', 'r', sealed), 'no_key'); // but nothing stays cached
    });

    // Found by an internal audit (2026-12-18): a request in flight during key rotation stored the re-wrapped key after
    // forget() had deleted it, reviving the user's data.
    test('forget racing a lazy re-wrap does not revive the key', async () => {
      const inner = memoryKeyStore();
      let replacing = null;
      const store = { ...inner, replace: async (sub, w) => { replacing?.(); await new Promise((r) => setTimeout(r, 50)); return inner.replace(sub, w); } };
      const sealed = await (await make({ store: inner })).for('alice').seal('notes.text', 'r', 'old diary');
      const rotated = await make({ keys: [{ id: 'k2', key: K2 }, { id: 'k1', key: K1 }], store });
      const started = new Promise((r) => (replacing = r));
      const opening = rotated.for('alice').open('notes.text', 'r', sealed).catch((e) => e.reason);
      await started; // the re-wrapped key is being written
      await rotated.forget('alice');
      await opening;
      await new Promise((r) => setTimeout(r, 80));
      assert.deepEqual(inner.entries(), [], 'the forgotten key is not written back');
      await rejectsWith((await make({ keys: [{ id: 'k2', key: K2 }], store: inner })).for('alice').open('notes.text', 'r', sealed), 'no_key');
    });

    test('key rotation: old data opens with the new key list and is re-wrapped lazily', async () => {
      const store = memoryKeyStore();
      const events = [];
      const sealed = await (await make({ store })).for('alice').seal('notes.text', 'r', 'before rotation');
      assert.match(await store.get('alice'), /^ldk1\.k1\./);
      const rotated = await make({ keys: [{ id: 'k2', key: K2 }, { id: 'k1', key: K1 }], store, onEvent: (e) => events.push(e) });
      assert.equal(await rotated.for('alice').open('notes.text', 'r', sealed), 'before rotation');
      assert.match(await store.get('alice'), /^ldk1\.k2\./);
      assert.ok(events.some((e) => e.type === 'vault_key_rewrapped' && e.from === 'k1'));
      assert.equal(await (await make({ keys: [{ id: 'k2', key: K2 }], store })).for('alice').open('notes.text', 'r', sealed), 'before rotation');
      await rejectsWith((await make({ store })).for('alice').open('notes.text', 'r', sealed), 'unknown_kek');
    });

    test('blind index: deterministic, normalized, separate per field and per index key', async () => {
      const vault = await make();
      const a = await vault.index('users.email', 'Alice@Example.com ');
      assert.equal(a, await vault.index('users.email', 'alice@example.com'));
      assert.notEqual(a, await vault.index('users.email', 'bob@example.com'));
      assert.ok(!a.includes('alice'));
      assert.notEqual(a, await (await make({ indexKey: generateVaultKey() })).index('users.email', 'alice@example.com'));
      await rejectsWith(vault.index('notes.text', 'x'), 'not_indexed');
    });

    test('pad hides length within a bucket', async () => {
      const v = (await make()).for('u1');
      const len = async (s) => (await v.seal('users.ssn', 'r', s)).length;
      assert.equal(await len('1'), await len('123-45-6789'));
      assert.notEqual(await len('1'), await len('x'.repeat(40)));
      assert.equal(await v.open('users.ssn', 'r', await v.seal('users.ssn', 'r', 'abc')), 'abc');
    });

    test('concurrent first use creates one key per user', async () => {
      const store = memoryKeyStore();
      const v = (await make({ store })).for('alice');
      const sealed = await Promise.all(Array.from({ length: 20 }, (_, i) => v.seal('notes.text', `r${i}`, i)));
      const other = (await make({ store })).for('alice');
      assert.deepEqual(await Promise.all(sealed.map((s, i) => other.open('notes.text', `r${i}`, s))), [...Array(20).keys()]);
      assert.equal(store.entries().length, 1);
    });
  });
}

describe('vault key server', () => {
  test("a takeover of the app cannot drain every user's data at once", async () => {
    const serverEvents = [];
    const vault = await makeVault('remote', { limits: { usersPerMinute: 3 }, serverEvents });
    const sealed = {};
    for (const u of ['a', 'b', 'c']) sealed[u] = await vault.for(u).seal('notes.text', 'r', `secret of ${u}`);
    // a fourth distinct user within the minute is refused and alerted; users already served keep working
    await assert.rejects(vault.for('d').seal('notes.text', 'r', 'x'), (e) => e.reason === 'rate_limited' && e.status === 503);
    assert.ok(serverEvents.some((e) => e.type === 'vault_rate_limited' && e.kind === 'users'));
    assert.equal(await vault.for('a').open('notes.text', 'r', sealed.a), 'secret of a');
  });

  test('per-user and index limits', async () => {
    const serverEvents = [];
    const vault = await makeVault('remote', { limits: { opsPerUserPerMinute: 3, indexPerMinute: 2 }, serverEvents });
    const v = vault.for('a');
    const s = await v.seal('notes.text', 'r', 1); // newKey + seal = 2 ops
    await v.open('notes.text', 'r', s);
    await rejectsWith(v.open('notes.text', 'r', s), 'rate_limited');
    assert.ok(serverEvents.some((e) => e.type === 'vault_rate_limited' && e.kind === 'user' && e.sub === 'a'));
    await vault.index('users.email', 'x@y.z');
    await vault.index('users.email', 'x@y.z');
    await rejectsWith(vault.index('users.email', 'x@y.z'), 'rate_limited');
  });

  test('clients must prove the token; a server that cannot prove it is refused', async () => {
    const serverEvents = [];
    const socketPath = sockPath();
    const server = await startKeyServer({ socketPath, token: TOKEN, keys: [{ id: 'k1', key: K1 }], fields: { 'n.t': {} }, logger: quiet, onEvent: (e) => serverEvents.push(e) });
    closers.push(() => server.close());
    // wrong token: refused, and the server reports it
    const wrong = createVault({ remote: { socketPath, token: generateVaultKey(), timeoutMs: 1_000 }, store: memoryKeyStore() });
    await assert.rejects(wrong.for('a').seal('n.t', 'r', 'x'), (e) => e instanceof VaultError && e.status === 503);
    await wrong.close();
    assert.ok(serverEvents.some((e) => e.type === 'vault_keyd_auth_failed'));
    // a raw client that skips authentication gets no answer
    const answered = await new Promise((resolve) => {
      const s = net.createConnection(socketPath);
      const body = Buffer.from(JSON.stringify({ id: 1, op: 'newKey', sub: 'a' }));
      const head = Buffer.alloc(4);
      head.writeUInt32BE(body.length);
      let bytes = 0;
      s.on('data', (d) => (bytes += d.length));
      s.on('error', () => {});
      s.on('connect', () => s.write(Buffer.concat([head, body])));
      s.on('close', () => resolve(bytes));
    });
    assert.ok(answered < 100, 'only the hello frame may arrive');
    // an impostor holding the socket path, without the token, cannot collect values
    const fakePath = sockPath();
    const received = [];
    const fake = net.createServer((s) => {
      s.on('error', () => {});
      const send = (o) => { const b = Buffer.from(JSON.stringify(o)); const h = Buffer.alloc(4); h.writeUInt32BE(b.length); s.write(Buffer.concat([h, b])); };
      send({ t: 'hello', nonce: 'n'.repeat(22) });
      s.on('data', (d) => {
        received.push(d.toString());
        send({ t: 'ok', mac: 'x'.repeat(43) });
      });
    });
    await new Promise((r) => fake.listen(fakePath, r));
    closers.push(() => new Promise((r) => fake.close(r)));
    const victim = createVault({ remote: { socketPath: fakePath, token: TOKEN, timeoutMs: 1_000 }, store: memoryKeyStore() });
    await assert.rejects(victim.for('a').seal('n.t', 'r', 'TOP SECRET'), (e) => e.reason === 'keyd_auth_failed');
    await victim.close();
    assert.ok(!received.join('').includes('TOP SECRET'));
  });

  test('forget reaches other app instances and restored backups at once', async () => {
    const socketPath = sockPath();
    const server = await startKeyServer({ socketPath, token: TOKEN, keys: [{ id: 'k1', key: K1 }], fields: { 'n.t': {} }, logger: quiet });
    const store = memoryKeyStore();
    const a = createVault({ remote: { socketPath, token: TOKEN }, store });
    const b = createVault({ remote: { socketPath, token: TOKEN }, store });
    closers.push(() => server.close(), () => a.close(), () => b.close());
    const sealed = await a.for('u').seal('n.t', 'r', 'gone');
    assert.equal(await b.for('u').open('n.t', 'r', sealed), 'gone'); // b now caches the wrapped key
    const backup = await store.get('u');
    await a.forget('u');
    await rejectsWith(b.for('u').open('n.t', 'r', sealed), 'key_forgotten');
    await store.replace('u', backup); // a backup restored
    await rejectsWith(createVault({ remote: { socketPath, token: TOKEN }, store }).for('u').open('n.t', 'r', sealed), 'key_forgotten');
  });

  // Found by an internal audit (2026-12-18): the token proof was not bound to the session, so a process relaying the
  // handshake read every value in clear. Frames after the handshake are now encrypted under session keys.
  test('a relay between the app and the key server sees no values', async () => {
    const real = sockPath();
    const relayPath = sockPath();
    const server = await startKeyServer({ socketPath: real, token: TOKEN, keys: [{ id: 'k1', key: K1 }], fields: { 'n.t': {} }, logger: quiet });
    const seen = { up: [], down: [] };
    const relay = net.createServer((c) => {
      const up = net.connect(real);
      c.on('data', (d) => { seen.up.push(d); up.write(d); });
      up.on('data', (d) => { seen.down.push(d); c.write(d); });
      c.on('error', () => {});
      up.on('error', () => {});
      c.on('close', () => up.destroy());
      up.on('close', () => c.destroy());
    });
    await new Promise((r) => relay.listen(relayPath, r));
    const vault = createVault({ remote: { socketPath: relayPath, token: TOKEN }, store: memoryKeyStore() });
    closers.push(() => server.close(), () => new Promise((r) => relay.close(r)), () => vault.close());
    const sealed = await vault.for('u').seal('n.t', 'r', 'TOP-SECRET-PLAINTEXT');
    assert.equal(await vault.for('u').open('n.t', 'r', sealed), 'TOP-SECRET-PLAINTEXT');
    // decode every frame in both directions, including base64 payloads, and look for the value
    for (const chunks of [seen.up, seen.down]) {
      let buf = Buffer.concat(chunks);
      let frames = 0;
      while (buf.length >= 4) {
        const len = buf.readUInt32BE(0);
        const frame = JSON.parse(buf.subarray(4, 4 + len).toString('utf8'));
        buf = buf.subarray(4 + len);
        frames++;
        const text = JSON.stringify(frame) + (typeof frame.c === 'string' ? Buffer.from(frame.c, 'base64url').toString('latin1') : '');
        assert.ok(!text.includes('TOP-SECRET') && !text.includes('"op"'), 'values and requests are not readable on the wire');
      }
      assert.ok(frames >= 3);
    }
  });

  // Found by an internal audit (2026-12-18): unauthenticated connections could each buffer a 4MB frame.
  test('unauthenticated connections cannot make the key server buffer data', async () => {
    const socketPath = sockPath();
    const server = await startKeyServer({ socketPath, token: TOKEN, keys: [{ id: 'k1', key: K1 }], fields: { 'n.t': {} }, logger: quiet });
    closers.push(() => server.close());
    const closedWithin = (send) => new Promise((resolve) => {
      const s = net.createConnection(socketPath);
      const t0 = Date.now();
      s.on('error', () => {});
      s.resume(); // read what the server sends, so its close is seen
      s.on('connect', () => send(s));
      s.on('close', () => resolve(Date.now() - t0));
    });
    const head = Buffer.alloc(4);
    head.writeUInt32BE(1_000_000);
    assert.ok((await closedWithin((s) => s.write(Buffer.concat([head, Buffer.alloc(1024)])))) < 1_000, 'a large frame before authentication is cut off');
    // idle connections that never authenticate: only a few may wait at once, and none for long
    const idle = Array.from({ length: 24 }, () => closedWithin(() => {}));
    const times = await Promise.all(idle);
    assert.ok(times.filter((t) => t < 500).length >= 8, 'connections beyond the unauthenticated limit are dropped at once');
    assert.ok(Math.max(...times) < 3_500, 'unauthenticated connections time out');
    // and the server still serves
    const vault = createVault({ remote: { socketPath, token: TOKEN }, store: memoryKeyStore() });
    closers.push(() => vault.close());
    assert.equal(await vault.for('u').open('n.t', 'r', await vault.for('u').seal('n.t', 'r', 1)), 1);
  });

  test('the app reconnects after the key server restarts', async () => {
    const socketPath = sockPath();
    const opts = { socketPath, token: TOKEN, keys: [{ id: 'k1', key: K1 }], fields: { 'n.t': {} }, logger: quiet };
    let server = await startKeyServer(opts);
    const vault = createVault({ remote: { socketPath, token: TOKEN, timeoutMs: 1_000 }, store: memoryKeyStore() });
    closers.push(() => vault.close());
    const s = await vault.for('a').seal('n.t', 'r', 'kept');
    await server.close();
    await assert.rejects(vault.for('a').open('n.t', 'r', s), (e) => e.status === 503);
    server = await startKeyServer(opts);
    closers.push(() => server.close());
    assert.equal(await vault.for('a').open('n.t', 'r', s), 'kept');
  });

  test('lootless-keyd takes keys only from the environment; the app holds none', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'keyd-'));
    const socketPath = sockPath();
    const config = path.join(dir, 'keyd.json');
    writeFileSync(config, JSON.stringify({ socketPath, fields: { 'users.email': { index: true, normalize: 'email' }, 'n.t': {} } }));
    const bin = fileURLToPath(new URL('../bin/lootless-keyd.js', import.meta.url));
    const child = spawn(process.execPath, [bin, config], {
      env: { ...process.env, LOOTLESS_VAULT_KEYS: `k1:${K1}`, LOOTLESS_VAULT_INDEX_KEY: IDX, LOOTLESS_VAULT_TOKEN: TOKEN, LOOTLESS_VAULT_SIGNING_KEY: `s1:${CLI_SIGNER.signingKey}` },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    closers.push(() => new Promise((r) => { if (child.exitCode !== null) return r(); child.once('exit', r); child.kill(); }));
    await new Promise((resolve, reject) => {
      for (const s of [child.stdout, child.stderr]) s.on('data', (d) => d.toString().includes('listening') && resolve());
      child.once('exit', (code) => reject(new Error(`keyd exited ${code}`)));
    });
    const vault = createVault({ remote: { socketPath, token: TOKEN }, store: memoryKeyStore() });
    closers.push(() => vault.close());
    const s = await vault.for('a').seal('n.t', 'r', 'via keyd');
    assert.equal(await vault.for('a').open('n.t', 'r', s), 'via keyd');
    assert.equal(await vault.index('users.email', ' A@B.C'), await vault.index('users.email', 'a@b.c'));
    const sealer = generateSealingKeyPair();
    const wo = createVault({ remote: { socketPath, token: TOKEN }, store: memoryKeyStore(), writeOnly: { recipients: { r1: sealer.publicKey }, fields: { 'p.c': { recipient: 'r1' } } } });
    closers.push(() => wo.close());
    const sealed = await wo.for('a').seal('p.c', 'r', 'signed by keyd');
    assert.equal(createSealedReader({ keys: { r1: sealer.privateKey }, verifyKeys: { s1: CLI_SIGNER.verifyKey } }).open('p.c', 'r', 'a', sealed), 'signed by keyd');
    // keys in the config file are refused
    writeFileSync(config, JSON.stringify({ socketPath: sockPath(), keys: [], fields: {} }));
    const bad = spawn(process.execPath, [bin, config], { stdio: ['ignore', 'ignore', 'pipe'] });
    let err = '';
    bad.stderr.on('data', (d) => (err += d));
    assert.notEqual(await new Promise((r) => bad.once('exit', r)), 0);
    assert.match(err, /must come from the environment/);
  });

  test('production refuses keys in the app process unless acknowledged', () => {
    const base = { keys: [{ id: 'k1', key: K1 }], fields: {}, store: memoryKeyStore() };
    assert.throws(() => createVault({ ...base, env: 'production' }), /keys in the app process/);
    assert.ok(createVault({ ...base, env: 'production', unsafeLocal: true }));
    assert.throws(() => createVault({ remote: { socketPath: 'x', token: TOKEN }, keys: base.keys, store: base.store }), /belongs to the key server/);
  });

  test('configuration fails closed', () => {
    const base = { env: 'test', keys: [{ id: 'k1', key: K1 }], store: memoryKeyStore(), fields: {} };
    assert.throws(() => createVault({ ...base, kek: 'x' }), /unknown vault option "kek"/);
    assert.throws(() => createVault({ ...base, keys: [] }), /non-empty array/);
    assert.throws(() => createVault({ ...base, keys: [{ id: 'k1', key: 'c2hvcnQ=' }] }), /32 bytes/);
    assert.throws(() => createVault({ ...base, keys: [{ id: 'k 1', key: K1 }] }), /each id/);
    assert.throws(() => createVault({ ...base, keys: [{ id: 'k1', key: K1 }, { id: 'k1', key: K2 }] }), /duplicate id/);
    assert.throws(() => createVault({ ...base, store: {} }), /vault.store must provide/);
    assert.throws(() => createVault({ ...base, fields: undefined }), /declare every encrypted field/);
    assert.throws(() => createVault({ ...base, fields: { 'a.b': { idx: true } } }), /unknown option "idx"/);
    assert.throws(() => createVault({ ...base, fields: { 'a.b': { pad: 0 } } }), /pad/);
    assert.throws(() => createVault({ ...base, fields: { 'a.b': { normalize: 'upper' } } }), /normalize must be/);
    assert.throws(() => createVault({ ...base, fields: { 'u.e': { index: true } } }), /indexKey must be 32 bytes/);
    assert.throws(() => createVault({ remote: { socketPath: 'x', token: 'short' }, store: memoryKeyStore() }), /token must be 32 bytes/);
    assert.throws(() => createIsolation({ env: 'test', vault: {} }), /vault must come from createVault/);
  });

  test("end to end: a sandboxed handler gets its own user's decrypted data through the broker, and nothing else", async () => {
    const vault = await makeVault('remote');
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

describe('vault write-only fields', () => {
  const R1 = generateSealingKeyPair();
  const R2 = generateSealingKeyPair();
  const S1 = generateSigningKeyPair();
  const signing = { id: 's1', key: S1.signingKey };
  const verifyKeys = { s1: S1.verifyKey };
  const writeOnly = { recipients: { r1: R1.publicKey }, fields: { 'payments.card': { recipient: 'r1', pad: 32 } } };

  for (const mode of ['local', 'remote']) {
    test(`(${mode} keys) the app seals but cannot open; only the reader can, for the bound user, record, and field`, async () => {
      let vault;
      if (mode === 'local') vault = createVault({ env: 'test', keys: [{ id: 'k1', key: K1 }], fields: { 'notes.text': {} }, store: memoryKeyStore(), signing, writeOnly });
      else {
        const socketPath = sockPath();
        const server = await startKeyServer({ socketPath, token: TOKEN, keys: [{ id: 'k1', key: K1 }], fields: { 'notes.text': {} }, signing, logger: quiet });
        vault = createVault({ remote: { socketPath, token: TOKEN }, store: memoryKeyStore(), writeOnly });
        closers.push(() => server.close(), () => vault.close());
      }
      const sealed = await vault.for('alice').seal('payments.card', 'pay-1', '4111 1111 1111 1111');
      assert.match(sealed, /^lh1\.r1\./);
      assert.ok(!sealed.includes('4111'));
      await rejectsWith(vault.for('alice').open('payments.card', 'pay-1', sealed), 'write_only');
      const reader = createSealedReader({ keys: { r1: R1.privateKey }, verifyKeys });
      assert.equal(reader.open('payments.card', 'pay-1', 'alice', sealed), '4111 1111 1111 1111');
      assert.throws(() => reader.open('payments.card', 'pay-1', 'bob', sealed), (e) => e.reason === 'bad_signature');
      assert.throws(() => reader.open('payments.card', 'pay-2', 'alice', sealed), (e) => e.reason === 'bad_signature');
      assert.throws(() => reader.open('payments.iban', 'pay-1', 'alice', sealed), (e) => e.reason === 'bad_signature');
      assert.throws(() => createSealedReader({ keys: { r1: R2.privateKey }, verifyKeys }).open('payments.card', 'pay-1', 'alice', sealed), (e) => e.reason === 'open_failed');
      const parts = sealed.split('.');
      parts[3] = (parts[3][0] === 'A' ? 'B' : 'A') + parts[3].slice(1); // the ciphertext
      const flipped = parts.join('.');
      assert.throws(() => reader.open('payments.card', 'pay-1', 'alice', flipped), (e) => e.reason === 'bad_signature');
      // the regular encrypted fields keep working alongside
      assert.equal(await vault.for('alice').open('notes.text', 'n', await vault.for('alice').seal('notes.text', 'n', 'hi')), 'hi');
    });
  }

  // Found by an internal audit (2026-12-18): HPKE base mode does not authenticate the sender, so anyone with the
  // public key and write access to the database could store a value the reader accepted. Values now carry the key
  // server's signature over owner, field, record, and envelope.
  test('values not signed by the key server are refused before decryption', async () => {
    const { seal } = await import('../src/hpke.js');
    const { sign, createPrivateKey } = await import('node:crypto');
    const reader = createSealedReader({ keys: { r1: R1.privateKey }, verifyKeys });
    const v = createVault({ env: 'test', keys: [{ id: 'k1', key: K1 }], fields: {}, store: memoryKeyStore(), signing, writeOnly: { recipients: { r1: R1.publicKey }, fields: { 'p.c': { recipient: 'r1' } } } });
    const good = await v.for('u').seal('p.c', 'r', 'v');
    assert.equal(reader.open('p.c', 'r', 'u', good), 'v');
    // forged with the public key: no valid signature
    const pk = Buffer.from(R1.publicKey.slice(5), 'base64url');
    const forge = (plaintext) => {
      const { enc, ct } = seal({ publicKey: pk, info: Buffer.from(JSON.stringify(['lootless:sealed:v1', 'r1'])), aad: Buffer.from(JSON.stringify(['lootless:sealed:v1', 'u', 'p.c', 'r'])), plaintext });
      return `lh1.r1.${enc.toString('base64url')}.${ct.toString('base64url')}`;
    };
    const forgedPrefix = forge(Buffer.from('"attacker chosen"'));
    const goodSig = good.split('.').slice(4).join('.');
    assert.throws(() => reader.open('p.c', 'r', 'u', `${forgedPrefix}.${goodSig}`), (e) => e.reason === 'bad_signature');
    assert.throws(() => reader.open('p.c', 'r', 'u', forgedPrefix), (e) => e.reason === 'malformed');
    // a genuine value moved to another record or user, or signed by an unknown signer
    assert.throws(() => reader.open('p.c', 'r2', 'u', good), (e) => e.reason === 'bad_signature');
    assert.throws(() => reader.open('p.c', 'r', 'other', good), (e) => e.reason === 'bad_signature');
    assert.throws(() => reader.open('p.c', 'r', 'u', good.replace('.s1.', '.s9.')), (e) => e.reason === 'unknown_signer');
    // a value the signer did sign but whose plaintext is not JSON still fails cleanly
    const odd = forge(Buffer.from('not json{'));
    const digest = (await import('node:crypto')).createHash('sha256').update(odd).digest('base64url');
    const key = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(S1.signingKey.slice(5), 'base64url')]), format: 'der', type: 'pkcs8' });
    const sig = sign(null, Buffer.from(JSON.stringify(['lootless:attest:v1', 'u', 'p.c', 'r', digest, 1000])), key).toString('base64url');
    assert.throws(() => reader.open('p.c', 'r', 'u', `${odd}.s1.1000.${sig}`), (e) => e instanceof VaultError && e.reason === 'open_failed');
    // the signing time is signed too
    const parts = good.split('.');
    parts[5] = String(Number(parts[5]) + 1);
    assert.throws(() => reader.open('p.c', 'r', 'u', parts.join('.')), (e) => e.reason === 'bad_signature');
    // one value, one spelling: 32 bytes in 43 characters leave 2 unused bits in the last one
    const [, , e64] = good.split('.');
    const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const alias = e64.slice(0, -1) + ALPHABET[ALPHABET.indexOf(e64.at(-1)) | 1];
    assert.deepEqual(Buffer.from(alias, 'base64url'), Buffer.from(e64, 'base64url'));
    assert.throws(() => reader.open('p.c', 'r', 'u', good.replace(e64, alias)), (e) => e.reason === 'malformed');
  });

  // Found by an internal audit (2026-12-18): signatures obtained while the app was compromised stayed valid for good,
  // for any field and for records that did not exist yet; the only remedy, a new signing key, broke every genuine value.
  test('signatures from an incident window can be distrusted; the key server signs only its write-only fields', async () => {
    const v = createVault({ env: 'test', keys: [{ id: 'k1', key: K1 }], fields: {}, store: memoryKeyStore(), signing, writeOnly: { recipients: { r1: R1.publicKey }, fields: { 'p.c': { recipient: 'r1' } } } });
    const before = await v.for('u').seal('p.c', 'r', 'old');
    const signedAt = Number(before.split('.')[5]) * 1000;
    assert.ok(Math.abs(signedAt - Date.now()) < 5_000);
    const now = createSealedReader({ keys: { r1: R1.privateKey }, verifyKeys, distrust: [{ from: new Date(signedAt), to: new Date(signedAt + 60_000) }] });
    assert.throws(() => now.open('p.c', 'r', 'u', before), (e) => e.reason === 'distrusted');
    const earlier = createSealedReader({ keys: { r1: R1.privateKey }, verifyKeys, distrust: [{ from: signedAt - 120_000, to: signedAt - 60_000 }] });
    assert.equal(earlier.open('p.c', 'r', 'u', before), 'old');
    assert.throws(() => createSealedReader({ keys: { r1: R1.privateKey }, verifyKeys, distrust: [{ from: 2, to: 1 }] }), /from <= to/);
    // the key server refuses to sign for fields outside writeOnlyFields
    const socketPath = sockPath();
    const server = await startKeyServer({ socketPath, token: TOKEN, keys: [{ id: 'k1', key: K1 }], fields: {}, signing, writeOnlyFields: ['p.c'], logger: quiet });
    const ok = createVault({ remote: { socketPath, token: TOKEN }, store: memoryKeyStore(), writeOnly: { recipients: { r1: R1.publicKey }, fields: { 'p.c': { recipient: 'r1' }, 'p.other': { recipient: 'r1' } } } });
    closers.push(() => server.close(), () => ok.close());
    assert.equal(createSealedReader({ keys: { r1: R1.privateKey }, verifyKeys }).open('p.c', 'r', 'u', await ok.for('u').seal('p.c', 'r', 'fine')), 'fine');
    await rejectsWith(ok.for('u').seal('p.other', 'r', 'x'), 'not_write_only');
  });

  test('weak verify keys and write-only fields without a signing key are refused at startup', () => {
    const identity = `lav1.${Buffer.from('0100000000000000000000000000000000000000000000000000000000000000', 'hex').toString('base64url')}`;
    assert.throws(() => createSealedReader({ keys: { r1: R1.privateKey }, verifyKeys: { s1: identity } }), /weak \(small-order\)/);
    const signBit = Buffer.from('0100000000000000000000000000000000000000000000000000000000000080', 'hex').toString('base64url');
    assert.throws(() => createSealedReader({ keys: { r1: R1.privateKey }, verifyKeys: { s1: `lav1.${signBit}` } }), /weak/);
    assert.throws(() => createVault({ env: 'test', keys: [{ id: 'k1', key: K1 }], fields: {}, store: memoryKeyStore(), writeOnly: { recipients: { r1: R1.publicKey }, fields: { 'p.c': { recipient: 'r1' } } } }), /need signing/);
  });

  test('without a signing key on the key server, write-only seals fail clearly', async () => {
    const socketPath = sockPath();
    const server = await startKeyServer({ socketPath, token: TOKEN, keys: [{ id: 'k1', key: K1 }], fields: {}, logger: quiet });
    const vault = createVault({ remote: { socketPath, token: TOKEN }, store: memoryKeyStore(), writeOnly: { recipients: { r1: R1.publicKey }, fields: { 'p.c': { recipient: 'r1' } } } });
    closers.push(() => server.close(), () => vault.close());
    await rejectsWith(vault.for('u').seal('p.c', 'r', 'x'), 'attest_unavailable');
  });

  test('padding, recipient rotation, and fresh randomness per value', async () => {
    const both = { recipients: { r1: R1.publicKey, r2: R2.publicKey } };
    const v1 = createVault({ env: 'test', keys: [{ id: 'k1', key: K1 }], fields: {}, store: memoryKeyStore(), signing, writeOnly: { ...both, fields: { 'p.c': { recipient: 'r1', pad: 32 } } } });
    const v2 = createVault({ env: 'test', keys: [{ id: 'k1', key: K1 }], fields: {}, store: memoryKeyStore(), signing, writeOnly: { ...both, fields: { 'p.c': { recipient: 'r2', pad: 32 } } } });
    const old = await v1.for('u').seal('p.c', 'r', '1');
    assert.equal(old.length, (await v1.for('u').seal('p.c', 'r', '123456789012')).length);
    assert.notEqual(old, await v1.for('u').seal('p.c', 'r', '1'));
    const fresh = await v2.for('u').seal('p.c', 'r', 'new');
    const reader = createSealedReader({ keys: { r1: R1.privateKey, r2: R2.privateKey }, verifyKeys });
    assert.equal(reader.open('p.c', 'r', 'u', old), '1');
    assert.equal(reader.open('p.c', 'r', 'u', fresh), 'new');
    assert.throws(() => createSealedReader({ keys: { r2: R2.privateKey }, verifyKeys }).open('p.c', 'r', 'u', old), (e) => e.reason === 'unknown_recipient');
  });

  test('configuration fails closed', () => {
    const base = { env: 'test', keys: [{ id: 'k1', key: K1 }], store: memoryKeyStore(), fields: { 'a.b': {} } };
    assert.throws(() => createVault({ ...base, writeOnly: { recipients: {}, fields: { 'p.c': { recipient: 'r9' } } } }), /recipient must name/);
    assert.throws(() => createVault({ ...base, writeOnly: { recipients: { r1: R1.publicKey }, fields: { 'a.b': { recipient: 'r1' } } } }), /both in fields and in writeOnly/);
    assert.throws(() => createVault({ ...base, writeOnly: { recipients: { r1: R1.publicKey }, fields: { 'p.c': { recipient: 'r1', padd: 8 } } } }), /unknown .* option "padd"/);
    assert.throws(() => createVault({ ...base, writeOnly: { recipients: { r1: 'short' }, fields: { 'p.c': { recipient: 'r1' } } } }), /must be a lpk1/);
    // Found by an internal audit (2026-12-18): swapped keys were accepted and the data silently became unreadable.
    assert.throws(() => createVault({ ...base, writeOnly: { recipients: { r1: R1.privateKey }, fields: { 'p.c': { recipient: 'r1' } } } }), /PRIVATE sealing key/);
    assert.throws(() => createSealedReader({ keys: { r1: R1.publicKey }, verifyKeys }), /this is a public sealing key/);
    assert.throws(() => createVault({ ...base, writeOnly: { recipients: { r1: `lpk1.${Buffer.alloc(32).toString('base64url')}` }, fields: { 'p.c': { recipient: 'r1' } } } }), /not a usable public key/);
    assert.throws(() => createVault({ ...base, writeOnly: { recipients: { r1: R1.publicKey } } }), /at least one field/);
    assert.throws(() => createSealedReader({ keys: {}, verifyKeys }), /keys must map/);
    assert.throws(() => createSealedReader({ keys: { r1: R1.privateKey }, extra: 1 }), /unknown sealed reader option/);
    assert.throws(() => createSealedReader({ keys: { r1: R1.privateKey } }), /verifyKeys must map/);
    assert.throws(() => createSealedReader({ keys: { r1: R1.privateKey }, verifyKeys: { s1: S1.signingKey } }), /PRIVATE signing key/);
    assert.throws(() => createVault({ ...base, signing: { id: 's1', key: S1.verifyKey } }), /public verify key/);
    assert.throws(() => createVault({ remote: { socketPath: 'x', token: TOKEN }, store: memoryKeyStore(), signing }), /belongs to the key server/);
  });
});
