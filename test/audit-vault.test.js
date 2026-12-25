// The vault: a forgotten key stays refused, however many keys are forgotten after it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { tmpdir } from 'node:os';
import net from 'node:net';
import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import { createVault, startKeyServer, memoryKeyStore, generateVaultKey } from '../src/vault.js';

test('vault: a forgotten key stays refused; when the list is full, forget() fails and nothing falls out', async () => {
  const id = randomUUID();
  const socketPath = process.platform === 'win32' ? `\\\\.\\pipe\\lootless-keyd-${id}` : path.join(tmpdir(), `lk-${id.slice(0, 12)}.sock`);
  const token = generateVaultKey();
  const options = { indexKey: generateVaultKey(), fields: { 'notes.text': {} }, logger: { info() {}, warn() {}, error() {} } };
  const server = await startKeyServer({ socketPath, token, keys: [{ id: 'k1', key: generateVaultKey() }], ...options, limits: { forgottenKeys: 2 } });
  const store = memoryKeyStore();
  const vault = createVault({ remote: { socketPath, token }, store });
  try {
    const sealed = {};
    const backup = {};
    for (const user of ['alice', 'bob', 'carol']) {
      sealed[user] = await vault.for(user).seal('notes.text', 'r', `${user}'s`);
      backup[user] = await store.get(user);
    }
    await vault.forget('alice');
    // what does not open is not remembered: it takes no place
    for (let i = 0; i < 5; i++) {
      await store.create(`junk${i}`, `ldk1.k1.${'A'.repeat(15)}${i}.${'A'.repeat(64)}`);
      await vault.forget(`junk${i}`);
    }
    await vault.forget('bob');
    await assert.rejects(vault.forget('carol'), (e) => e.reason === 'forgotten_full' || e.status === 503);
    assert.equal(await vault.for('carol').open('notes.text', 'r', sealed.carol), "carol's", 'the key that was not refused is back');
    for (const user of ['alice', 'bob']) {
      await store.create(user, backup[user]);
      await assert.rejects(vault.for(user).open('notes.text', 'r', sealed[user]), (e) => e.reason === 'key_forgotten', user);
    }
  } finally {
    await vault.close();
    await server.close();
  }
});

test('vault: connections cannot take the memory of the key server together', async () => {
  const id = randomUUID();
  const socketPath = process.platform === 'win32' ? `\\\\.\\pipe\\lootless-keyd-${id}` : path.join(tmpdir(), `lk-${id.slice(0, 12)}.sock`);
  const token = generateVaultKey();
  const key = Buffer.from(token, 'base64url').length === 32 ? Buffer.from(token, 'base64url') : Buffer.from(token, 'base64');
  const events = [];
  const server = await startKeyServer({ socketPath, token, keys: [{ id: 'k1', key: generateVaultKey() }], indexKey: generateVaultKey(), fields: { 'notes.text': {} }, onEvent: (e) => events.push(e.type), logger: { info() {}, warn() {}, error() {} } });
  const sockets = [];
  try {
    let open = 0;
    for (let i = 0; i < 20; i++) {
      const c = net.connect(socketPath);
      sockets.push(c);
      c.on('error', () => {});
      const hello = await new Promise((resolve) => c.once('data', resolve));
      const { nonce: ns } = JSON.parse(hello.subarray(4));
      const nonce = randomBytes(16).toString('base64url');
      const body = Buffer.from(JSON.stringify({ t: 'auth', nonce, mac: createHmac('sha256', key).update(`lootless:keyd:v1:client:${ns}:${nonce}`).digest('base64url') }));
      const head = Buffer.alloc(4);
      head.writeUInt32BE(body.length);
      c.write(Buffer.concat([head, body]));
      const ok = await new Promise((resolve) => c.once('data', resolve).once('close', () => resolve(null)));
      assert.ok(ok, 'authenticated');
      open++;
      c.once('close', () => open--);
      const start = Buffer.alloc(3 * 2 ** 20);
      start.writeUInt32BE(3.5 * 2 ** 20);
      await new Promise((resolve) => c.write(start, resolve));
    }
    for (let i = 0; i < 30 && open > 10; i++) await new Promise((r) => setTimeout(r, 100));
    assert.ok(open <= 11, `${open} connections hold 3 MB each`);
    assert.ok(events.includes('vault_keyd_overloaded'));
  } finally {
    for (const c of sockets) c.destroy();
    await server.close();
  }
});

test('vault: what a client of the key server sends as a name is logged neither as it came nor as often as it comes', async () => {
  const id = randomUUID();
  const socketPath = process.platform === 'win32' ? `\\\\.\\pipe\\lootless-keyd-${id}` : path.join(tmpdir(), `lk-${id.slice(0, 12)}.sock`);
  const token = generateVaultKey();
  const events = [];
  const server = await startKeyServer({ socketPath, token, keys: [{ id: 'k1', key: generateVaultKey() }], indexKey: generateVaultKey(), fields: { 'notes.text': {} }, onEvent: (e) => events.push(e), logger: { info() {}, warn() {}, error() {} } });
  const store = memoryKeyStore();
  const vault = createVault({ remote: { socketPath, token }, store });
  try {
    const mine = vault.for('alice');
    await mine.seal('notes.text', 'r', 'x');
    for (let i = 0; i < 150; i++) await mine.open('notes.text', 'r', `lv1.${'A'.repeat(60)}`).catch(() => {});
    // and of a client without the token
    for (let i = 0; i < 150; i++) await createVault({ remote: { socketPath, token: generateVaultKey() }, store: memoryKeyStore() }).for('eve').seal('notes.text', 'r', 'x').catch(() => {});
    const refused = events.filter((e) => e.type === 'vault_keyd_auth_failed').length;
    assert.ok(refused > 0 && refused <= 100, `${refused}`);
    const failed = events.filter((e) => e.type === 'vault_open_failed');
    assert.ok(failed.length > 0 && failed.length <= 100, `${failed.length}`);
    assert.deepEqual([failed[0].sub, failed[0].field], ['alice', 'notes.text']);
  } finally {
    await vault.close();
    await server.close();
  }
});
