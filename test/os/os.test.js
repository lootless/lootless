// OS-layer isolation checks (Docker only: npm run test:os).
// Items that are todo in the regular tests (network blocking, process tier off-heap memory) are verified here with real assertions.
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { createIsolation } from '../../src/isolation/index.js';
import { defineAttackSuite, HANDLERS } from '../attack-suite.js';

const SOCK = process.env.LOOTLESS_SOCKET;
if (!SOCK) throw new Error('LOOTLESS_SOCKET is required (run via npm run test:os)');
for (let i = 0; i < 100 && !existsSync(SOCK); i++) await new Promise((r) => setTimeout(r, 100));
if (!existsSync(SOCK)) throw new Error(`sandbox host socket not found: ${SOCK}`);

defineAttackSuite({
  tier: 'process, remote + OS isolation',
  makePool: (iso, logs) => iso.pool({ module: HANDLERS, size: 2, timeoutMs: 3_000, log: (l) => logs.push(l), remote: SOCK }),
  makeTransformer: (iso, logs) => iso.transformer({ tier: 'process', module: HANDLERS, size: 2, timeoutMs: 3_000, log: (l) => logs.push(l), remote: SOCK }),
  offHeapBombContained: true,
  networkContained: true,
});

defineAttackSuite({
  tier: 'cell, remote + OS isolation',
  makePool: (iso, logs) => iso.cells({ module: HANDLERS, shards: 1, timeoutMs: 3_000, log: (l) => logs.push(l), remote: SOCK }),
  makeTransformer: (iso, logs) => iso.transformer({ module: HANDLERS, shards: 1, timeoutMs: 3_000, log: (l) => logs.push(l), remote: SOCK }),
  offHeapBombContained: true,
  networkContained: true,
});

describe('[wasm] remote runner on the sandbox host', () => {
  test('handlers run on the remote host; no Node APIs inside; broker scoped by the app-held capability', async () => {
    const iso = createIsolation({ env: 'production' });
    iso.broker.define('notes.list', { access: 'read', owner: (n) => n.owner }, (cap) => [{ owner: cap.sub, text: 'mine' }]);
    const w = iso.wasm({ source: new URL('../fixtures/wasm-handlers.js', import.meta.url), remote: SOCK, runners: 1, instances: 2 });
    try {
      await w.warm();
      const run = (handler, ops, body) => w.run({ user: { id: 3 }, session: '3', handler, ops, request: { body } });
      assert.deepEqual(await run('listNotes', ['notes.list']), [{ owner: '3', text: 'mine' }]);
      const probe = await run('rce', ['notes.list'], { code: 'return [typeof process, typeof require, typeof fetch, typeof WebAssembly, JSON.stringify(ctx).includes([\'v1\', \'hcap\'].join(\'.\'))]' });
      assert.deepEqual(probe, ['undefined', 'undefined', 'undefined', 'undefined', false]);
    } finally {
      await iso.close();
    }
  });
});

// Found by an internal audit (2026-12-18): --network none still leaves loopback, and the host's control socket is
// reachable by any process of the same user. Sandboxes now start under lootless-nosocket (socket() denied).
describe('[OS] sandboxes cannot open sockets', () => {
  const probe = `
    const net = process.getBuiltinModule('node:net');
    const dgram = process.getBuiltinModule('node:dgram');
    const out = {};
    const attempt = (k, f) => new Promise((res) => {
      try {
        f((v) => { out[k] = v; res(); }, (e) => { out[k] = e?.code ?? String(e); res(); });
      } catch (e) { out[k] = e?.code ?? String(e); res(); }
      setTimeout(() => { out[k] ??= 'timeout'; res(); }, 2000);
    });
    await attempt('listenLoopback', (ok, err) => { const s = net.createServer(); s.on('error', err); s.listen(47123, '127.0.0.1', () => { s.close(); ok('LISTENING'); }); });
    await attempt('connectLoopback', (ok, err) => { const s = net.connect(47123, '127.0.0.1', () => { s.destroy(); ok('CONNECTED'); }); s.on('error', err); });
    await attempt('hostSocket', (ok, err) => { const s = net.connect(${JSON.stringify(SOCK)}, () => { s.destroy(); ok('CONNECTED'); }); s.on('error', err); });
    await attempt('udp', (ok, err) => { const s = dgram.createSocket('udp4'); s.on('error', err); s.bind(47124, '127.0.0.1', () => { s.close(); ok('BOUND'); }); });
    return out;`;

  for (const tier of ['process', 'cell']) {
    test(`${tier} tier: no loopback listeners or connections, no access to the host socket`, async () => {
      const iso = createIsolation({ env: 'production' });
      iso.broker.define('notes.list', { access: 'read', owner: (n) => n.owner }, () => []);
      const pool = tier === 'process'
        ? iso.pool({ module: HANDLERS, size: 1, timeoutMs: 8_000, log: () => {}, remote: SOCK })
        : iso.cells({ module: HANDLERS, shards: 1, timeoutMs: 8_000, log: () => {}, remote: SOCK });
      try {
        await pool.warm();
        const r = await pool.run({ user: { id: 1 }, session: '1', handler: 'rce', ops: [], request: { body: { code: probe } } });
        for (const [k, v] of Object.entries(r)) assert.equal(v, 'EACCES', `${k}: ${v}`);
      } finally {
        await iso.close();
      }
    });
  }
});

// The deploy image (deploy/docker/Dockerfile) in the hardened settings: the host checks find nothing to report but the
// absent permission model (this test runs plain node, not lootless-start).
test('host checks: the hardened container runs as a user that cannot write its code', async () => {
  const { hostChecks } = await import('../../src/hostcheck.js');
  const found = hostChecks({ entry: '/app/test/os/os.test.js' }).map((f) => f.check);
  assert.ok(!found.includes('root'), JSON.stringify(found));
  assert.ok(!found.includes('writable_code'), JSON.stringify(found));
});
