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
