// OS-layer isolation checks (Docker only: npm run test:os).
// Items that are todo in the regular tests (network blocking, process tier off-heap memory) are verified here with real assertions.
import { existsSync } from 'node:fs';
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
