// OS 계층 격리 검증 (Docker 전용: npm run test:os).
// 일반 테스트에서 todo였던 항목(네트워크 차단, 프로세스 등급 힙 바깥 메모리)을 여기서는 실제 단언으로 검증한다.
import { existsSync } from 'node:fs';
import { defineAttackSuite, HANDLERS } from '../attack-suite.js';

const SOCK = process.env.LOOTLESS_SOCKET;
if (!SOCK) throw new Error('LOOTLESS_SOCKET is required (run via npm run test:os)');
for (let i = 0; i < 100 && !existsSync(SOCK); i++) await new Promise((r) => setTimeout(r, 100));
if (!existsSync(SOCK)) throw new Error(`sandbox host socket not found: ${SOCK}`);

defineAttackSuite({
  tier: 'process, 원격 + OS 격리',
  makePool: (iso, logs) => iso.pool({ module: HANDLERS, size: 2, timeoutMs: 3_000, log: (l) => logs.push(l), remote: SOCK }),
  offHeapBombContained: true,
  networkContained: true,
});

defineAttackSuite({
  tier: 'cell, 원격 + OS 격리',
  makePool: (iso, logs) => iso.cells({ module: HANDLERS, shards: 1, timeoutMs: 3_000, log: (l) => logs.push(l), remote: SOCK }),
  offHeapBombContained: true,
  networkContained: true,
});
