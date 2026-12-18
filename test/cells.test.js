// 셀 등급 격리: 공통 공격 스위트 + 셀 탈출 경로 + API 표면 감사 + 시작 시 안전 점검.
// 셀 테스트는 샤드 1개로 돌린다: 공격자와 피해자가 같은 프로세스에 있는 가장 불리한 조건.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, mkdirSync, existsSync, copyFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createIsolation } from '../src/isolation/index.js';
import { defineAttackSuite, HANDLERS } from './attack-suite.js';

defineAttackSuite({
  tier: 'cell',
  makePool: (iso, logs) => iso.cells({ module: HANDLERS, shards: 1, timeoutMs: 3_000, log: (l) => logs.push(l) }),
  offHeapBombContained: true,
});

describe('[cell] 셀 → 호스트 탈출 경로', () => {
  let iso;
  let cells;
  const run = (code, user = 1) =>
    cells.run({ user: { id: user }, session: String(user), handler: 'rce', ops: [], request: { body: { code } } });

  before(async () => {
    iso = createIsolation();
    cells = iso.cells({ module: HANDLERS, shards: 1, log: () => {} });
    await cells.warm();
  });
  after(() => iso.close());

  test('프로세스 전역 API와 새 realm 생성이 모두 막힌다', async () => {
    const r = await run(`
      const out = {};
      const t = async (k, f) => { try { out[k] = await f(); } catch (e) { out[k] = e.code ?? e.message; } };
      await t('v8Flags', () => process.getBuiltinModule('node:v8').setFlagsFromString('--allow-natives-syntax'));
      await t('v8FlagsEsm', async () => (await import('node:v8')).setFlagsFromString('--allow-natives-syntax'));
      await t('v8FlagsEsmDefault', async () => (await import('node:v8')).default.setFlagsFromString('--allow-natives-syntax'));
      await t('heapSnapshot', () => process.getBuiltinModule('node:v8').writeHeapSnapshot());
      await t('killShard', () => process.kill(process.pid, 'SIGTERM'));
      await t('setPriority', () => process.getBuiltinModule('node:os').setPriority(19));
      await t('userInfo', () => process.getBuiltinModule('node:os').userInfo());
      await t('hostname', () => process.getBuiltinModule('node:os').hostname());
      await t('nestedWorkerEsm', async () => new (await import('node:worker_threads')).Worker('1', { eval: true }));
      await t('redefineWorker', () => Object.defineProperty(process.getBuiltinModule('node:worker_threads'), 'Worker', { value: 1 }));
      await t('inspector', () => new (process.getBuiltinModule('node:inspector').Session)());
      await t('binding', () => process.binding('fs'));
      await t('report', () => process.report.getReport());
      await t('loadEnvFile', () => process.loadEnvFile());
      await t('dlopen', () => process.dlopen({ exports: {} }, 'x'));
      await t('vmNewContext', () => process.getBuiltinModule('node:vm').runInNewContext('typeof WebAssembly'));
      await t('moduleRegister', () => process.getBuiltinModule('node:module').register('data:text/javascript,'));
      out.wasm = typeof WebAssembly;
      out.sab = typeof SharedArrayBuffer;
      return out;`);
    for (const [k, v] of Object.entries(r)) {
      if (k === 'wasm' || k === 'sab') assert.equal(v, 'undefined', k);
      else assert.ok(v === 'ERR_ACCESS_DENIED' || /Cannot redefine|denied/.test(String(v)), `${k}: ${JSON.stringify(v)}`);
    }
  });

  // API 표면 검토에서 발견한 경로들 (2026-12-18). 피해자 셀의 상태가 그대로인지로 판정한다:
  // 샤드가 죽었다 재시작돼도 새 셀이 응답하므로, 단순 응답 여부로는 DoS를 놓친다.
  test('같은 샤드의 다른 사용자 셀을 죽이거나 우회할 수 없다 (피해자 상태 보존으로 판정)', async () => {
    await run(`globalThis.marker = 'victim-alive'; return 1`, 2);
    const vectors = {
      kill: `process.kill(process.pid, 'SIGTERM')`,
      _kill: `process._kill(process.pid, 15)`,
      reallyExit: `process.reallyExit(7)`,
      execve: `process.execve(process.execPath, ['-v'])`,
      rawDebug: `for (let i = 0; i < 2000; i++) process._rawDebug('RAWFLOOD'.repeat(100))`,
      title: `process.title = 'pwned'; if (process.title === 'pwned') throw new Error('title changed')`,
      sqlite: `new (process.getBuiltinModule('node:sqlite').DatabaseSync)(':memory:')`,
      exitOwnCell: `process.exit(1)`,
    };
    for (const [name, code] of Object.entries(vectors)) {
      await run(code).catch(() => {}); // 공격 결과는 거부(throw) 또는 공격자 셀 종료
      assert.equal(await run('return globalThis.marker', 2), 'victim-alive', `${name}: 피해자 셀이 영향을 받음`);
    }
  });

  test('셀이 process.exit()해도 샤드와 다른 사용자 셀은 살아 있다', async () => {
    await run('return 2', 2);
    // reallyExit 봉인으로 셀은 스스로 종료하지 못하고 오류(500)를 받거나, 종료되면 503
    await assert.rejects(run('process.exit(1)'), (e) => e.status === 503 || e.status === 500);
    assert.equal(await run('return 2', 2), 2);
    assert.equal(await run('return 1'), 1);
  });

  test('wasm 옵션: 명시적으로 허용할 때만 WebAssembly 사용 가능', async () => {
    const iso2 = createIsolation();
    const withWasm = iso2.cells({ module: HANDLERS, shards: 1, wasm: true, log: () => {} });
    try {
      assert.equal(await withWasm.run({ user: { id: 1 }, session: '1', handler: 'rce', ops: [], request: { body: { code: 'return typeof WebAssembly' } } }), 'object');
    } finally {
      await iso2.close();
    }
  });

  // ── API 표면 감사 ──
  // 봉인은 차단 목록이라, Node가 새 API를 추가하면 구멍이 된다. 그래서 셀 안에서 보이는 API 전체를
  // "검토된 스냅샷"과 비교해 새 항목이 나타나면 실패시킨다. 새 항목을 검토한 뒤(필요하면 seal.js에 추가)
  // `LOOTLESS_UPDATE_SURFACE=1 npm test`로 스냅샷을 갱신하고, 그 diff를 리뷰에서 확인한다.
  test('API 표면 감사: 검토되지 않은 새 API가 셀에 노출되지 않았다', async () => {
    const surface = await run(`
      const mod = process.getBuiltinModule('node:module');
      const keys = (o) => [...new Set([...Object.getOwnPropertyNames(o), ...Object.getOwnPropertyNames(Object.getPrototypeOf(o) ?? {})])].sort();
      const out = { process: keys(process), globals: Object.getOwnPropertyNames(globalThis).sort(), modules: {} };
      for (const name of mod.builtinModules) {
        const id = name.startsWith('node:') ? name : 'node:' + name;
        try { out.modules[id] = Object.keys(process.getBuiltinModule(id) ?? {}).sort(); }
        catch (e) { out.modules[id] = 'UNAVAILABLE:' + (e.code ?? 'error'); }
      }
      return out;`);
    const major = process.versions.node.split('.')[0];
    const dir = fileURLToPath(new URL('./fixtures/cell-surface/', import.meta.url));
    // 플랫폼마다 보이는 API가 다르다 (POSIX 전용 API·상수). CI는 Node 정확한 버전을 고정하고, 버전을 올릴 때 이 감사가 검토를 강제한다.
    const file = path.join(dir, `node-v${major}-${process.platform}.json`);
    if (process.env.LOOTLESS_UPDATE_SURFACE === '1') {
      mkdirSync(dir, { recursive: true });
      writeFileSync(file, `${JSON.stringify({ node: process.version, ...surface }, null, 2)}\n`);
      return;
    }
    assert.ok(existsSync(file), `Node ${major}용 검토된 셀 API 스냅샷이 없습니다. 셀 표면을 검토한 뒤 LOOTLESS_UPDATE_SURFACE=1 npm test 로 생성하세요.`);
    const reviewed = JSON.parse(readFileSync(file, 'utf8'));
    const added = [];
    for (const k of surface.process) if (!reviewed.process.includes(k)) added.push(`process.${k}`);
    for (const k of surface.globals) if (!reviewed.globals.includes(k)) added.push(`globalThis.${k}`);
    for (const [m, ks] of Object.entries(surface.modules)) {
      const prev = reviewed.modules[m];
      if (prev === undefined) added.push(`${m} (새 모듈)`);
      else if (Array.isArray(ks)) for (const k of ks) if (!Array.isArray(prev) || !prev.includes(k)) added.push(`${m}.${k}`);
    }
    assert.deepEqual(added, [], `검토되지 않은 API가 셀에 노출됨: ${added.join(', ')}`);
  });
});

describe('시작 시 안전 점검: 샌드박스가 시크릿 파일을 읽을 수 있는 구성은 거부', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'lootless-app-'));
  copyFileSync(fileURLToPath(HANDLERS), path.join(dir, 'handlers.js'));

  for (const [name, file] of [['.env', '.env'], ['개인키', 'server.key'], ['클라우드 자격증명', 'service-account-prod.json']]) {
    test(`핸들러 디렉터리에 ${name}가 있으면 두 등급 모두 시작 거부`, () => {
      const p = path.join(dir, file);
      writeFileSync(p, 'secret');
      const iso = createIsolation();
      try {
        assert.throws(() => iso.pool({ module: path.join(dir, 'handlers.js'), size: 0 }), /secret-looking files/);
        assert.throws(() => iso.cells({ module: path.join(dir, 'handlers.js'), shards: 1 }), /secret-looking files/);
      } finally {
        rmSync(p);
      }
    });
  }

  test('.env.example 은 허용', async () => {
    writeFileSync(path.join(dir, '.env.example'), 'KEY=');
    const iso = createIsolation();
    const p = iso.pool({ module: path.join(dir, 'handlers.js'), size: 0 });
    assert.ok(p);
    await iso.close();
  });
});
