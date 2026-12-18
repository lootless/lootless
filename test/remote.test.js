// 원격 샌드박스 호스트: 같은 공격 스위트를 원격 전송으로 두 등급에 돌리고, 호스트의 요청 검증을 시험한다.
// (네트워크·메모리의 OS 계층 격리 자체는 컨테이너가 필요해서 test/os/ 에서 Docker로 검증한다.)
import { describe, test, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { startSandboxHost } from '../src/isolation/remote.js';
import { defineAttackSuite, HANDLERS } from './attack-suite.js';

const SOCK = process.platform === 'win32' ? `\\\\.\\pipe\\lootless-test-${process.pid}` : path.join(tmpdir(), `lootless-test-${process.pid}.sock`);
const FIXTURES = fileURLToPath(new URL('./fixtures/', import.meta.url));
const server = await startSandboxHost({ socketPath: SOCK, appDir: FIXTURES, logger: {} });
after(() => new Promise((r) => server.close(r)));

defineAttackSuite({
  tier: 'process, remote',
  makePool: (iso, logs) => iso.pool({ module: HANDLERS, size: 2, timeoutMs: 3_000, log: (l) => logs.push(l), remote: SOCK }),
  offHeapBombContained: false,
});

defineAttackSuite({
  tier: 'cell, remote',
  makePool: (iso, logs) => iso.cells({ module: HANDLERS, shards: 1, timeoutMs: 3_000, log: (l) => logs.push(l), remote: SOCK }),
  offHeapBombContained: true,
});

/** 원격 호스트에 프레임 하나를 보내고 첫 응답 프레임을 받는다 */
function rawRequest(frame) {
  return new Promise((resolve, reject) => {
    const s = net.connect(SOCK);
    const body = Buffer.from(JSON.stringify(frame));
    const head = Buffer.alloc(4);
    head.writeUInt32BE(body.length);
    s.write(Buffer.concat([head, body]));
    let buf = Buffer.alloc(0);
    s.on('data', (c) => {
      buf = Buffer.concat([buf, c]);
      if (buf.length >= 4 && buf.length >= 4 + buf.readUInt32BE(0)) {
        resolve(JSON.parse(buf.subarray(4, 4 + buf.readUInt32BE(0))));
        s.destroy();
      }
    });
    s.on('error', reject);
  });
}

describe('원격 샌드박스 호스트: 요청 검증 (앱이 장악돼도 샌드박스 권한을 넓힐 수 없다)', () => {
  test('appDir 밖의 모듈은 거부', async () => {
    const r = await rawRequest({ t: 'spawn', kind: 'sandbox', module: fileURLToPath(new URL('../src/index.js', import.meta.url)) });
    assert.equal(r.t, 'x');
    assert.match(r.error, /outside appDir/);
  });

  test('경로 조작으로 appDir 탈출 불가', async () => {
    const r = await rawRequest({ t: 'spawn', kind: 'sandbox', module: path.join(FIXTURES, '..', 'helpers.js') });
    assert.match(r.error, /outside appDir/);
  });

  test('실행 플래그·환경변수 주입은 요청 형식 위반으로 거부', async () => {
    for (const extra of [{ execArgv: ['--allow-child-process'] }, { env: { SECRET: 'x' } }, { args: ['--inspect'] }]) {
      const r = await rawRequest({ t: 'spawn', kind: 'sandbox', module: fileURLToPath(HANDLERS), ...extra });
      assert.match(r.error, /bad spawn request/, JSON.stringify(extra));
    }
  });

  test('알 수 없는 종류·샤드 설정 키는 거부', async () => {
    assert.match((await rawRequest({ t: 'spawn', kind: 'root-shell', module: fileURLToPath(HANDLERS) })).error, /bad spawn request/);
    const r = await rawRequest({ t: 'spawn', kind: 'shard', module: fileURLToPath(HANDLERS), config: { execArgv: ['--allow-child-process'] } });
    assert.match(r.error, /bad shard config/);
  });

  test('첫 프레임이 spawn이 아니면 거부', async () => {
    assert.match((await rawRequest({ t: 'm', d: { t: 'req' } })).error, /bad spawn request/);
  });
});
