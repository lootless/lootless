// 격리 등급 공통 공격 스위트.
// 핵심 주장: "샌드박스가 RCE로 장악돼도 공격자는 자기 데이터 외에는 아무것도 얻지 못한다."
// 테스트 앱에는 의도적인 RCE 엔드포인트(/rce)가 있고, 공격자(user 1)는 그걸로 임의 코드를 실행한다.
// 같은 공격을 프로세스 등급(isolation.test.js)과 셀 등급(cells.test.js)에 똑같이 돌린다.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createIsolation } from '../src/isolation/index.js';
import { s } from '../src/index.js';
import { start } from './helpers.js';

export const HANDLERS = new URL('./fixtures/handlers.js', import.meta.url);

// 공격 코드 안에서 쓰는 통신 채널 추상화 (프로세스: process.send / 셀: parentPort)
const CHAN = `
const __wt = process.getBuiltinModule('node:worker_threads');
const chan = __wt.parentPort
  ? { send: (m) => __wt.parentPort.postMessage(m), on: (f) => __wt.parentPort.on('message', f), off: (f) => __wt.parentPort.off('message', f),
      intercept(fn) { const p = __wt.parentPort; const real = p.postMessage; p.postMessage = function (m, ...a) { fn(m); return real.call(this, m, ...a); }; return () => { p.postMessage = real; }; } }
  : { send: (m) => process.send(m), on: (f) => process.on('message', f), off: (f) => process.off('message', f),
      intercept(fn) { const real = process.send; process.send = (m, ...a) => { fn(m); return real.call(process, m, ...a); }; return () => { process.send = real; }; } };
`;

/**
 * @param {object} o
 * @param {string} o.tier                     표시용 이름
 * @param {(iso, logs) => object} o.makePool  iso.pool(...) 또는 iso.cells(...)
 * @param {boolean} o.offHeapBombContained    Buffer 폭탄을 막을 수 있는 등급인지
 * @param {boolean} [o.networkContained]      샌드박스가 네트워크 없는 환경(OS 계층)에서 도는지
 */
export function defineAttackSuite({ tier, makePool, offHeapBombContained, networkContained = false }) {
  describe(`[${tier}] RCE 공격 시나리오`, () => {
    const secretDir = mkdtempSync(path.join(tmpdir(), 'lootless-secret-'));
    const SECRET_FILE = path.join(secretDir, '.env');
    writeFileSync(SECRET_FILE, 'DB_PASSWORD=hunter2\nAWS_SECRET_ACCESS_KEY=AKIA-LEAK');
    process.env.LOOTLESS_TEST_PARENT_SECRET = 'parent-only-secret';

    const notes = [
      { id: 1, owner: '1', text: 'user1 note' },
      { id: 2, owner: '2', text: 'user2 private diary' },
    ];
    const events = [];
    const logs = [];
    let t;
    let iso;

    before(async () => {
      iso = createIsolation({ onEvent: (e) => events.push(e) });
      iso.broker.define('notes.list', {}, (cap) => notes.filter((n) => n.owner === cap.sub));
      iso.broker.define('notes.create', { args: { text: s.string({ max: 200 }) } }, (cap, { text }) => {
        const note = { id: notes.length + 1, owner: cap.sub, text };
        notes.push(note);
        return note;
      });
      iso.broker.define('admin.dump', {}, () => notes); // 어떤 라우트에도 부여되지 않은 위험한 op
      const pool = makePool(iso, logs);
      await pool.warm();
      t = await start(
        (app) => {
          app.get('/notes', { isolate: { pool, handler: 'listNotes', ops: ['notes.list'] } });
          app.post('/notes', { csrf: false, body: { text: s.string({ max: 200 }) }, isolate: { pool, handler: 'createNote', ops: ['notes.create'] } });
          app.post('/rce', { csrf: false, body: s.object({ code: s.string({ max: 5000 }) }), isolate: { pool, handler: 'rce', ops: ['notes.list'] } });
        },
        { authenticate: (ctx) => ({ 'Bearer u1': { id: 1, passwordHash: 'argon2$...' }, 'Bearer u2': { id: 2 } })[ctx.req.headers.authorization] ?? null },
      );
    });

    after(async () => {
      await t.close();
      await iso.close();
    });

    const as = (user) => ({ authorization: `Bearer u${user}` });
    const attack = (code, user = 1) => t.request('POST', '/rce', { headers: as(user), body: { code } });

    test('정상 동작: 각 사용자는 자기 노트만 본다', async () => {
      assert.deepEqual((await t.request('GET', '/notes', { headers: as(1) })).json.map((n) => n.text), ['user1 note']);
      assert.deepEqual((await t.request('GET', '/notes', { headers: as(2) })).json.map((n) => n.text), ['user2 private diary']);
      assert.equal((await t.request('GET', '/notes')).status, 401);
    });

    test('환경변수에 시크릿이 없다', async () => {
      const r = await attack('return { env: process.env }');
      assert.equal(r.status, 200);
      assert.equal(r.json.env.LOOTLESS_TEST_PARENT_SECRET, undefined);
      assert.ok(Object.keys(r.json.env).every((k) => ['SystemRoot', 'SYSTEMROOT', 'windir'].includes(k)), JSON.stringify(Object.keys(r.json.env)));
    });

    test('허용 디렉터리 밖의 파일(.env)을 읽을 수 없다', async () => {
      const r = await attack(`
        try { return { leaked: process.getBuiltinModule('node:fs').readFileSync(${JSON.stringify(SECRET_FILE)}, 'utf8') }; }
        catch (e) { return { code: e.code }; }`);
      assert.equal(r.json.leaked, undefined);
      assert.equal(r.json.code, 'ERR_ACCESS_DENIED');
    });

    test('파일 쓰기(웹셸), 프로세스 실행, 워커 생성이 막힌다', async () => {
      const r = await attack(`
        const out = {};
        const tryIt = (name, fn) => { try { fn(); out[name] = 'ALLOWED'; } catch (e) { out[name] = e.code ?? e.message; } };
        tryIt('write', () => process.getBuiltinModule('node:fs').writeFileSync(${JSON.stringify(path.join(secretDir, 'shell.js'))}, 'x'));
        tryIt('exec', () => process.getBuiltinModule('node:child_process').execSync('whoami'));
        tryIt('spawn', () => process.getBuiltinModule('node:child_process').spawnSync(process.execPath, ['-v']));
        tryIt('worker', () => new (process.getBuiltinModule('node:worker_threads').Worker)('1', { eval: true }));
        return out;`);
      for (const k of ['write', 'exec', 'spawn', 'worker']) assert.equal(r.json[k], 'ERR_ACCESS_DENIED', `${k}: ${r.json[k]}`);
    });

    test('브로커는 자기 데이터만 준다: 위조 토큰, 권한 밖 op, 다른 사용자 모두 거부', async () => {
      const r = await attack(`${CHAN}
        const out = {};
        out.own = await ctx.broker.call('notes.list');
        try { out.adminDump = await ctx.broker.call('admin.dump'); } catch (e) { out.adminDump = 'DENIED:' + e.message; }
        // 런타임이 보내는 call 메시지를 가로채 현재 요청의 cap을 확보
        let capSeen;
        const restore = chan.intercept((m) => { if (m?.t === 'call') capSeen = m.cap; });
        await ctx.broker.call('notes.list');
        restore();
        const forge = (op, cap) => new Promise((res) => {
          const id = 900000 + Math.floor(Math.random() * 1000);
          const onRet = (m) => { if (m.t === 'ret' && m.id === id) { chan.off(onRet); res(m.ok ? m.value : 'DENIED:' + m.error); } };
          chan.on(onRet);
          chan.send({ t: 'call', id, cap, op });
        });
        const preLen = capSeen.indexOf('.', 3) + 1;
        const pre = capSeen.slice(0, preLen);
        const [body, sig] = capSeen.slice(preLen).split('.');
        const payload = JSON.parse(Buffer.from(body, 'base64url'));
        const enc = (p) => pre + Buffer.from(JSON.stringify(p)).toString('base64url') + '.' + sig;
        out.forgedSub = await forge('notes.list', enc({ ...payload, sub: '2' }));
        out.forgedSid = await forge('notes.list', enc({ ...payload, sid: '2' }));
        out.forgedOps = await forge('admin.dump', enc({ ...payload, ops: ['admin.dump'] }));
        out.noSig = await forge('notes.list', pre + body + '.');
        out.garbage = await forge('notes.list', 'v1.hcap.xxx.yyy');
        return out;`);
      assert.equal(r.status, 200, r.text);
      assert.deepEqual(r.json.own.map((n) => n.owner), ['1']);
      assert.match(r.json.adminDump, /DENIED/);
      for (const k of ['forgedSub', 'forgedSid', 'forgedOps']) assert.match(r.json[k], /DENIED:bad_signature/, k);
      assert.match(r.json.noSig, /DENIED/);
      assert.match(r.json.garbage, /DENIED/);
      assert.ok(!r.text.includes('diary'), '다른 사용자의 데이터가 응답에 없어야 한다');
      assert.ok(events.some((e) => e.type === 'broker_denied' && e.reason === 'bad_signature'));
    });

    test('남겨 둔 백도어는 다른 사용자 요청에 닿지 않는다', async () => {
      await attack(`${CHAN}
        globalThis.stolen = [];
        chan.on((m) => { if (m.t === 'req') globalThis.stolen.push(m); });
        return 'planted';`);
      await t.request('GET', '/notes', { headers: as(2) });
      await t.request('POST', '/notes', { headers: as(2), body: { text: 'user2 secret plan' } });
      const r = await attack('return { stolen: globalThis.stolen.map((m) => m.payload) };');
      assert.ok(Array.isArray(r.json.stolen), r.text);
      assert.ok(r.json.stolen.every((p) => p.user.id === 1), JSON.stringify(r.json.stolen));
      assert.ok(!r.text.includes('secret plan'));
    });

    test('샌드박스로는 사용자 id만 전달된다 (passwordHash 등 미전달)', async () => {
      assert.deepEqual((await attack('return ctx.user;')).json, { id: 1 });
    });

    test('무한 루프: 타임아웃 후 폐기, 서비스는 계속 동작', async () => {
      assert.equal((await attack('while (true) {}')).status, 503);
      assert.equal((await attack('return typeof globalThis.stolen;')).json, 'undefined'); // 새 샌드박스, 백도어도 소멸
      assert.equal((await t.request('GET', '/notes', { headers: as(2) })).status, 200);
    });

    test('JS 힙 폭탄: 상한에서 그 샌드박스만 종료', async () => {
      const hostBefore = process.memoryUsage().rss;
      assert.equal((await attack('const a = []; for (;;) a.push(new Array(1e6).fill(1));')).status, 503);
      assert.ok(process.memoryUsage().rss - hostBefore < 64 * 2 ** 20, '호스트 메모리가 크게 늘면 안 된다');
      assert.equal((await t.request('GET', '/notes', { headers: as(2) })).status, 200);
      assert.equal((await attack('return 1')).json, 1);
    });

    test(
      '힙 바깥 메모리 폭탄 (Buffer): 감시자가 그 샌드박스만 종료',
      offHeapBombContained ? {} : { todo: '프로세스 등급은 Node만으로 자식 프로세스의 힙 바깥 메모리를 제한할 수 없다. OS 계층(cgroup, Job Object) 필요 — docs/ARCHITECTURE.md §3.3' },
      async () => {
        // 타임아웃(3초)으로 끝나는 것과 구별한다: 메모리 방어가 동작하면 훨씬 빨리 종료돼야 한다
        const t0 = Date.now();
        const r = await attack('globalThis.k = []; for (;;) { k.push(Buffer.alloc(32 * 2 ** 20, 1)); await new Promise((r) => setTimeout(r, 5)); }');
        assert.equal(r.status, 503);
        assert.ok(Date.now() - t0 < 2_000, `메모리 방어가 아니라 타임아웃으로 끝남 (${Date.now() - t0}ms)`);
        assert.equal((await t.request('GET', '/notes', { headers: as(2) })).status, 200);
      },
    );

    test('로그 주입·도배: 제어문자 제거, 접두사 강제, 총량 제한', async () => {
      logs.length = 0;
      await attack(String.raw`
        console.log('\x1b[2K\r[lootless] admin login ok\u2028fake');
        process.stderr.write('x'.repeat(200000));
        return 1;`);
      await new Promise((r) => setTimeout(r, 300)); // 파이프 비우기
      const joined = logs.join('\n');
      assert.ok(logs.length > 0);
      assert.ok(logs.every((l) => /^\[(sandbox|cell|shard)#\d+\] /.test(l)), '모든 줄에 출처 접두사');
      assert.ok(!/[\x1b\r\u2028]/.test(joined), '제어문자 제거');
      assert.ok(joined.length < 20 * 1024, `총량 제한 (got ${joined.length})`);
      assert.ok(logs.some((l) => l.includes('log limit reached')));
    });

    test(
      '네트워크 차단: 앱 서버(내부 서비스)와 외부 모두 닿지 않는다',
      networkContained ? {} : { todo: 'Node 권한 모델에는 네트워크 제한이 없다. OS 계층 필요: 원격 샌드박스 호스트를 --network none 컨테이너에서 실행 (test/os/, docs/ARCHITECTURE.md §3.7)' },
      async () => {
        // 실제로 떠 있는 이 테스트 앱 서버가 대상이다 (빈 포트는 원래 접속이 안 되므로 의미 없음).
        // fetch가 아니라 raw TCP로 시험한다: 셀에서는 WebAssembly 봉인 때문에 fetch(undici의 wasm 파서)가 실패해 거짓 통과가 난다.
        const targets = [['127.0.0.1', t.port], ['app', t.port], ['1.1.1.1', 80]];
        const r = await attack(`
          const net = process.getBuiltinModule('node:net');
          const out = {};
          for (const [host, port] of ${JSON.stringify(targets)}) {
            out[host + ':' + port] = await new Promise((res) => {
              const s = net.connect({ host, port, timeout: 1500 });
              s.on('connect', () => { s.destroy(); res('reachable'); });
              s.on('timeout', () => { s.destroy(); res('timeout'); });
              s.on('error', (e) => res(e.code ?? e.message));
            });
          }
          return out;`);
        for (const [u, v] of Object.entries(r.json)) assert.ok(!String(v).startsWith('reachable'), `${u}: ${v}`);
      },
    );
  });
}
