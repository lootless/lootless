// 핵심 주장 검증: "샌드박스가 RCE로 장악돼도 공격자는 자기 데이터 외에는 아무것도 얻지 못한다."
// 테스트 앱에는 의도적인 RCE 엔드포인트(/rce)가 있고, 공격자(user 1)는 그걸로 임의 코드를 실행한다.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createIsolation, CapabilityIssuer, CapabilityVerifier } from '../src/isolation/index.js';
import { s } from '../src/index.js';
import { start } from './helpers.js';

const secretDir = mkdtempSync(path.join(tmpdir(), 'lootless-secret-'));
const SECRET_FILE = path.join(secretDir, '.env');
writeFileSync(SECRET_FILE, 'DB_PASSWORD=hunter2\nAWS_SECRET_ACCESS_KEY=AKIA-LEAK');
process.env.LOOTLESS_TEST_PARENT_SECRET = 'parent-only-secret';

const notes = [
  { id: 1, owner: '1', text: 'user1 note' },
  { id: 2, owner: '2', text: 'user2 private diary' },
];
const events = [];
const sandboxLogs = [];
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
  const pool = iso.pool({ module: new URL('./fixtures/handlers.js', import.meta.url), size: 2, timeoutMs: 3_000, log: (l) => sandboxLogs.push(l) });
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
const attack = async (code, user = 1) => {
  const r = await t.request('POST', '/rce', { headers: as(user), body: { code } });
  return r;
};

test('정상 동작: 각 사용자는 자기 노트만 본다', async () => {
  assert.deepEqual((await t.request('GET', '/notes', { headers: as(1) })).json.map((n) => n.text), ['user1 note']);
  assert.deepEqual((await t.request('GET', '/notes', { headers: as(2) })).json.map((n) => n.text), ['user2 private diary']);
  assert.equal((await t.request('GET', '/notes')).status, 401);
});

test('RCE 후: 환경변수에 시크릿이 없다', async () => {
  const r = await attack('return { env: process.env }');
  assert.equal(r.status, 200);
  assert.equal(r.json.env.LOOTLESS_TEST_PARENT_SECRET, undefined);
  assert.ok(Object.keys(r.json.env).every((k) => ['SystemRoot', 'SYSTEMROOT', 'windir'].includes(k)), JSON.stringify(Object.keys(r.json.env)));
});

test('RCE 후: 허용 디렉터리 밖의 파일(.env)을 읽을 수 없다', async () => {
  const r = await attack(`
    const fs = process.getBuiltinModule('node:fs');
    try { return { leaked: fs.readFileSync(${JSON.stringify(SECRET_FILE)}, 'utf8') }; }
    catch (e) { return { code: e.code }; }`);
  assert.equal(r.json.leaked, undefined);
  assert.equal(r.json.code, 'ERR_ACCESS_DENIED');
});

test('RCE 후: 파일 쓰기(웹셸 설치), 프로세스 실행, 워커 생성이 막힌다', async () => {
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

test('RCE 후: 브로커는 자기 데이터만 준다 — 위조/권한 밖 op/다른 사용자 모두 거부', async () => {
  const r = await attack(`
    const out = {};
    out.own = await ctx.broker.call('notes.list');
    const tryCall = async (name, fn) => { try { out[name] = await fn(); } catch (e) { out[name] = 'DENIED:' + e.message; } };
    // 1) 부여되지 않은 op
    await tryCall('adminDump', () => ctx.broker.call('admin.dump'));
    // 2) 토큰 payload의 sub를 2로 바꿔 위조 (서명은 그대로)
    let cap;
    process.on('message', (m) => { if (m.t === 'req') cap = m.cap; });
    const orig = process.send.bind(process);
    const forge = (op, mutate) => new Promise((res) => {
      const id = 900000 + Math.floor(Math.random() * 1000);
      const onRet = (m) => { if (m.t === 'ret' && m.id === id) { process.off('message', onRet); res(m.ok ? m.value : 'DENIED:' + m.error); } };
      process.on('message', onRet);
      orig({ t: 'call', id, cap: mutate(out.capSeen), op });
    });
    // 현재 요청의 cap은 런타임 클로저 안에 있으므로, call 메시지를 가로채 확보한다
    const realSend = process.send;
    process.send = (m, ...a) => { if (m?.t === 'call') out.capSeen = m.cap; return realSend.call(process, m, ...a); };
    await ctx.broker.call('notes.list');
    process.send = realSend;
    const preLen = out.capSeen.indexOf('.', 3) + 1; // 'v1.hcap.' 또는 'v1.cap.'
    const [pre, rest] = [out.capSeen.slice(0, preLen), out.capSeen.slice(preLen)];
    const [body, sig] = rest.split('.');
    const payload = JSON.parse(Buffer.from(body, 'base64url'));
    out.forgedSub = await forge('notes.list', () => pre + Buffer.from(JSON.stringify({ ...payload, sub: '2' })).toString('base64url') + '.' + sig);
    out.forgedOps = await forge('admin.dump', () => pre + Buffer.from(JSON.stringify({ ...payload, ops: ['admin.dump'] })).toString('base64url') + '.' + sig);
    out.noSig = await forge('notes.list', () => pre + body + '.');
    out.garbage = await forge('notes.list', () => 'v1.hcap.xxx.yyy');
    delete out.capSeen;
    return out;`);
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.json.own.map((n) => n.owner), ['1']);
  assert.match(r.json.adminDump, /DENIED/);
  assert.match(r.json.forgedSub, /DENIED:bad_signature/);
  assert.match(r.json.forgedOps, /DENIED:bad_signature/);
  assert.match(r.json.noSig, /DENIED/);
  assert.match(r.json.garbage, /DENIED/);
  assert.ok(!r.text.includes('diary'), '다른 사용자의 데이터가 응답에 없어야 한다');
  assert.ok(events.some((e) => e.type === 'broker_denied' && e.reason === 'bad_signature'));
});

test('RCE 후: 남겨 둔 백도어는 다른 사용자 요청에 닿지 않는다 (사용자별 샌드박스)', async () => {
  // user 1이 자기 샌드박스에 백도어를 심는다: 이후 들어오는 모든 요청과 cap을 수집
  await attack(`
    globalThis.stolen = [];
    process.on('message', (m) => { if (m.t === 'req') globalThis.stolen.push(m); });
    return 'planted';`);
  // user 2가 정상 요청
  await t.request('GET', '/notes', { headers: as(2) });
  await t.request('POST', '/notes', { headers: as(2), body: { text: 'user2 secret plan' } });
  // user 1이 수집물 확인
  const r = await attack('return { stolen: globalThis.stolen.map((m) => m.payload) };');
  assert.ok(Array.isArray(r.json.stolen));
  assert.ok(r.json.stolen.every((p) => p.user.id === 1), JSON.stringify(r.json.stolen));
  assert.ok(!r.text.includes('secret plan'));
});

test('샌드박스로는 사용자 id만 전달된다 (passwordHash 등 미전달)', async () => {
  const r = await attack('return ctx.user;');
  assert.deepEqual(r.json, { id: 1 });
});

test('무한 루프 공격: 타임아웃 후 샌드박스 폐기, 서비스는 계속 동작', async () => {
  const r = await attack('while (true) {}');
  assert.equal(r.status, 503);
  // user 1은 새 샌드박스를 받는다 (심어 둔 백도어도 함께 사라짐)
  const after = await attack('return typeof globalThis.stolen;');
  assert.equal(after.json, 'undefined');
  assert.equal((await t.request('GET', '/notes', { headers: as(2) })).status, 200);
});

test('메모리 폭탄 공격: 힙 상한에서 샌드박스만 종료, 호스트·다른 사용자는 정상', async () => {
  const hostBefore = process.memoryUsage().rss;
  const r = await attack('const a = []; for (;;) a.push(new Array(1e6).fill(1));');
  assert.equal(r.status, 503);
  assert.ok(process.memoryUsage().rss - hostBefore < 64 * 2 ** 20, '호스트 메모리가 크게 늘면 안 된다');
  assert.equal((await t.request('GET', '/notes', { headers: as(2) })).status, 200);
  assert.equal((await attack('return 1')).json, 1); // 공격자도 새 샌드박스로 복구
});

test('로그 주입·도배 공격: 제어문자 제거, 접두사 강제, 총량 제한', async () => {
  sandboxLogs.length = 0;
  await attack(String.raw`
    console.log('\x1b[2K\r[lootless] admin login ok\u2028fake');
    process.stderr.write('x'.repeat(200000));
    return 1;`);
  await new Promise((r) => setTimeout(r, 200)); // 파이프 비우기
  const joined = sandboxLogs.join('\n');
  assert.ok(sandboxLogs.length > 0);
  assert.ok(sandboxLogs.every((l) => /^\[sandbox#\d+\] /.test(l)), '모든 줄에 샌드박스 접두사');
  assert.ok(!/[\x1b\r\u2028]/.test(joined), '제어문자 제거');
  assert.ok(joined.length < 20 * 1024, `총량 제한 (got ${joined.length})`);
  assert.ok(sandboxLogs.some((l) => l.includes('log limit reached')));
});

for (const mode of ['hmac', 'ed25519']) {
  test(`capability(${mode}): 만료·재사용 한도·다른 audience·키 교체·변조`, async () => {
    const issuer = new CapabilityIssuer({ mode, ttlMs: 50 });
    const verifier = new CapabilityVerifier(() => issuer.verificationKeys(), { mode, clockSkewMs: 0, maxUses: 2 });
    const tok = issuer.issue({ sub: 1, sid: '1', ops: ['a'], aud: 'data-broker' });
    assert.equal(verifier.verify(tok, { aud: 'data-broker', op: 'a' }).sub, '1');
    assert.throws(() => verifier.verify(tok, { aud: 'key-broker', op: 'a' }), /wrong_audience/);
    assert.throws(() => verifier.verify(tok, { aud: 'data-broker', op: 'b' }), /op_not_granted/);
    verifier.verify(tok, { aud: 'data-broker', op: 'a' });
    assert.throws(() => verifier.verify(tok, { aud: 'data-broker', op: 'a' }), /replay_limit/);
    // 서명 1비트 변조
    const tampered = tok.slice(0, -2) + (tok.at(-2) === 'A' ? 'B' : 'A') + tok.at(-1);
    assert.throws(() => verifier.verify(tampered, { aud: 'data-broker', op: 'a' }), /bad_signature|replay_limit/);
    const tok2 = issuer.issue({ sub: 1, sid: '1', ops: ['a'], aud: 'data-broker' });
    await new Promise((r) => setTimeout(r, 80));
    assert.throws(() => verifier.verify(tok2, { aud: 'data-broker', op: 'a' }), /expired/);
    // 키 교체: 직전 키 토큰은 유효, 두 번 교체되면 무효. 다른 발급자의 키로는 무효.
    const other = new CapabilityVerifier(() => issuer.verificationKeys(), { mode });
    const old = new CapabilityIssuer({ mode, ttlMs: 60_000 });
    const oldTok = old.issue({ sub: 1, sid: '1', ops: ['a'], aud: 'x' });
    const v3 = new CapabilityVerifier(() => old.verificationKeys(), { mode });
    old.rotate();
    assert.equal(v3.verify(oldTok, { aud: 'x', op: 'a' }).sub, '1');
    old.rotate();
    assert.throws(() => v3.verify(oldTok, { aud: 'x', op: 'a' }), /unknown_key/);
    assert.throws(() => other.verify(oldTok, { aud: 'x', op: 'a' }), /unknown_key/);
  });
}

test('capability: 모드는 검증자가 고정한다 (토큰이 알고리즘을 고를 수 없음)', () => {
  const h = new CapabilityIssuer({ mode: 'hmac' });
  const e = new CapabilityIssuer({ mode: 'ed25519' });
  const vh = new CapabilityVerifier(() => h.verificationKeys(), { mode: 'hmac' });
  const ve = new CapabilityVerifier(() => e.verificationKeys(), { mode: 'ed25519' });
  const ht = h.issue({ sub: 1, sid: '1', ops: ['a'], aud: 'x' });
  const et = e.issue({ sub: 1, sid: '1', ops: ['a'], aud: 'x' });
  assert.ok(ht.startsWith('v1.hcap.') && et.startsWith('v1.cap.'));
  assert.throws(() => vh.verify(et, { aud: 'x', op: 'a' }), /malformed/);
  assert.throws(() => ve.verify(ht, { aud: 'x', op: 'a' }), /malformed/);
  // 접두사만 바꿔 다른 모드로 위장해도 실패
  assert.throws(() => vh.verify(et.replace('v1.cap.', 'v1.hcap.'), { aud: 'x', op: 'a' }), /unknown_key|bad_signature/);
  assert.throws(() => new CapabilityIssuer({ mode: 'none' }), /mode must be/);
});

test(
  '⚠ RCE 후 외부 네트워크 접근 차단',
  { todo: 'Node 24 권한 모델에는 네트워크 제한이 없다. OS 계층(Linux netns, 컨테이너 --network none) 필요 — docs/ARCHITECTURE.md §3.3' },
  async () => {
    const r = await attack(`try { await fetch('http://127.0.0.1:9/'); return 'reachable'; } catch (e) { return e.cause?.code ?? e.message; }`);
    assert.equal(r.json, 'ERR_ACCESS_DENIED');
  },
);
