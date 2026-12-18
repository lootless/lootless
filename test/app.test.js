import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createApp, html, s, HttpError } from '../src/index.js';
import { start, cookieHeader, SECRET, HOST, silent } from './helpers.js';

const staticDir = mkdtempSync(path.join(tmpdir(), 'lootless-'));
writeFileSync(path.join(staticDir, 'hello.txt'), 'hi');
writeFileSync(path.join(staticDir, '.env'), 'SECRET=1');

let t;
const events = [];

before(async () => {
  t = await start(
    (app) => {
      app.get('/hello', { public: true, query: { name: s.string({ max: 50 }) } }, (ctx) => html`<h1>Hi ${ctx.query.name}</h1>`);
      app.get('/raw', { public: true }, () => '<b>raw</b>');
      app.get('/raw-html', { public: true }, (ctx) => ctx.html('<b>raw</b>'));
      app.get('/me', {}, (ctx) => ({ user: ctx.user }));
      app.get('/admin', { allow: (u) => u.role === 'admin' }, () => ({ ok: true }));
      app.get('/csrf', { public: true }, (ctx) => ({ token: ctx.csrfToken() }));
      app.post('/posts', { public: true, body: { title: s.string({ max: 20 }) } }, (ctx) => ({ created: ctx.body }));
      app.post('/webhook', { public: true, csrf: false, bodyLimit: 32 }, () => ({ ok: true }));
      app.post('/merge', { public: true, csrf: false, body: s.object({ a: s.object({ b: s.int() }) }) }, (ctx) => {
        Object.assign({}, ctx.unsafe.rawBody);
        return { polluted: {}.polluted === true };
      });
      app.get('/items/:id', { public: true }, (ctx) => ({ id: ctx.params.id }));
      app.get('/n/:id', { public: true, params: { id: s.int({ min: 1 }) } }, (ctx) => ({ id: ctx.params.id }));
      app.get('/go', { public: true, query: { next: s.string() } }, (ctx) => ctx.redirect(ctx.query.next));
      app.get('/boom', { public: true }, () => { throw new Error('db password=hunter2'); });
      app.get('/teapot', { public: true }, () => { throw new HttpError(418, 'short and stout'); });
      app.get('/limited', { public: true, rateLimit: { max: 2, windowMs: 60_000 } }, () => ({ ok: true }));
      app.static('/static', staticDir);
    },
    {
      authenticate: (ctx) => {
        const a = ctx.req.headers.authorization;
        if (a === 'Bearer user') return { id: 1, role: 'user' };
        if (a === 'Bearer admin') return { id: 2, role: 'admin' };
        return null;
      },
      onSecurityEvent: (e) => events.push(e),
    },
  );
});
after(() => t.close());

test('모든 응답에 보안 헤더 + 요청마다 다른 CSP nonce', async () => {
  const a = await t.request('GET', '/hello?name=x');
  const b = await t.request('GET', '/hello?name=x');
  assert.equal(a.status, 200);
  assert.match(a.headers['content-security-policy'], /script-src 'nonce-[^']+' 'strict-dynamic'/);
  assert.match(a.headers['content-security-policy'], /object-src 'none'/);
  assert.match(a.headers['content-security-policy'], /frame-ancestors 'none'/);
  assert.notEqual(a.headers['content-security-policy'], b.headers['content-security-policy']);
  assert.equal(a.headers['x-content-type-options'], 'nosniff');
  assert.equal(a.headers['x-frame-options'], 'DENY');
  assert.equal(a.headers['cross-origin-opener-policy'], 'same-origin');
  assert.equal(a.headers['cache-control'], 'no-store');
  assert.equal(a.headers['x-powered-by'], undefined);
});

test('XSS: 쿼리 값이 이스케이프된다', async () => {
  const r = await t.request('GET', '/hello?name=' + encodeURIComponent('<script>alert(1)</script>'));
  assert.equal(r.text, '<h1>Hi &lt;script&gt;alert(1)&lt;/script&gt;</h1>');
});

test('XSS: 핸들러가 생 문자열을 반환/전송하면 500 (내용 노출 없음)', async () => {
  for (const p of ['/raw', '/raw-html']) {
    const r = await t.request('GET', p);
    assert.equal(r.status, 500);
    assert.ok(!r.text.includes('<b>'));
  }
});

test('인증: 기본 비공개, 인가 규칙', async () => {
  assert.equal((await t.request('GET', '/me')).status, 401);
  assert.equal((await t.request('GET', '/me', { headers: { authorization: 'Bearer user' } })).json.user.id, 1);
  assert.equal((await t.request('GET', '/admin', { headers: { authorization: 'Bearer user' } })).status, 403);
  assert.equal((await t.request('GET', '/admin', { headers: { authorization: 'Bearer admin' } })).status, 200);
});

test('CSRF: 토큰 없으면 403, 쿠키+헤더 토큰이면 통과', async () => {
  assert.equal((await t.request('POST', '/posts', { body: { title: 'a' } })).status, 403);

  const issued = await t.request('GET', '/csrf');
  const setCookie = issued.headers['set-cookie'][0];
  assert.match(setCookie, /^__Host-csrf=/);
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /Secure/);
  assert.match(setCookie, /SameSite=Strict/);

  const cookie = cookieHeader(issued);
  const ok = await t.request('POST', '/posts', { headers: { cookie, 'x-csrf-token': issued.json.token }, body: { title: 'hello' } });
  assert.equal(ok.status, 200);
  assert.deepEqual(ok.json.created, { title: 'hello' });

  // 폼 필드로 전달
  const form = await t.request('POST', '/posts', {
    headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
    body: `title=hi&_csrf=${encodeURIComponent(issued.json.token)}`,
  });
  assert.equal(form.status, 200);

  // 위조 토큰 (쿠키와 헤더를 공격자가 둘 다 만든 경우: 서명이 없어 실패)
  const forged = await t.request('POST', '/posts', { headers: { cookie: '__Host-csrf=abc.def', 'x-csrf-token': 'abc.def' }, body: { title: 'x' } });
  assert.equal(forged.status, 403);

  // 교차 사이트 요청 (Fetch Metadata / Origin)
  const cross = await t.request('POST', '/posts', { headers: { cookie, 'x-csrf-token': issued.json.token, 'sec-fetch-site': 'cross-site' }, body: { title: 'x' } });
  assert.equal(cross.status, 403);
  const origin = await t.request('POST', '/posts', { headers: { cookie, 'x-csrf-token': issued.json.token, origin: 'https://evil.com' }, body: { title: 'x' } });
  assert.equal(origin.status, 403);
  assert.ok(events.some((e) => e.type === 'csrf_rejected'));
});

test('입력 검증: 미정의 필드 / 길이 초과 / 중복 파라미터', async () => {
  const issued = await t.request('GET', '/csrf');
  const headers = { cookie: cookieHeader(issued), 'x-csrf-token': issued.json.token };
  const extra = await t.request('POST', '/posts', { headers, body: { title: 'a', isAdmin: true } });
  assert.equal(extra.status, 400);
  assert.equal(extra.json.issues[0].message, 'unknown field');
  assert.equal((await t.request('POST', '/posts', { headers, body: { title: 'x'.repeat(21) } })).status, 400);
  assert.equal((await t.request('GET', '/hello?name=a&name=b')).status, 400);
  assert.equal((await t.request('GET', '/n/abc')).status, 400);
  assert.equal((await t.request('GET', '/n/5')).json.id, 5);
});

test('본문: 크기 제한, 지원하지 않는 타입, 잘못된 JSON', async () => {
  assert.equal((await t.request('POST', '/webhook', { body: { data: 'x'.repeat(100) } })).status, 413);
  assert.equal((await t.request('POST', '/webhook', { headers: { 'content-type': 'text/xml' }, body: '<a/>' })).status, 415);
  assert.equal((await t.request('POST', '/webhook', { body: '{bad' })).status, 400);
});

test('prototype pollution: __proto__ 키는 파싱 단계에서 제거된다', async () => {
  const r = await t.request('POST', '/merge', { body: '{"a":{"b":1},"__proto__":{"polluted":true}}' });
  assert.equal(r.status, 200);
  assert.equal(r.json.polluted, false);
  assert.equal({}.polluted, undefined);
});

test('경로 조작 차단', async () => {
  for (const p of ['/static/../package.json', '/static/%2e%2e/x', '/static/..%2fx', '/static/a%5cb', '/items/a%00b', '//evil', '/static//hello.txt']) {
    const r = await t.request('GET', p);
    assert.ok([400, 404].includes(r.status), `${p} -> ${r.status}`);
  }
  assert.equal((await t.request('GET', '/static/.env')).status, 404);
  const ok = await t.request('GET', '/static/hello.txt');
  assert.equal(ok.status, 200);
  assert.equal(ok.text, 'hi');
});

test('Host 헤더 검증 (DNS rebinding / host header injection)', async () => {
  assert.equal((await t.request('GET', '/hello?name=a', { headers: { host: 'evil.com' } })).status, 400);
  assert.ok(events.some((e) => e.type === 'invalid_host'));
});

test('open redirect 차단', async () => {
  const good = await t.request('GET', '/go?next=' + encodeURIComponent('/dashboard'));
  assert.equal(good.status, 303);
  assert.equal(good.headers.location, '/dashboard');
  for (const evil of ['//evil.com', 'https://evil.com', '/\\evil.com', 'javascript:alert(1)']) {
    assert.equal((await t.request('GET', '/go?next=' + encodeURIComponent(evil))).status, 400, evil);
  }
});

test('에러: 운영 모드에서 내부 정보 숨김, HttpError 는 노출', async () => {
  const r = await t.request('GET', '/boom');
  assert.equal(r.status, 500);
  assert.ok(!r.text.includes('hunter2'));
  assert.ok(r.json.requestId);
  const tea = await t.request('GET', '/teapot');
  assert.equal(tea.status, 418);
  assert.equal(tea.json.error, 'short and stout');
});

test('메서드: 405 + Allow, TRACE 거부, HEAD 지원', async () => {
  const r = await t.request('DELETE', '/hello');
  assert.equal(r.status, 405);
  assert.match(r.headers.allow, /GET/);
  assert.equal((await t.request('TRACE', '/hello')).status, 501);
  assert.equal((await t.request('HEAD', '/hello?name=a')).status, 200);
});

test('라우트별 rate limit', async () => {
  assert.equal((await t.request('GET', '/limited')).status, 200);
  assert.equal((await t.request('GET', '/limited')).status, 200);
  const r = await t.request('GET', '/limited');
  assert.equal(r.status, 429);
  assert.ok(Number(r.headers['retry-after']) > 0);
});

test('설정 실수는 시작 시점에 실패한다 (fail closed)', () => {
  const base = { secret: SECRET, allowedHosts: [HOST], logger: silent, env: 'production' };
  assert.throws(() => createApp({ ...base, secret: 'short' }), /at least 32/);
  assert.throws(() => createApp({ ...base, secret: undefined }), /required/);
  assert.throws(() => createApp({ ...base, allowedHosts: undefined }), /allowedHosts/);
  assert.throws(() => createApp({ ...base, csrfProtection: false }), /unknown app option/);
  const app = createApp(base);
  assert.throws(() => app.get('/x', () => 1), /private by default/);
  assert.throws(() => app.get('/x', { publc: true }, () => 1), /unknown route option/);
  assert.throws(() => app.get('/x', { public: true, body: s.string() }, () => 1), /body schema/);
  assert.throws(() => app.post('/x', { public: true, csrf: 'off' }, () => 1), /csrf/);
});

test('서명 쿠키: 변조 감지', async () => {
  const t2 = await start((app) => {
    app.get('/set', { public: true }, (ctx) => { ctx.cookies.set('sid', 'user42', { signed: true }); return { ok: true }; });
    app.get('/get', { public: true }, (ctx) => ({ sid: ctx.cookies.getSigned('sid') ?? null }));
  });
  try {
    const set = await t2.request('GET', '/set');
    const cookie = cookieHeader(set);
    assert.equal((await t2.request('GET', '/get', { headers: { cookie } })).json.sid, 'user42');
    const tampered = cookie.replace('user42', 'user1');
    assert.equal((await t2.request('GET', '/get', { headers: { cookie: tampered } })).json.sid, null);
  } finally {
    await t2.close();
  }
});
