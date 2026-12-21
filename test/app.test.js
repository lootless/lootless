import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createApp, html, s, HttpError } from '../src/index.js';
import { start, cookieHeader, SECRET, HOST, silent } from './helpers.js';
// Loaded up front: helpers' apps run in production, and listen() locks the process down (no new child_process
// loads afterwards), as it would in a real app.
import '../src/isolation/index.js';
import '../src/cluster.js';
import './attack-suite.js';

const staticDir = mkdtempSync(path.join(tmpdir(), 'lootless-'));
writeFileSync(path.join(staticDir, 'hello.txt'), 'hi');
writeFileSync(path.join(staticDir, '.env'), 'SECRET=1');
let symlinked = false;
try {
  symlinkSync(path.join(staticDir, '.env'), path.join(staticDir, 'alias.txt'));
  symlinked = true;
} catch {
  /* creating symlinks needs a privilege on Windows */
}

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

test('security headers on every response + a different CSP nonce per request', async () => {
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

test('XSS: query values are escaped', async () => {
  const r = await t.request('GET', '/hello?name=' + encodeURIComponent('<script>alert(1)</script>'));
  assert.equal(r.text, '<h1>Hi &lt;script&gt;alert(1)&lt;/script&gt;</h1>');
});

test('XSS: handler returning/sending a raw string yields 500 (content not exposed)', async () => {
  for (const p of ['/raw', '/raw-html']) {
    const r = await t.request('GET', p);
    assert.equal(r.status, 500);
    assert.ok(!r.text.includes('<b>'));
  }
});

test('auth: private by default, authorization rules', async () => {
  assert.equal((await t.request('GET', '/me')).status, 401);
  assert.equal((await t.request('GET', '/me', { headers: { authorization: 'Bearer user' } })).json.user.id, 1);
  assert.equal((await t.request('GET', '/admin', { headers: { authorization: 'Bearer user' } })).status, 403);
  assert.equal((await t.request('GET', '/admin', { headers: { authorization: 'Bearer admin' } })).status, 200);
});

test('CSRF: 403 without token, passes with cookie+header token', async () => {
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

  // passed as a form field
  const form = await t.request('POST', '/posts', {
    headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
    body: `title=hi&_csrf=${encodeURIComponent(issued.json.token)}`,
  });
  assert.equal(form.status, 200);

  // forged token (attacker crafts both cookie and header: fails without a signature)
  const forged = await t.request('POST', '/posts', { headers: { cookie: '__Host-csrf=abc.def', 'x-csrf-token': 'abc.def' }, body: { title: 'x' } });
  assert.equal(forged.status, 403);

  // cross-site requests (Fetch Metadata / Origin)
  const cross = await t.request('POST', '/posts', { headers: { cookie, 'x-csrf-token': issued.json.token, 'sec-fetch-site': 'cross-site' }, body: { title: 'x' } });
  assert.equal(cross.status, 403);
  const origin = await t.request('POST', '/posts', { headers: { cookie, 'x-csrf-token': issued.json.token, origin: 'https://evil.com' }, body: { title: 'x' } });
  assert.equal(origin.status, 403);
  assert.ok(events.some((e) => e.type === 'csrf_rejected'));
});

test('input validation: undefined fields / excess length / duplicate parameters', async () => {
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

test('body: size limit, unsupported type, malformed JSON', async () => {
  assert.equal((await t.request('POST', '/webhook', { body: { data: 'x'.repeat(100) } })).status, 413);
  assert.equal((await t.request('POST', '/webhook', { headers: { 'content-type': 'text/xml' }, body: '<a/>' })).status, 415);
  assert.equal((await t.request('POST', '/webhook', { body: '{bad' })).status, 400);
});

test('prototype pollution: __proto__ keys are removed during parsing', async () => {
  const r = await t.request('POST', '/merge', { body: '{"a":{"b":1},"__proto__":{"polluted":true}}' });
  assert.equal(r.status, 200);
  assert.equal(r.json.polluted, false);
  assert.equal({}.polluted, undefined);
});

test('path traversal blocked', async () => {
  for (const p of ['/static/../package.json', '/static/%2e%2e/x', '/static/..%2fx', '/static/a%5cb', '/items/a%00b', '//evil', '/static//hello.txt']) {
    const r = await t.request('GET', p);
    assert.ok([400, 404].includes(r.status), `${p} -> ${r.status}`);
  }
  assert.equal((await t.request('GET', '/static/.env')).status, 404);
  // Found by an internal audit (2026-12-18): hidden files reached through an alias. Windows 8.3 short names (ENV~1) and
  // symlinks resolve to .env inside the root; the resolved path is now checked too.
  for (const p of ['/static/ENV~1', '/static/hello.txt.', '/static/hello.txt%20']) {
    const r = await t.request('GET', p);
    if (process.platform === 'win32') assert.equal(r.status, 404, p);
    assert.ok(!r.text.includes('SECRET'), p);
  }
  if (symlinked) assert.equal((await t.request('GET', '/static/alias.txt')).status, 404);
  const ok = await t.request('GET', '/static/hello.txt');
  assert.equal(ok.status, 200);
  assert.equal(ok.text, 'hi');
});

test('Host header validation (DNS rebinding / host header injection)', async () => {
  assert.equal((await t.request('GET', '/hello?name=a', { headers: { host: 'evil.com' } })).status, 400);
  assert.ok(events.some((e) => e.type === 'invalid_host'));
});

test('open redirect blocked', async () => {
  const good = await t.request('GET', '/go?next=' + encodeURIComponent('/dashboard'));
  assert.equal(good.status, 303);
  assert.equal(good.headers.location, '/dashboard');
  for (const evil of ['//evil.com', 'https://evil.com', '/\\evil.com', 'javascript:alert(1)']) {
    assert.equal((await t.request('GET', '/go?next=' + encodeURIComponent(evil))).status, 400, evil);
  }
});

test('errors: internals hidden in production mode, HttpError exposed', async () => {
  const r = await t.request('GET', '/boom');
  assert.equal(r.status, 500);
  assert.ok(!r.text.includes('hunter2'));
  assert.ok(r.json.requestId);
  const tea = await t.request('GET', '/teapot');
  assert.equal(tea.status, 418);
  assert.equal(tea.json.error, 'short and stout');
});

test('methods: 405 + Allow, TRACE rejected, HEAD supported', async () => {
  const r = await t.request('DELETE', '/hello');
  assert.equal(r.status, 405);
  assert.match(r.headers.allow, /GET/);
  assert.equal((await t.request('TRACE', '/hello')).status, 501);
  assert.equal((await t.request('HEAD', '/hello?name=a')).status, 200);
});

test('per-route rate limit', async () => {
  assert.equal((await t.request('GET', '/limited')).status, 200);
  assert.equal((await t.request('GET', '/limited')).status, 200);
  const r = await t.request('GET', '/limited');
  assert.equal(r.status, 429);
  assert.ok(Number(r.headers['retry-after']) > 0);
});

test('configuration mistakes fail at startup (fail closed)', () => {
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

test('signed cookies: tampering detected', async () => {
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

test('rate limits group IPv6 clients by /64 (internal audit, 2026-12-18)', async () => {
  const { RateLimiter, rateKey } = await import('../src/ratelimit.js');
  assert.equal(rateKey('2001:db8:1:2:aaaa::1'), rateKey('2001:db8:1:2:ffff:ffff:ffff:ffff'));
  assert.notEqual(rateKey('2001:db8:1:2::1'), rateKey('2001:db8:1:3::1'));
  assert.equal(rateKey('::ffff:10.0.0.1'), '10.0.0.1');
  // independent audit of PR #51: a dotted IPv4 tail is two groups, and a mapped address is its IPv4 client in any spelling
  assert.equal(rateKey('1::2:3:4:5:6.7.8.9'), rateKey('1:0:2:3:4:5:6.7.8.9'));
  assert.equal(rateKey('a::b:c:d:e:1.2.3.4'), rateKey('a:0:b:c:d:e:1.2.3.4'));
  for (const spelling of ['::ffff:a00:1', '::FFFF:0a00:0001', '0:0:0:0:0:ffff:10.0.0.1', '::0:ffff:a00:1', '::ffff:10.0.0.1%1']) assert.equal(rateKey(spelling), '10.0.0.1', spelling);
  const limiter = new RateLimiter({ max: 3 });
  const results = [];
  for (let i = 0; i < 5; i++) results.push(limiter.hit(`2001:db8:1:2::${(i + 1).toString(16)}`).ok);
  assert.deepEqual(results, [true, true, true, false, false]);
});

test('ctx.authenticate() finds the user on a public route, or returns null', async () => {
  const t = await start((app) => {
    app.get('/', { public: true }, async (ctx) => ({ before: ctx.user, user: await ctx.authenticate(), again: await ctx.authenticate() }));
  }, { authenticate: (ctx) => (ctx.req.headers['x-user'] === 'alice' ? { id: 1, name: 'alice' } : null) });
  try {
    assert.deepEqual((await t.request('GET', '/', { headers: { 'x-user': 'alice' } })).json, { before: null, user: { id: 1, name: 'alice' }, again: { id: 1, name: 'alice' } });
    assert.deepEqual((await t.request('GET', '/')).json, { before: null, user: null, again: null });
  } finally {
    await t.close();
  }
});

// Found while writing the type declarations (2026-12-19).
test('configuration typos and fail-open environments are refused', async () => {
  const { createIsolation } = await import('../src/isolation/index.js');
  const { createVault, generateVaultKey, memoryKeyStore } = await import('../src/vault.js');
  const { createShield } = await import('../src/shield.js');
  const { serveCluster } = await import('../src/cluster.js');
  const { startSandboxHost } = await import('../src/isolation/remote.js');
  assert.throws(() => createIsolation({ env: 'test', capabilty: {} }), /unknown option "createIsolation.capabilty"/);
  assert.throws(() => createIsolation({ env: 'test', capability: { ttl: 5 } }), /unknown option "capability.ttl"/);
  assert.throws(() => createIsolation({ env: 'test', capability: { clockSkewMs: 86_400_000 } }), /clockSkewMs must be/);
  assert.throws(() => createIsolation({ env: 'test', capability: { ttlMs: 1e12 } }), /ttlMs must be at most/);
  assert.throws(() => createIsolation({ env: 'test', capability: { maxUses: 1e9 } }), /maxUses must be at most/);
  // pools constructed directly get the production safeguards unless told otherwise (found by an internal audit)
  const { SandboxPool, CellPool } = await import('../src/isolation/index.js');
  const deps = { issue: () => '', broker: createIsolation({ env: 'test' }).broker, onEvent: () => {} };
  const { HANDLERS: H } = await import('./attack-suite.js');
  assert.throws(() => new SandboxPool({ module: H, size: 0 }, deps), /not a security boundary in production/);
  assert.throws(() => new CellPool({ module: H }, deps), /not a security boundary in production/);
  assert.throws(() => serveCluster(() => {}, { worker: 2 }), /unknown option "cluster.worker"/);
  assert.throws(() => startSandboxHost({ socketPath: 'x', appDir: '.', launchr: false }), /unknown sandbox host option "launchr"/);
  assert.throws(() => createShield({ upstream: 'http://127.0.0.1:1', csp: "default-src 'self'" }), /use shield.headers.csp/);
  // only development and test relax production safeguards: "staging" is production
  const local = { keys: [{ id: 'k1', key: generateVaultKey() }], fields: {}, store: memoryKeyStore() };
  assert.throws(() => createVault({ ...local, env: 'staging' }), /keys in the app process/);
  const { HANDLERS } = await import('./attack-suite.js');
  const iso = createIsolation({ env: 'staging' });
  try {
    assert.throws(() => iso.cells({ module: HANDLERS }), /not a security boundary in production/);
  } finally {
    await iso.close();
  }
});

test('authenticate() returning 0 or an empty string is no user', async () => {
  for (const value of [0, '']) {
    const t = await start((app) => app.get('/me', (ctx) => ({ user: ctx.user })), { authenticate: () => value });
    try {
      assert.equal((await t.request('GET', '/me')).status, 401);
    } finally {
      await t.close();
    }
  }
});
