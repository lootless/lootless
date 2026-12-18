// Compatibility options for existing apps: tracking query parameters, CSP migration, shared subdomain cookies.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp, html, s } from '../src/index.js';
import { start, cookieHeader, SECRET, HOST, silent } from './helpers.js';

test('undeclared query keys (utm_*, fbclid) are dropped; duplicates of declared keys are still rejected', async () => {
  const t = await start((app) => {
    app.get('/hello', { public: true, query: { name: s.string({ max: 20 }) } }, (ctx) => ({ query: ctx.query }));
  });
  try {
    const ok = await t.request('GET', '/hello?name=kim&utm_source=news&fbclid=abc&gclid=x');
    assert.equal(ok.status, 200);
    assert.deepEqual(ok.json.query, { name: 'kim' });
    assert.equal((await t.request('GET', '/hello?name=a&name=b')).status, 400);
    // an explicit strict schema still rejects unknown keys
  } finally {
    await t.close();
  }
  const t2 = await start((app) => {
    app.get('/strict', { public: true, query: s.object({ q: s.string() }, { unknown: 'reject' }) }, (ctx) => ({ q: ctx.query.q }));
  });
  try {
    assert.equal((await t2.request('GET', '/strict?q=1&utm_source=x')).status, 400);
  } finally {
    await t2.close();
  }
});

test('cspMode report-only sends the report-only header (migration) and is validated', async () => {
  const warnings = [];
  const t = await start((app) => app.get('/', { public: true }, () => html`<p>x</p>`), {
    cspMode: 'report-only',
    csp: { 'report-uri': '/csp-report' },
    logger: { warn: (m) => warnings.push(m), error() {} },
  });
  try {
    const r = await t.request('GET', '/');
    assert.equal(r.headers['content-security-policy'], undefined);
    assert.match(r.headers['content-security-policy-report-only'], /script-src 'nonce-[^']+' 'strict-dynamic'.*report-uri \/csp-report/);
    assert.ok(warnings.some((w) => /report-only/.test(w)));
  } finally {
    await t.close();
  }
  assert.throws(() => createApp({ secret: SECRET, allowedHosts: [HOST], logger: silent, cspMode: 'off' }), /cspMode must be/);
});

test('cookieDomain shares cookies across subdomains with the __Secure- prefix, and must cover every allowed host', async () => {
  const base = { secret: SECRET, logger: silent, env: 'production' };
  assert.throws(() => createApp({ ...base, allowedHosts: ['app.example.com'], cookieDomain: '.example.com' }), /bare domain/);
  assert.throws(() => createApp({ ...base, allowedHosts: ['app.example.com', 'evil.test'], cookieDomain: 'example.com' }), /does not cover allowed host "evil.test"/);

  const t = await start(
    (app) => {
      app.get('/set', { public: true }, (ctx) => {
        ctx.cookies.set('sid', 'v1', { signed: true });
        return { ok: true };
      });
      app.get('/get', { public: true }, (ctx) => ({ sid: ctx.cookies.getSigned('sid') ?? null }));
    },
    { allowedHosts: ['app.test', 'api.app.test'], cookieDomain: 'app.test' },
  );
  try {
    const set = await t.request('GET', '/set');
    const c = set.headers['set-cookie'][0];
    assert.match(c, /^__Secure-sid=/);
    assert.match(c, /Domain=app\.test/);
    assert.match(c, /Secure/);
    assert.equal((await t.request('GET', '/get', { headers: { cookie: cookieHeader(set) } })).json.sid, 'v1');
  } finally {
    await t.close();
  }
});
