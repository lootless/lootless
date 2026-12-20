// Secrets (src/secrets.js): responses that contain one of the app's secrets are not sent, and logs have them redacted.
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
import { secretScanner, redactingLogger } from '../src/secrets.js';
import { s, html } from '../src/index.js';
import { start } from './helpers.js';

const KEY = 'sk_live_51HxYzAbCdEfGhIjKlMnOp';

describe('[secrets] scanner', () => {
  const scanner = secretScanner({ secrets: [{ name: 'api key', value: KEY }], fromEnv: false });
  const found = (text) => scanner.find(text)?.name ?? null;

  test('finds a secret raw, URL- and JSON-escaped, hex, and base64 at any byte offset inside a larger blob', () => {
    assert.equal(found(`config: ${KEY}`), 'api key');
    assert.equal(found(JSON.stringify({ k: KEY })), 'api key');
    assert.equal(found(Buffer.from(KEY).toString('hex')), 'api key');
    for (const prefix of ['', 'a', 'ab', 'abc']) {
      assert.equal(found(Buffer.from(`${prefix}{"STRIPE":"${KEY}","x":1}`).toString('base64')), 'api key', `offset ${prefix.length}`);
      assert.equal(found(Buffer.from(`${prefix}${KEY}!`).toString('base64url')), 'api key', `base64url offset ${prefix.length}`);
    }
    assert.equal(found('nothing to see here, just a long and ordinary response'), null);
  });

  test('a secret with characters that need escaping is found in JSON, URLs, and as ctx.json and html escape it', async () => {
    const { safeJsonStringify, escapeHtml } = await import('../src/html.js');
    const value = 'p@ss"word/with?<chars>&more';
    const odd = secretScanner({ secrets: [{ name: 'odd', value }], fromEnv: false });
    for (const text of [JSON.stringify({ v: value }), `https://x.test/?q=${encodeURIComponent(value)}`, safeJsonStringify({ v: value }), `<p>${escapeHtml(value)}</p>`]) assert.equal(odd.find(text)?.name, 'odd', text);
  });

  test('environment: secret-looking names and URL passwords are reported, never blocked; public names and paths are not', () => {
    const env = {
      DATABASE_URL: 'postgres://app:s3cretPassw0rd@db.internal:5432/app',
      REDIS_URL: 'redis://:r3disPassw0rd1@cache:6379',
      STRIPE_API_KEY: KEY,
      PGPASSWORD: 'pg-password-0123456789',
      STRIPE_PUBLISHABLE_KEY: 'pk_live_0123456789abcdefghij',
      RECAPTCHA_SITE_KEY: '6LcABCDEFGHIJKLMNOPQRSTUV',
      SHORT_TOKEN: 'abc123',
      LOCAL_DB: 'postgres://postgres:postgres@localhost/app',
      PWD: '/home/app/very/long/working/directory',
      SSH_AUTH_SOCK: '/tmp/ssh-XXXXXXXXXX/agent.12345',
    };
    const fromEnv = secretScanner({ env });
    assert.deepEqual(fromEnv.names.sort(), ['env DATABASE_URL (password)', 'env PGPASSWORD', 'env REDIS_URL (password)', 'env STRIPE_API_KEY'].sort());
    assert.deepEqual(fromEnv.find('error: password authentication failed for s3cretPassw0rd'), { name: 'env DATABASE_URL (password)', blockable: false });
    assert.equal(fromEnv.find('<script src="https://js.stripe.com" data-key="pk_live_0123456789abcdefghij">'), null);
    assert.equal(fromEnv.find('a page about postgres and the postgres database'), null, 'a short URL password is not a secret to look for');
  });

  test('redaction replaces every form; the logger wrapper keeps classes, causes, child loggers, and level', () => {
    assert.equal(scanner.redact(`a ${KEY} b ${KEY}`), 'a [redacted] b [redacted]');
    const lines = [];
    class DbError extends Error {}
    const base = { level: 'info', error: (...a) => lines.push(a), warn: (...a) => lines.push(a), child() { return { info: (...a) => lines.push(a) }; } };
    const log = redactingLogger(base, scanner);
    log.error('failed', Object.assign(new DbError(`token ${KEY} rejected`), { detail: `key=${KEY}`, cause: new Error(`inner ${KEY}`) }));
    const [, err] = lines[0];
    assert.ok(err instanceof DbError);
    assert.equal(err.message, 'token [redacted] rejected');
    assert.equal(err.detail, 'key=[redacted]');
    assert.equal(err.cause.message, 'inner [redacted]');
    assert.doesNotMatch(err.stack, new RegExp(KEY));
    log.child({ module: 'x' }).info(`child ${KEY}`);
    assert.equal(lines[1][0], 'child [redacted]');
    log.level = 'debug';
    assert.equal(base.level, 'debug');
  });

  test('objects and arrays passed to the logger are redacted too: nested, circular, bounded; class instances kept', () => {
    const lines = [];
    const log = redactingLogger({ info: (...a) => lines.push(a) }, scanner);
    const circular = { name: 'cfg', db: { url: `postgres://app:${KEY}@db/app` }, list: [`k=${KEY}`, 1, null], when: new Date(0) };
    circular.self = circular;
    log.info({ msg: 'config', config: circular });
    const [obj] = lines[0];
    assert.equal(obj.config.db.url, 'postgres://app:[redacted]@db/app');
    assert.deepEqual(obj.config.list, ['k=[redacted]', 1, null]);
    assert.equal(obj.config.self, obj.config, 'circular reference kept');
    assert.ok(obj.config.when instanceof Date);
    assert.equal(circular.db.url.includes(KEY), true, 'the caller\'s object is not changed');
    // deeper than 6 levels, or past 10,000 values: not inspected, not passed through
    let deep = { s: KEY };
    for (let i = 0; i < 10; i++) deep = { deep };
    log.info(deep);
    assert.doesNotMatch(JSON.stringify(lines[1][0]), new RegExp(KEY));
    log.info(Array.from({ length: 20_000 }, () => KEY));
    assert.doesNotMatch(JSON.stringify(lines[2][0]), new RegExp(KEY));
  });

  test('audit (0.10.0): nested errors, __proto__ keys, URLs and maps, and a bounded cost', () => {
    const lines = [];
    const log = redactingLogger({ info: (...a) => lines.push(a) }, scanner);
    const leaks = (v) => new RegExp(KEY).test(require('node:util').inspect(v, { depth: 20 }));
    const err = new Error(`connect failed ${KEY}`);
    log.info({ job: { a: { b: { c: { d: { err } } } } } });
    log.info([[[[[[err]]]]]]);
    assert.equal(leaks(lines[0][0]) || leaks(lines[1][0]), false, 'an error deep inside is redacted or not inspected, never as it was');
    log.info(JSON.parse('{"__proto__":{"level":"fatal","msg":"forged"},"user":"bob"}'));
    const forged = lines[2][0];
    assert.deepEqual(Object.keys(forged).sort(), ['__proto__', 'user']);
    assert.equal(forged.level, undefined);
    log.info({ db: new URL(`postgres://app:${KEY}@db/app`), m: new Map([['k', KEY]]), s: new Set([KEY]), boxed: new String(KEY) });
    assert.equal(leaks(lines[3][0]), false);
    assert.match(lines[3][0].db, /postgres:\/\/app:\[redacted\]@db\/app/);
    const wide = {};
    for (let i = 0; i < 1_000_000; i++) wide[`k${i}`] = 1;
    const sparse = [];
    sparse.length = 2 ** 32 - 1;
    // the log calls only, not building the objects: the walk stops at the budget (it took seconds)
    const start = performance.now();
    log.info(wide);
    log.info(sparse);
    assert.ok(performance.now() - start < 1500, `${Math.round(performance.now() - start)}ms`);
    assert.equal(lines[4][0]['[not inspected]'], '990000 more');
  });
});

describe('[secrets] in an app', () => {
  const SPECIAL = 'Abc&def<ghi>"jk\'lmnop';
  const routes = (app) => {
    app.get('/leak', { public: true }, () => ({ config: { apiKey: KEY } }));
    app.get('/leak-b64', { public: true }, () => ({ blob: Buffer.from(`x{"k":"${KEY}"}`).toString('base64') }));
    app.get('/special-json', { public: true }, () => ({ v: SPECIAL }));
    app.get('/special-html', { public: true }, () => html`<p>${SPECIAL}</p>`);
    app.get('/header', { public: true }, (ctx) => {
      ctx.header('X-Debug', KEY);
      return { ok: true };
    });
    app.get('/redirect', { public: true }, (ctx) => ctx.redirect(`/next?k=${KEY}`));
    app.get('/env', { public: true }, () => ({ v: process.env.LOOTLESS_TEST_DB_TOKEN }));
    app.get('/echo', { public: true, query: { q: s.string({ max: 200 }) } }, (ctx) => ({ q: ctx.query.q }));
    app.get('/ok', { public: true }, (ctx) => {
      ctx.cookies.set('a', '1');
      return { ok: true };
    });
    app.get('/throws', { public: true }, () => {
      throw Object.assign(new Error(`upstream rejected ${KEY}`), { cause: new Error(`inner ${KEY}`) });
    });
  };
  process.env.LOOTLESS_TEST_DB_TOKEN = 'env-token-0123456789abcdef';

  async function app(options) {
    const events = [];
    const logs = [];
    const t = await start(routes, {
      rateLimit: false,
      egress: false,
      lockdown: false,
      onSecurityEvent: (e) => events.push(e),
      logger: { info() {}, warn: (...a) => logs.push(a), error: (...a) => logs.push(a) },
      ...options,
    });
    return { t, events, logs };
  }

  test('by default leaks are reported, not blocked; logs are redacted with causes and classes kept', async () => {
    const { t, events, logs } = await app({ secrets: { values: [KEY] } });
    try {
      assert.equal((await t.request('GET', '/leak')).status, 200);
      assert.deepEqual(events.filter((e) => e.type === 'secret_leak').map((e) => e.secret), ['secrets.values[0]']);
      assert.equal((await t.request('GET', '/throws')).status, 500);
      const [, err] = logs.find((l) => String(l[0]).includes('unhandled error'));
      assert.equal(err.message, 'upstream rejected [redacted]');
      assert.equal(err.cause.message, 'inner [redacted]');
      assert.ok(err instanceof Error);
    } finally {
      await t.close();
    }
  });

  test('block: true stops unguessable secrets in bodies (as ctx.json and html escape them), headers, and redirects', async () => {
    const { t, events } = await app({ secrets: { values: [KEY, SPECIAL], block: true } });
    try {
      for (const p of ['/leak', '/leak-b64', '/special-json', '/special-html']) {
        const r = await t.request('GET', p);
        assert.equal(r.status, 500, p);
        assert.doesNotMatch(r.text, /sk_live|Abc/, p);
      }
      const h = await t.request('GET', '/header');
      assert.equal(h.status, 500);
      assert.equal(h.headers['x-debug'], undefined);
      const red = await t.request('GET', '/redirect');
      assert.equal(red.status, 500);
      assert.equal(red.headers.location, undefined);
      const ok = await t.request('GET', '/ok');
      assert.equal(ok.status, 200);
      assert.ok(ok.headers['set-cookie']);
      // the event never carries the value, not even inside the URL
      assert.ok(events.every((e) => !JSON.stringify(e).includes(KEY)));
    } finally {
      await t.close();
    }
  });

  test('environment values are never blocked: a page that echoes input cannot become an oracle for them', async () => {
    const { t, events } = await app({ secrets: { block: true } });
    try {
      assert.equal((await t.request('GET', '/env')).status, 200);
      assert.equal((await t.request('GET', `/echo?q=${process.env.LOOTLESS_TEST_DB_TOKEN}`)).status, 200);
      assert.ok(events.some((e) => e.type === 'secret_leak' && e.secret === 'env LOOTLESS_TEST_DB_TOKEN'));
      assert.ok(events.every((e) => !String(e.url).includes(process.env.LOOTLESS_TEST_DB_TOKEN)), 'the echoed value is redacted from the event URL');
      // the app's own key is unguessable: blocked when block is on (helpers use 'x' * 48)
      assert.equal((await t.request('GET', `/echo?q=${'x'.repeat(48)}`)).status, 500);
    } finally {
      await t.close();
    }
  });

  test('an app in a server of its own (createServer(app.handle)) checks too', async () => {
    const http = await import('node:http');
    const { createApp } = await import('../src/index.js');
    const events = [];
    const a = createApp({ env: 'production', secret: 'x'.repeat(48), allowedHosts: ['a.test'], secrets: { values: [KEY] }, hostChecks: false, onSecurityEvent: (e) => events.push(e), logger: { info() {}, warn() {}, error() {} } });
    a.get('/leak', { public: true }, () => ({ k: KEY }));
    const server = http.createServer(a.handle).listen(0);
    await new Promise((r) => server.once('listening', r));
    await new Promise((r) => http.get({ port: server.address().port, path: '/leak', headers: { host: 'a.test' } }, (res) => { res.resume(); res.on('end', r); }));
    server.close();
    assert.ok(events.some((e) => e.type === 'secret_leak'));
  });

  test('test and secrets: false do nothing; options are validated', async () => {
    for (const opts of [{ env: 'test', secrets: { values: [KEY], block: true } }, { secrets: false }]) {
      const { t, events } = await app(opts);
      try {
        assert.equal((await t.request('GET', '/leak')).status, 200);
        assert.equal(events.filter((e) => e.type === 'secret_leak').length, 0);
      } finally {
        await t.close();
      }
    }
    const { createApp } = await import('../src/index.js');
    const base = { env: 'production', secret: 'x'.repeat(48), allowedHosts: ['a.test'] };
    assert.throws(() => createApp({ ...base, secrets: 'yes' }), /secrets must be/);
    assert.throws(() => createApp({ ...base, secrets: { values: [1] } }), /values/);
    assert.throws(() => createApp({ ...base, secrets: { block: 'yes' } }), /block/);
    assert.throws(() => createApp({ ...base, secrets: { extra: true } }), /unknown/i);
  });
});

// Regressions from an internal audit (2026-12-19) of the 0.8.0 candidate.
test('[secrets] a frozen logger works (listen threw), and strings in plain objects inside errors are redacted', async () => {
  const lines = [];
  const logger = Object.freeze({ info() {}, warn: (...a) => lines.push(a), error: (...a) => lines.push(a) });
  const t = await start((app) => {
    app.get('/fail', { public: true }, () => {
      throw Object.assign(new Error('request failed'), { config: { headers: { Authorization: `Bearer ${KEY}` } } });
    });
  }, { rateLimit: false, egress: false, lockdown: false, secrets: { values: [KEY] }, logger });
  try {
    assert.equal((await t.request('GET', '/fail')).status, 500);
    const [, err] = lines.find((l) => String(l[0]).includes('unhandled error'));
    assert.equal(err.config.headers.Authorization, 'Bearer [redacted]');
  } finally {
    await t.close();
  }
});
