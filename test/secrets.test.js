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
    // in CPU time: other tests running at once make the clock run on
    const start = process.cpuUsage();
    log.info(wide);
    log.info(sparse);
    const { user, system } = process.cpuUsage(start);
    assert.ok((user + system) / 1000 < 1500, `${Math.round((user + system) / 1000)}ms`);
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

// Streamed responses: what a handler writes to ctx.res itself (write, end, a piped stream) is checked as it goes,
// with bounded memory. Static files are not, by design.
describe('[secrets] streamed responses', () => {
  const http = require('node:http');
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { Readable } = require('node:stream');
  const B64 = Buffer.from(`{"key":"${KEY}"}`).toString('base64');
  const pause = () => new Promise((r) => setTimeout(r, 30));
  /** Every byte the client received, and whether the response ended or the connection was cut. */
  const fetchRaw = (port, p) => new Promise((resolve, reject) => {
    const req = http.get({ host: '127.0.0.1', port, path: p, headers: { host: 'app.test' }, agent: false }, (res) => {
      const chunks = [];
      let done = false;
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => { done = true; });
      res.on('close', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8'), complete: done && res.complete }));
      res.on('error', () => {});
    });
    // cut before the head left the server: nothing arrived at all
    req.on('error', (e) => (e.code === 'ECONNRESET' ? resolve({ status: null, headers: {}, text: '', complete: false }) : reject(e)));
  });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lootless-stream-'));
  fs.writeFileSync(path.join(dir, 'config.txt'), `key=${KEY}`);
  const routes = (app) => {
    // the base64 of a JSON blob holding the key, split across writes at awkward places
    app.get('/split', { public: true }, async (ctx) => {
      ctx.res.setHeader('Content-Type', 'text/plain');
      ctx.res.write('start ');
      await pause();
      for (let i = 0; i < B64.length; i += 5) {
        ctx.res.write(B64.slice(i, i + 5));
        await pause();
      }
      ctx.res.end(' done');
    });
    // the same, written in one turn of the event loop
    app.get('/burst', { public: true }, (ctx) => {
      ctx.res.setHeader('Content-Type', 'text/plain');
      ctx.res.write('start ');
      for (let i = 0; i < B64.length; i += 5) ctx.res.write(B64.slice(i, i + 5));
      ctx.res.end(' done');
    });
    app.get('/piped', { public: true }, (ctx) => {
      ctx.res.writeHead(200, { 'Content-Type': 'text/plain' });
      Readable.from(['line 1\n', `key: ${KEY.slice(0, 10)}`, `${KEY.slice(10)}\n`, 'line 3\n']).pipe(ctx.res);
      return new Promise((r) => ctx.res.on('close', r));
    });
    app.get('/header', { public: true }, (ctx) => {
      ctx.res.writeHead(200, { 'X-Debug': `token=${KEY}`, 'Content-Type': 'text/plain' });
      ctx.res.end('ok');
    });
    app.get('/whole', { public: true }, (ctx) => {
      ctx.res.end(`config: ${KEY}`);
    });
    app.get('/events', { public: true }, async (ctx) => {
      ctx.res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      for (const n of ['one', 'two', 'three']) {
        ctx.res.write(`data: ${n}\n\n`);
        await pause();
      }
      ctx.res.end();
    });
    app.static('/files', dir);
  };
  async function app(options) {
    const events = [];
    const t = await start(routes, { rateLimit: false, egress: false, lockdown: false, onSecurityEvent: (e) => events.push(e), ...options });
    return { t, events, leaks: () => events.filter((e) => e.type === 'secret_leak').map((e) => e.secret) };
  }

  test('reported, not blocked, by default: the body arrives whole, and the leak is reported once', async () => {
    const { t, leaks } = await app({ secrets: { values: [KEY] } });
    try {
      const r = await fetchRaw(t.port, '/split');
      assert.equal(r.status, 200);
      assert.ok(r.complete);
      assert.equal(r.text, `start ${B64} done`, 'bytes held back while they looked like a secret are sent after');
      assert.deepEqual(leaks(), ['secrets.values[0]']);
      const p = await fetchRaw(t.port, '/piped');
      assert.equal(p.text, `line 1\nkey: ${KEY}\nline 3\n`);
      assert.equal(leaks().length, 2);
    } finally {
      await t.close();
    }
  });

  test('block: true closes the connection before a secret written after the headers, split however it was written', async () => {
    const { t, leaks } = await app({ secrets: { values: [KEY], block: true } });
    const decoded = (r) => Buffer.from(r.text.slice('start '.length), 'base64').toString('latin1');
    try {
      for (const p of ['/split', '/burst', '/piped']) {
        const r = await fetchRaw(t.port, p);
        assert.ok(r.status === 200 || r.status === null, `${p}: ${r.status}`);
        assert.equal(r.complete, false, `${p}: the response is cut, not ended as if whole`);
        assert.ok(!r.text.includes(KEY) && !decoded(r).includes(KEY), `${p}: never the whole form`);
        // written in one turn: none of it goes out; across turns, what went out before the last piece cannot be recalled
        if (p !== '/split') assert.ok(!r.text.includes(KEY.slice(0, 3)) && !decoded(r).includes(KEY.slice(0, 3)), `${p}: ${r.text}`);
      }
      assert.deepEqual(leaks(), ['secrets.values[0]', 'secrets.values[0]', 'secrets.values[0]']);
    } finally {
      await t.close();
    }
  });

  test('block: true before the headers are sent: a bare 500, without the header or body that carried it', async () => {
    const { t, leaks } = await app({ secrets: { values: [KEY], block: true } });
    try {
      for (const p of ['/header', '/whole']) {
        const r = await fetchRaw(t.port, p);
        assert.equal(r.status, 500, p);
        assert.equal(r.text, '{"error":"Internal Server Error"}');
        assert.equal(r.headers['x-debug'], undefined);
        assert.ok(r.complete);
      }
      assert.equal(leaks().length, 2);
    } finally {
      await t.close();
    }
  });

  test('events reach the client as they are written, and static files are not checked', async () => {
    const { t, leaks } = await app({ secrets: { values: [KEY], block: true } });
    try {
      const got = [];
      await new Promise((resolve, reject) => {
        http.get({ host: '127.0.0.1', port: t.port, path: '/events', headers: { host: 'app.test' }, agent: false }, (res) => {
          res.on('data', (c) => got.push(c.toString()));
          res.on('end', resolve);
        }).on('error', reject);
      });
      assert.deepEqual(got, ['data: one\n\n', 'data: two\n\n', 'data: three\n\n'], 'each event arrived as its own chunk, one turn later at most');
      const f = await fetchRaw(t.port, '/files/config.txt');
      assert.equal(f.status, 200);
      assert.equal(f.text, `key=${KEY}`);
      assert.deepEqual(leaks(), []);
    } finally {
      await t.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

test('[secrets] the stream matcher: bounded memory, the same bytes out, a split secret found once, holding by length only', () => {
  const scanner = secretScanner({ secrets: [{ name: 'k', value: KEY }], fromEnv: false });
  const body = `${'x'.repeat(5000)}${Buffer.from(KEY).toString('base64')}${'y'.repeat(3000)}`;
  for (const size of [1, 3, 7, 64, 9000]) {
    for (const flushEvery of [1, 0]) {
      const m = scanner.stream();
      let out = '';
      let hits = 0;
      for (let i = 0; i < body.length; i += size) {
        const r = m.push(Buffer.from(body.slice(i, i + size)));
        out += r.send;
        if (r.hit) hits++;
        if (flushEvery) out += m.flush().send;
      }
      out += m.flush().send;
      assert.equal(out, body, `chunks of ${size}`);
      assert.equal(hits, 1, `chunks of ${size}`);
    }
  }
  // what is held depends on lengths only: the start of a secret and ordinary text of the same length go out alike
  // (an independent audit read a secret byte by byte from which echoed guesses were held)
  const sent = (chunks) => {
    const m = scanner.stream();
    return chunks.map((c) => m.push(Buffer.from(c)).send.length);
  };
  const hex = Buffer.from(KEY).toString('hex');
  assert.deepEqual(sent(['data: ', hex.slice(0, 20), 'x'.repeat(100)]), sent(['data: ', 'f'.repeat(20), 'x'.repeat(100)]));
});

// independent audit of the streamed-body check (before its PR)
describe('[secrets] streamed responses: audit regressions', () => {
  const http = require('node:http');
  const { once } = require('node:events');
  const get = (port, p) => new Promise((resolve) => {
    const req = http.get({ host: '127.0.0.1', port, path: p, headers: { host: 'app.test' }, agent: false }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('close', () => resolve({ status: res.statusCode, message: res.statusMessage, headers: res.headers, trailers: res.trailers, text: Buffer.concat(chunks).toString() }));
      res.on('error', () => {});
    });
    req.on('error', () => resolve({ status: null, headers: {}, text: '' }));
  });
  const settled = [];
  const routes = (app) => {
    // the head is checked when the first write fixes it
    app.get('/late-header', { public: true }, (ctx) => {
      ctx.res.setHeader('X-Leak', KEY);
      ctx.res.write('');
      ctx.res.end('x');
    });
    app.get('/cookies', { public: true }, (ctx) => {
      ctx.res.writeHead(200, ['Set-Cookie', 'a=1', 'Set-Cookie', 'b=2']);
      ctx.res.end('ok');
    });
    app.get('/drain', { public: true }, async (ctx) => {
      ctx.res.writeHead(200);
      ctx.res.write('first ');
      await new Promise((r) => setTimeout(r, 20));
      if (!ctx.res.write(`x ${KEY}`)) await once(ctx.res, 'drain');
      await new Promise((r) => ctx.res.end('z', r));
      settled.push('drain');
    });
    app.get('/end-cb', { public: true }, async (ctx) => {
      await new Promise((r) => ctx.res.end(`x ${KEY}`, r));
      settled.push('end-cb');
    });
    app.get('/status-line', { public: true }, (ctx) => {
      ctx.res.writeHead(200, `OK ${KEY}`);
      ctx.res.end('ok');
    });
    app.get('/trailers', { public: true }, (ctx) => {
      ctx.res.writeHead(200, { Trailer: 'X-T' });
      ctx.res.write('body');
      ctx.res.addTrailers({ 'X-T': KEY });
      ctx.res.end();
    });
    app.get('/cookie-500', { public: true }, (ctx) => {
      ctx.res.setHeader('Set-Cookie', 'sid=abc');
      ctx.res.end(`config ${KEY}`);
    });
    app.get('/json-env', { public: true }, (ctx) => {
      ctx.res.setHeader('X-Env', process.env.LOOTLESS_TEST_DB_TOKEN);
      return { ok: true };
    });
  };
  async function app(options) {
    const events = [];
    const t = await start(routes, { rateLimit: false, egress: false, lockdown: false, onSecurityEvent: (e) => events.push(e), ...options });
    return { t, leaks: () => events.filter((e) => e.type === 'secret_leak').map((e) => e.secret) };
  }

  test('blocked: headers set before the head is written, the status line, and trailers; cookies kept, and dropped from a 500', async () => {
    process.env.LOOTLESS_TEST_DB_TOKEN = 'env-token-0123456789abcdef';
    const { t, leaks } = await app({ secrets: { values: [KEY], block: true } });
    try {
      const late = await get(t.port, '/late-header');
      assert.equal(late.status, 500);
      assert.equal(late.headers['x-leak'], undefined);
      const cookies = await get(t.port, '/cookies');
      assert.deepEqual(cookies.headers['set-cookie'], ['a=1', 'b=2'], 'the array form of writeHead keeps repeated headers');
      const line = await get(t.port, '/status-line');
      assert.equal(line.status, 500);
      assert.ok(!line.message.includes(KEY));
      const trailers = await get(t.port, '/trailers');
      assert.equal(trailers.trailers['x-t'], undefined);
      const c500 = await get(t.port, '/cookie-500');
      assert.equal(c500.status, 500);
      assert.equal(c500.headers['set-cookie'], undefined);
      assert.equal(leaks().length, 4);
    } finally {
      await t.close();
    }
  });

  test('a stopped response settles what the handler waits on: drain, and end callbacks', async () => {
    const { t } = await app({ secrets: { values: [KEY], block: true } });
    try {
      settled.length = 0;
      await get(t.port, '/drain');
      await get(t.port, '/end-cb');
      await new Promise((r) => setTimeout(r, 50));
      assert.deepEqual(settled.sort(), ['drain', 'end-cb']);
    } finally {
      await t.close();
    }
  });

  test('a response checked whole (ctx.json) is reported once, not again by the stream guard', async () => {
    const { t, leaks } = await app({ secrets: { values: [KEY] } });
    try {
      assert.equal((await get(t.port, '/json-env')).status, 200);
      assert.deepEqual(leaks(), ['env LOOTLESS_TEST_DB_TOKEN']);
    } finally {
      await t.close();
    }
  });
});

// second independent audit of the streamed-body check (before its PR)
describe('[secrets] streamed responses: second audit regressions', () => {
  const http = require('node:http');
  const get = (port, p, method = 'GET') => new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port, path: p, method, headers: { host: 'app.test' }, agent: false }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('close', () => resolve({ status: res.statusCode, message: res.statusMessage, headers: res.headers, text: Buffer.concat(chunks).toString() }));
      res.on('error', () => {});
    });
    req.on('error', () => resolve({ status: null, headers: {}, text: '' }));
    req.end();
  });
  const seen = {};
  const routes = (app) => {
    // write, then return: the first write fixed the head, so the stream goes on (it was a 204)
    app.get('/short', { public: true }, (ctx) => {
      ctx.res.setHeader('Content-Type', 'text/event-stream');
      ctx.res.write(': hi\n\n');
      setTimeout(() => ctx.res.end('data: done\n\n'), 20);
    });
    // a write's callback reports a connection that is gone
    app.get('/gone', { public: true }, (ctx) => {
      ctx.res.write('abc');
      ctx.res.destroy();
      return new Promise((resolve) => ctx.res.write('def', (err) => { seen.gone = err?.code ?? 'ok'; resolve(); }));
    });
    app.get('/status-json', { public: true }, (ctx) => {
      ctx.res.statusMessage = `X ${KEY}`;
      return { a: 1 };
    });
    app.get('/header-name', { public: true }, (ctx) => {
      ctx.res.setHeader(`x-${Buffer.from(KEY).toString('hex')}`, 'v');
      ctx.res.end('ok');
    });
    app.get('/length', { public: true }, (ctx) => {
      ctx.res.end('hello');
    });
  };
  async function app(options) {
    const events = [];
    const t = await start(routes, { rateLimit: false, egress: false, lockdown: false, onSecurityEvent: (e) => events.push(e), ...options });
    return { t, leaks: () => events.filter((e) => e.type === 'secret_leak').length };
  }

  test('the first write fixes the head, a gone connection fails its writes, and a body ended in one call has its length', async () => {
    const { t } = await app({ secrets: { values: [KEY], block: true } });
    try {
      const r = await get(t.port, '/short');
      assert.equal(r.status, 200);
      assert.equal(r.text, ': hi\n\ndata: done\n\n');
      await get(t.port, '/gone');
      await new Promise((resolve) => setTimeout(resolve, 50));
      assert.notEqual(seen.gone, 'ok');
      const len = await get(t.port, '/length');
      assert.equal(len.headers['content-length'], '5');
      assert.equal(len.headers['transfer-encoding'], undefined);
    } finally {
      await t.close();
    }
  });

  test('the status line and header names are checked, also for bodies checked whole', async () => {
    const { t, leaks } = await app({ secrets: { values: [KEY], block: true } });
    try {
      const status = await get(t.port, '/status-json');
      assert.equal(status.status, 500);
      assert.ok(!status.message.includes(KEY));
      const name = await get(t.port, '/header-name');
      assert.equal(name.status, 500);
      assert.ok(!Object.keys(name.headers).some((k) => k.includes(Buffer.from(KEY).toString('hex'))));
      assert.equal(leaks(), 2);
    } finally {
      await t.close();
    }
  });

  test('without blocking nothing is held; with it, the length held is rounded, not the secret\'s', () => {
    const scanner = secretScanner({ secrets: [{ name: 'k', value: KEY }], fromEnv: false });
    const plain = scanner.stream();
    assert.equal(plain.push(Buffer.from('data: one\n\n')).send.toString(), 'data: one\n\n');
    const held = (value) => {
      const m = secretScanner({ secrets: [{ name: 'k', value }], fromEnv: false }).stream({ hold: true });
      return 1000 - m.push(Buffer.alloc(1000, 'x')).send.length;
    };
    assert.equal(held(KEY), 256);
    assert.equal(held(`${KEY}${KEY}`), 256, 'another length, the same hold');
  });
});
