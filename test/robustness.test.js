// Regressions from an internal correctness and performance review (2026-12-19): public APIs that silently did the wrong
// thing, resources that leaked when clients went away, and hot paths that degraded under load.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import http from 'node:http';
import net from 'node:net';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp, s, sql, html } from '../src/index.js';
import { createShield } from '../src/shield.js';
import { RateLimiter } from '../src/ratelimit.js';
import { CapabilityIssuer, CapabilityVerifier } from '../src/isolation/capability.js';
import { createSealedReader, generateSealingKeyPair, generateSigningKeyPair } from '../src/vault.js';
import { start, HOST } from './helpers.js';

const fs = createRequire(import.meta.url)('fs');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Count file descriptors opened and closed through fs (createReadStream uses fs.open/fs.close)
let openFds = 0;
const realOpen = fs.open;
const realClose = fs.close;
fs.open = function (...a) {
  const cb = a.at(-1);
  a[a.length - 1] = (e, fd) => {
    if (!e) openFds++;
    cb(e, fd);
  };
  return realOpen.apply(this, a);
};
fs.close = function (fd, cb) {
  openFds--;
  return realClose.call(this, fd, cb);
};

const dir = mkdtempSync(path.join(tmpdir(), 'lootless-robust-'));
writeFileSync(path.join(dir, 'big.bin'), Buffer.alloc(8 * 2 ** 20, 1));
writeFileSync(path.join(dir, 'index.html'), '<p>hi</p>');
after(() => rmSync(dir, { recursive: true, force: true }));

/** Start a download and drop the connection after the first bytes */
const abortedDownload = (port, target, host = HOST) => new Promise((resolve) => {
  const sock = net.connect(port, '127.0.0.1', () => sock.write(`GET ${target} HTTP/1.1\r\nHost: ${host}\r\n\r\n`));
  sock.once('data', () => {
    sock.destroy();
    setTimeout(resolve, 20);
  });
});

describe('resources are released when the client goes away', () => {
  test('static: an aborted download closes the file (it leaked one descriptor per download)', async () => {
    const t = await start((app) => app.static('/pub', dir), { rateLimit: false });
    try {
      const before = openFds;
      for (let i = 0; i < 10; i++) await abortedDownload(t.port, '/pub/big.bin');
      await sleep(300);
      assert.equal(openFds - before, 0);
      const head = await t.request('HEAD', '/pub/big.bin');
      assert.equal(head.status, 200);
      assert.equal(head.headers['content-length'], String(8 * 2 ** 20));
      await sleep(50);
      assert.equal(openFds - before, 0, 'HEAD does not open the file');
    } finally {
      await t.close();
    }
  });

  test('shield: an aborted download releases the upstream connection (256 of them stalled Shield)', async () => {
    const chunk = Buffer.alloc(64 * 1024, 120);
    const up = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': String(chunk.length * 200) });
      let n = 0;
      const pump = () => {
        while (n < 200) {
          n++;
          if (!res.write(chunk)) return res.once('drain', pump);
        }
        res.end();
      };
      pump();
    });
    await new Promise((r) => up.listen(0, '127.0.0.1', r));
    const shield = createShield({ upstream: `http://127.0.0.1:${up.address().port}`, env: 'development', onEvent() {} });
    const srv = await shield.listen(0);
    try {
      for (let i = 0; i < 10; i++) await abortedDownload(srv.address().port, '/big', 'localhost');
      await sleep(500);
      const open = await new Promise((r) => up.getConnections((_e, n) => r(n)));
      assert.ok(open <= 1, `${open} upstream connections still open`);
    } finally {
      srv.closeAllConnections?.();
      srv.close();
      up.closeAllConnections?.();
      up.close();
    }
  });
});

describe('hot paths stay fast when full', () => {
  test('rate limiter: a full key map costs O(1) per new client (it scanned the whole map)', () => {
    const time = (rl, prefix) => {
      const t0 = performance.now();
      for (let i = 0; i < 20_000; i++) rl.hit(`${prefix}.${i >> 8}.${i & 255}`);
      return (performance.now() - t0) / 20_000;
    };
    // 20,000 new clients into an empty limiter, then 20,000 more into a full one: a ratio, so machine load cancels out
    const rl = new RateLimiter({ windowMs: 60_000, max: 10, maxKeys: 20_000 });
    const empty = time(rl, '10.0');
    const full = time(rl, '10.1');
    // evicting the oldest entry costs a little (V8 skips holes left by deletions); scanning the map cost ~300x
    assert.ok(full < empty * 30, `${(full * 1000).toFixed(1)}µs vs ${(empty * 1000).toFixed(1)}µs per new client`);
  });

  test('capability verifier: past 10,000 live tokens, verification stays cheap', () => {
    const issuer = new CapabilityIssuer({ ttlMs: 60_000 });
    const verifier = new CapabilityVerifier(() => issuer.verificationKeys());
    const tokens = Array.from({ length: 15_000 }, (_, i) => issuer.issue({ sub: `u${i}`, sid: 's', ops: ['a'], aud: 'data-broker' }));
    const time = (v, list) => {
      const t0 = performance.now();
      for (const tok of list) v.verify(tok, { aud: 'data-broker', op: 'a' });
      return (performance.now() - t0) / list.length;
    };
    // the same 3,000 verifications with an empty map and with 12,000 live entries: a ratio, so machine load cancels out
    const baseline = time(new CapabilityVerifier(() => issuer.verificationKeys()), tokens.slice(12_000));
    for (const tok of tokens.slice(0, 12_000)) verifier.verify(tok, { aud: 'data-broker', op: 'a' });
    const full = time(verifier, tokens.slice(12_000));
    assert.ok(full < baseline * 4, `${(full * 1000).toFixed(1)}µs vs ${(baseline * 1000).toFixed(1)}µs per verification`);
  });
});

describe('the app handles ordinary inputs as documented', () => {
  let t;
  before(async () => {
    t = await start((app) => {
      app.post('/form', { public: true, csrf: false, body: { n: s.number(), ok: s.boolean() } }, (ctx) => ctx.body);
      app.post('/upload', { public: true, csrf: false, body: { title: s.string() }, upload: { types: ['image/png'] } }, (ctx) => ({ title: ctx.body.title, files: ctx.files.length }));
      app.get('/tags', { public: true, query: { tags: s.array(s.string()).default([]) } }, (ctx) => {
        const tags = ctx.query.tags;
        tags.push('leak');
        return { tags };
      });
      app.get('/nothing', { public: true }, (ctx) => ctx.json(undefined));
      app.get('/cookie', { public: true, query: { age: s.number() } }, (ctx) => {
        ctx.cookies.set('a', '1', { maxAge: ctx.query.age });
        return { ok: true };
      });
      app.static('/', dir); // registered before /about, and must not hide it
      app.get('/about', { public: true }, () => ({ about: true }));
    }, { rateLimit: false, cors: { origins: ['https://spa.test'] } });
  });
  after(() => t.close());

  test('form coercion ignores the case of the media type (it gave 400 for Application/x-www-form-urlencoded)', async () => {
    const r = await t.request('POST', '/form', { headers: { 'content-type': 'Application/X-WWW-Form-Urlencoded' }, body: 'n=5&ok=true' });
    assert.equal(r.status, 200, r.text);
    assert.deepEqual(r.json, { n: 5, ok: true });
  });

  test('an empty optional file input is not a file (it gave 415)', async () => {
    const b = '----x';
    const body = `--${b}\r\nContent-Disposition: form-data; name="title"\r\n\r\nhello\r\n--${b}\r\nContent-Disposition: form-data; name="avatar"; filename=""\r\nContent-Type: application/octet-stream\r\n\r\n\r\n--${b}--\r\n`;
    const r = await t.request('POST', '/upload', { headers: { 'content-type': `multipart/form-data; boundary=${b}` }, body });
    assert.equal(r.status, 200, r.text);
    assert.deepEqual(r.json, { title: 'hello', files: 0 });
  });

  test('a default array is not shared between requests (one request changed it for the next)', async () => {
    assert.deepEqual((await t.request('GET', '/tags')).json, { tags: ['leak'] });
    assert.deepEqual((await t.request('GET', '/tags')).json, { tags: ['leak'] });
  });

  test('ctx.json(undefined) sends null (it was a 500)', async () => {
    const r = await t.request('GET', '/nothing');
    assert.equal(r.status, 200);
    assert.equal(r.text, 'null');
  });

  test('responses vary by Origin even when the request has none (a cached response could serve CORS requests)', async () => {
    const r = await t.request('GET', '/index.html');
    assert.equal(r.status, 200);
    assert.match(String(r.headers.vary), /Origin/);
  });

  test('a wildcard route registered first does not hide later routes (they were 404)', async () => {
    assert.deepEqual((await t.request('GET', '/about')).json, { about: true });
  });

  test('cookie maxAge must be finite seconds; milliseconds are caught', async () => {
    assert.equal((await t.request('GET', '/cookie?age=3600')).status, 200);
    assert.equal((await t.request('GET', `/cookie?age=${7 * 24 * 3600 * 1000}`)).status, 500);
  });
});

describe('misconfiguration is refused instead of ignored', () => {
  test('sql.ident: an allow-list given as a string (it allowed single letters)', () => {
    assert.throws(() => sql.ident('title', 'title'), /array of names/);
    assert.throws(() => sql.ident('e', 'title'), /array of names/);
  });

  test('html: objects without a string form (they rendered as [object Map])', () => {
    assert.throws(() => html`<p>${new Map()}</p>`, /without a string form/);
    assert.throws(() => html`<p>${new (class Point {})()}</p>`, /without a string form/);
    assert.equal(String(html`<p>${new Date(0).toISOString()} ${new URL('https://a.test/x')}</p>`), '<p>1970-01-01T00:00:00.000Z https://a.test/x</p>');
  });

  test('sealed reader: distrust windows in seconds (they covered 1970 and distrusted nothing)', () => {
    const { privateKey } = generateSealingKeyPair();
    const { verifyKey } = generateSigningKeyPair();
    const keys = { k1: privateKey };
    const verifyKeys = { s1: verifyKey };
    const secs = Math.floor(Date.parse('2027-03-01T00:00:00Z') / 1000);
    assert.throws(() => createSealedReader({ keys, verifyKeys, distrust: [{ from: secs, to: secs + 3600 }] }), /seconds\?/);
    assert.doesNotThrow(() => createSealedReader({ keys, verifyKeys, distrust: [{ from: secs * 1000, to: secs * 1000 + 3_600_000 }] }));
  });
});

describe('shield accepts what the app accepts', () => {
  let up;
  let srv;
  let port;
  before(async () => {
    up = http.createServer((req, res) => {
      req.resume();
      req.on('end', () => res.end('ok'));
    });
    await new Promise((r) => up.listen(0, '127.0.0.1', r));
    const shield = createShield({ upstream: `http://127.0.0.1:${up.address().port}`, env: 'development', onEvent() {} });
    srv = await shield.listen(0);
    port = srv.address().port;
  });
  after(() => {
    srv.close();
    up.close();
  });
  const post = (type, body) => new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method: 'POST', path: '/x', headers: { host: 'localhost', 'content-type': type, 'content-length': Buffer.byteLength(body) } }, (res) => {
      res.resume();
      resolve(res.statusCode);
    });
    req.on('error', reject);
    req.end(body);
  });

  test('a multipart boundary containing "json" is not JSON (it was 400)', async () => {
    const b = 'jsonBoundary123';
    assert.equal(await post(`multipart/form-data; boundary=${b}`, `--${b}\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n--${b}--\r\n`), 200);
  });

  test('JSON with a byte order mark is accepted (it was 400)', async () => {
    assert.equal(await post('application/json', '\uFEFF{"a":1}'), 200);
  });
});

test('serveCluster: giving up on crashing workers exits non-zero (it exited 0)', { timeout: 60_000 }, async () => {
  const script = `
    import { serveCluster } from ${JSON.stringify(new URL('../src/cluster.js', import.meta.url).href)};
    serveCluster(() => { throw new Error('boom'); }, { workers: 1, maxRestartsPerMinute: 2, logger: { warn() {}, error() {} } }).catch(() => {});`;
  const file = path.join(dir, 'cluster-crash.mjs'); // a file: cluster.fork() re-runs the main script
  writeFileSync(file, script);
  const code = await new Promise((resolve) => {
    const child = spawn(process.execPath, [file], { stdio: 'ignore' });
    child.on('exit', (c) => resolve(c));
  });
  assert.equal(code, 1);
});

void fileURLToPath;
