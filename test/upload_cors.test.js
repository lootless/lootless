// File uploads (multipart) and CORS.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { createApp, s } from '../src/index.js';
import { createIsolation } from '../src/isolation/index.js';
import { HANDLERS } from './attack-suite.js';
import { start, cookieHeader, SECRET, HOST, silent } from './helpers.js';

const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), randomBytes(64)]);
const B = 'lootless-test-boundary';

/** parts: [{ name, filename?, type?, data, headers? }] */
function multipart(parts, { boundary = B, close = true } = {}) {
  const chunks = [];
  for (const p of parts) {
    chunks.push(Buffer.from(`--${boundary}\r\n`));
    let h = `Content-Disposition: form-data; name="${p.name}"${p.filename !== undefined ? `; filename="${p.filename}"` : ''}\r\n`;
    if (p.type) h += `Content-Type: ${p.type}\r\n`;
    if (p.headers) h += p.headers;
    chunks.push(Buffer.from(`${h}\r\n`), Buffer.isBuffer(p.data) ? p.data : Buffer.from(String(p.data)), Buffer.from('\r\n'));
  }
  if (close) chunks.push(Buffer.from(`--${boundary}--\r\n`));
  return Buffer.concat(chunks);
}
const mpHeaders = (extra = {}) => ({ 'content-type': `multipart/form-data; boundary=${B}`, ...extra });

describe('file uploads', () => {
  let t;
  let iso;
  before(async () => {
    iso = createIsolation({ env: 'test' });
    const cells = iso.cells({ module: HANDLERS, shards: 1, log: () => {} });
    await cells.warm();
    t = await start((app) => {
      const meta = (ctx) => ({ title: ctx.body.title ?? null, files: ctx.files.map(({ data, ...m }) => ({ ...m, len: data.length })) });
      app.post('/avatar', { public: true, csrf: false, body: { title: s.string({ max: 50 }).optional() }, upload: { types: ['image/png', 'image/jpeg'], maxFiles: 2, maxFileBytes: 4096, maxFields: 3 } }, meta);
      app.post('/avatar-csrf', { public: true, upload: { types: ['image/png'] } }, meta);
      app.get('/csrf', { public: true }, (ctx) => ({ token: ctx.csrfToken() }));
      app.post('/json-only', { public: true, csrf: false, body: { a: s.string() } }, (ctx) => ctx.body);
      app.post('/isolated', { csrf: false, upload: { types: ['image/png'] }, isolate: { pool: cells, handler: 'fileInfo', ops: [] } });
    }, { authenticate: () => ({ id: 7 }), rateLimit: false });
  });
  after(async () => {
    await t.close();
    await iso.close();
  });
  const post = (path, body, headers = mpHeaders()) => t.request('POST', path, { headers, body });

  test('valid upload: server-generated id, sniffed type, sanitized client name, fields validated', async () => {
    const r = await post('/avatar', multipart([{ name: 'title', data: 'me' }, { name: 'file', filename: '../../etc/passwd.png', type: 'image/png', data: PNG }]));
    assert.equal(r.status, 200, r.text);
    const f = r.json.files[0];
    assert.equal(r.json.title, 'me');
    assert.equal(f.type, 'image/png');
    assert.equal(f.len, PNG.length);
    assert.match(f.id, /^[0-9a-f-]{36}$/);
    assert.equal(f.clientName, 'passwd.png');
    assert.equal(f.sha256, createHash('sha256').update(PNG).digest('hex'));
  });

  test('the client Content-Type is ignored: disguised content is rejected by magic bytes', async () => {
    const disguised = [
      { name: 'file', filename: 'x.png', type: 'image/png', data: '<?php system($_GET[c]); ?>' },
      { name: 'file', filename: 'x.png', type: 'image/png', data: '<svg onload=alert(1)>' },
      { name: 'file', filename: 'x.jpg', type: 'image/jpeg', data: Buffer.from('%PDF-1.7 ...') },
    ];
    for (const p of disguised) assert.equal((await post('/avatar', multipart([p]))).status, 415, p.filename);
  });

  test('limits: file size, file count, field count, total body', async () => {
    const big = Buffer.concat([PNG, Buffer.alloc(5000)]);
    assert.equal((await post('/avatar', multipart([{ name: 'f', filename: 'a.png', data: big }]))).status, 413);
    const three = [1, 2, 3].map((i) => ({ name: `f${i}`, filename: `${i}.png`, data: PNG }));
    assert.equal((await post('/avatar', multipart(three))).status, 413);
    const fields = [1, 2, 3, 4].map((i) => ({ name: `k${i}`, data: 'v' }));
    assert.equal((await post('/avatar', multipart(fields))).status, 413);
  });

  test('malformed bodies are 400, never a crash', async () => {
    const cases = [
      multipart([{ name: 'f', filename: 'a.png', data: PNG }], { close: false }), // unterminated
      Buffer.from(`--${B}\r\nContent-Disposition: form-data; name="a"\r\nContent-Disposition: form-data; name="b"\r\n\r\nx\r\n--${B}--`), // duplicate header
      Buffer.from(`--${B}\r\nContent-Disposition: form-data; name="__proto__"\r\n\r\nx\r\n--${B}--`), // prototype key
      Buffer.from(`--${B}\r\nContent-Disposition: form-data; name="a\r\n\r\nx\r\n--${B}--`), // unbalanced quote
      Buffer.from(`--${B}\r\nX: ${'a'.repeat(2000)}\r\nContent-Disposition: form-data; name="a"\r\n\r\nx\r\n--${B}--`), // header too long
      Buffer.from(`garbage before\r\n--${B}--`), // preamble
    ];
    for (const body of cases) assert.equal((await post('/avatar', body)).status, 400, body.toString('latin1').slice(0, 60));
    assert.equal((await post('/avatar', multipart([]), { 'content-type': 'multipart/form-data' })).status, 400); // no boundary
    assert.equal((await post('/avatar', Buffer.from('{}'), { 'content-type': 'application/json' })).status, 415);
    assert.equal((await post('/json-only', multipart([{ name: 'a', data: 'x' }]))).status, 415); // non-upload route
  });

  test('fuzz: 300 random bodies produce 4xx and the server keeps serving', async () => {
    for (let i = 0; i < 300; i++) {
      const head = Buffer.from(`--${B}\r\nContent-Disposition: form-data; name="f"; filename="a.png"\r\n\r\n`);
      const body = i % 2 ? randomBytes(1 + (i % 700)) : Buffer.concat([head, randomBytes(i % 300), i % 3 ? Buffer.from(`\r\n--${B}`) : Buffer.alloc(0)]);
      const r = await post('/avatar', body);
      assert.ok(r.status >= 400 && r.status < 500, `iteration ${i}: ${r.status}`);
    }
    assert.equal((await post('/avatar', multipart([{ name: 'f', filename: 'ok.png', data: PNG }]))).status, 200);
  });

  test('CSRF applies to uploads (token in a form field works)', async () => {
    const body = multipart([{ name: 'f', filename: 'a.png', data: PNG }]);
    assert.equal((await post('/avatar-csrf', body)).status, 403);
    const issued = await t.request('GET', '/csrf');
    const withToken = multipart([{ name: '_csrf', data: issued.json.token }, { name: 'f', filename: 'a.png', data: PNG }]);
    assert.equal((await post('/avatar-csrf', withToken, mpHeaders({ cookie: cookieHeader(issued) }))).status, 200);
  });

  test('isolated upload route: the sandbox receives file bytes and metadata, not the raw request', async () => {
    const r = await post('/isolated', multipart([{ name: 'f', filename: 'a.png', data: PNG }]));
    assert.equal(r.status, 200, r.text);
    assert.deepEqual(r.json, [{ field: 'f', type: 'image/png', size: PNG.length, decoded: PNG.length, clientName: 'a.png' }]);
  });

  test('upload options are validated at startup', () => {
    const app = createApp({ secret: SECRET, allowedHosts: [HOST], logger: silent, env: 'production' });
    assert.throws(() => app.get('/x', { public: true, upload: { types: ['image/png'] } }, () => 1), /need POST/);
    assert.throws(() => app.post('/x', { public: true, upload: {} }, () => 1), /must list allowed file types/);
    assert.throws(() => app.post('/x', { public: true, upload: { types: ['image/svg+xml'] } }, () => 1), /not supported/);
    assert.throws(() => app.post('/x', { public: true, upload: { types: ['image/png'], maxFileBytes: '5mb' } }, () => 1), /positive integer/);
  });
});

describe('CORS', () => {
  test('configuration: no reflection, no wildcard with credentials, exact https origins', () => {
    const base = { secret: SECRET, allowedHosts: [HOST], logger: silent, env: 'production' };
    const bad = [
      [{ origins: ['*'], credentials: true }, /cannot be combined with credentials/],
      [{ origins: ['*', 'https://a.test'] }, /must be the only origin/],
      [{ origins: ['https://a.test/'] }, /no path/],
      [{ origins: ['http://a.test'] }, /must be https/],
      [{ origins: ['null'] }, /invalid origin/],
      [{ origins: [] }, /non-empty/],
      [{ origins: ['https://a.test'], allowOrigin: 'reflect' }, /unknown option "cors.allowOrigin"/],
    ];
    for (const [cors, re] of bad) assert.throws(() => createApp({ ...base, cors }), re, JSON.stringify(cors));
  });

  let t;
  before(async () => {
    t = await start((app) => {
      app.get('/data', { public: true }, () => ({ ok: true }));
      app.get('/csrf', { public: true }, (ctx) => ({ token: ctx.csrfToken() }));
      app.post('/write', { public: true, body: { a: s.string() } }, (ctx) => ctx.body);
    }, { cors: { origins: ['https://spa.test'], credentials: true } });
  });
  after(() => t.close());

  test('allowed origin gets exact ACAO + credentials; others get nothing', async () => {
    const ok = await t.request('GET', '/data', { headers: { origin: 'https://spa.test' } });
    assert.equal(ok.headers['access-control-allow-origin'], 'https://spa.test');
    assert.equal(ok.headers['access-control-allow-credentials'], 'true');
    assert.match(ok.headers.vary, /Origin/);
    for (const origin of ['https://evil.test', 'https://spa.test.evil.test', 'null', 'http://spa.test']) {
      const r = await t.request('GET', '/data', { headers: { origin } });
      assert.equal(r.headers['access-control-allow-origin'], undefined, origin);
    }
  });

  test('preflight answers only configured methods and headers', async () => {
    const pf = (origin, method, headers) => t.request('OPTIONS', '/write', { headers: { origin, 'access-control-request-method': method, ...(headers ? { 'access-control-request-headers': headers } : {}) } });
    const ok = await pf('https://spa.test', 'POST', 'content-type, x-csrf-token');
    assert.equal(ok.status, 204);
    assert.equal(ok.headers['access-control-allow-origin'], 'https://spa.test');
    assert.match(ok.headers['access-control-allow-methods'], /POST/);
    assert.equal(ok.headers['access-control-allow-headers'], 'content-type, x-csrf-token');
    for (const [o, m, h] of [['https://evil.test', 'POST'], ['https://spa.test', 'TRACE'], ['https://spa.test', 'POST', 'x-admin']]) {
      const r = await pf(o, m, h);
      assert.equal(r.status, 204);
      assert.equal(r.headers['access-control-allow-origin'], undefined, `${o} ${m} ${h}`);
    }
  });

  test('CSRF: an allowed cross-origin SPA can write with the token; other origins cannot', async () => {
    const issued = await t.request('GET', '/csrf', { headers: { origin: 'https://spa.test' } });
    const headers = { cookie: cookieHeader(issued), 'x-csrf-token': issued.json.token, 'sec-fetch-site': 'cross-site' };
    assert.equal((await t.request('POST', '/write', { headers: { ...headers, origin: 'https://spa.test' }, body: { a: 'x' } })).status, 200);
    assert.equal((await t.request('POST', '/write', { headers: { ...headers, origin: 'https://evil.test' }, body: { a: 'x' } })).status, 403);
    assert.equal((await t.request('POST', '/write', { headers: { origin: 'https://spa.test', 'sec-fetch-site': 'cross-site' }, body: { a: 'x' } })).status, 403); // still needs the token
  });
});

// Found by an internal audit (2026-12-18): upload routes buffered the whole body before authenticate() ran.
describe('upload routes authenticate before reading the body', () => {
  test('an anonymous client gets 401 without the server waiting for or buffering the body', async () => {
    const net = await import('node:net');
    let reads = 0;
    const t = await start((app) => {
      app.post('/private-upload', { csrf: false, upload: { types: ['image/png'], maxFileBytes: 8 * 1024 * 1024 } }, () => ({ ok: true }));
    }, { authenticate: () => { reads++; return null; }, rateLimit: false });
    try {
      // declare 8MB but send none of it: the answer must come back anyway
      const reply = await new Promise((resolve) => {
        const sock = net.connect(t.port, '127.0.0.1', () => {
          sock.write(`POST /private-upload HTTP/1.1\r\nHost: ${HOST}\r\nContent-Type: multipart/form-data; boundary=x\r\nContent-Length: 8388608\r\n\r\n`);
        });
        let out = '';
        sock.on('data', (c) => { out += c; if (out.includes('\r\n\r\n')) { sock.destroy(); resolve(out); } });
        setTimeout(() => { sock.destroy(); resolve(out || 'no response'); }, 2000);
      });
      assert.match(reply, /^HTTP\/1\.1 401/);
      assert.equal(reads, 1);
    } finally {
      await t.close();
    }
  });
});
