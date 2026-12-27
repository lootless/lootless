import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { createShield } from '../src/shield.js';

const HOST = 'app.test';

function request(port, method, path, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const h = { host: HOST, ...headers };
    if (body !== undefined) h['content-length'] ??= Buffer.byteLength(body);
    const req = http.request({ host: '127.0.0.1', port, method, path, headers: h, agent: false }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json;
        try { json = JSON.parse(text); } catch { /* not json */ }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

function raw(port, text) {
  return new Promise((resolve) => {
    const s = net.connect(port, '127.0.0.1', () => s.write(text));
    let out = '';
    s.on('data', (c) => (out += c));
    s.on('close', () => resolve(out));
    s.on('error', () => resolve(out));
    setTimeout(() => s.destroy(), 2000);
  });
}

describe('shield', () => {
  let upstream, shieldServer, port;
  const events = [];
  const seen = [];

  before(async () => {
    upstream = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        seen.push({ method: req.method, url: req.url, headers: req.headers, body });
        if (req.url === '/boom') {
          res.writeHead(500, { 'content-type': 'text/plain' });
          return res.end('Error: relation "users" does not exist\n    at /srv/app/db.js:42:7');
        }
        const headers = { 'content-type': 'application/json', server: 'Express', 'x-powered-by': 'Express', 'x-middleware-rewrite': '/internal' };
        if (req.url === '/cookie') headers['set-cookie'] = ['sid=abc; Path=/; HttpOnly', 'pref=1; SameSite=Strict'];
        if (req.url === '/framed') headers['content-security-policy'] = "frame-ancestors 'self'";
        res.writeHead(200, headers);
        res.end(JSON.stringify({ method: req.method, url: req.url, body }));
      });
    });
    await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
    const shield = createShield({
      upstream: `http://127.0.0.1:${upstream.address().port}`,
      allowedHosts: [HOST],
      allowedOrigins: ['https://partner.example'],
      env: 'production',
      trustProxy: true,
      limits: { body: 1024 },
      rateLimit: { windowMs: 60_000, max: 1000 },
      onEvent: (e) => events.push(e),
    });
    shieldServer = await shield.listen(0, '127.0.0.1');
    port = shieldServer.address().port;
  });

  after(async () => {
    await new Promise((r) => shieldServer.close(r));
    await new Promise((r) => upstream.close(r));
  });

  const last = () => seen[seen.length - 1];
  const lastEvent = () => events[events.length - 1];

  test('proxies requests and hardens responses', async () => {
    const r = await request(port, 'GET', '/hello?x=1');
    assert.equal(r.status, 200);
    assert.equal(r.json.url, '/hello?x=1');
    assert.equal(r.headers['x-content-type-options'], 'nosniff');
    assert.equal(r.headers['x-frame-options'], 'DENY');
    assert.equal(r.headers['referrer-policy'], 'strict-origin-when-cross-origin');
    for (const h of ['server', 'x-powered-by', 'x-middleware-rewrite']) assert.equal(r.headers[h], undefined, h);
  });

  test('frame-ancestors from the app is respected', async () => {
    const r = await request(port, 'GET', '/framed');
    assert.equal(r.headers['x-frame-options'], undefined);
  });

  test('CVE-2025-29927 class: internal and spoofed headers never reach the app', async () => {
    const r = await request(port, 'GET', '/admin', {
      headers: {
        'x-middleware-subrequest': 'middleware:middleware:middleware:middleware:middleware',
        'x-original-url': '/public',
        'x-http-method-override': 'DELETE',
        'x-forwarded-for': '6.6.6.6',
        'x-forwarded-host': 'evil.example',
        'x-real-ip': '6.6.6.6',
        forwarded: 'for=6.6.6.6',
      },
    });
    assert.equal(r.status, 200);
    const h = last().headers;
    for (const k of ['x-middleware-subrequest', 'x-original-url', 'x-http-method-override', 'x-real-ip', 'forwarded']) assert.equal(h[k], undefined, k);
    // trustProxy: the rightmost x-forwarded-for value is the address the trusted proxy saw
    assert.equal(h['x-forwarded-for'], '6.6.6.6');
    assert.equal(h['x-forwarded-host'], HOST);
    assert.equal(events.find((e) => e.type === 'header_stripped').detail, 'x-middleware-subrequest,x-original-url,x-http-method-override');
  });

  test('path manipulation is rejected, not normalized', async () => {
    const before = seen.length;
    for (const p of ['/admin/..%2fsecret', '/a/%2e%2e/admin', '/a/../admin', '/admin/..;/x', '/admin;jsessionid=1', '//admin', '/a\\..\\admin', '/a/%00', '/a/./b', '/%5c']) {
      const r = await request(port, 'GET', p);
      assert.equal(r.status, 400, p);
    }
    assert.equal(seen.length, before, 'nothing reached the app');
    assert.equal(lastEvent().type, 'bad_path');
  });

  test('prototype pollution keys are rejected in query, JSON, and form bodies', async () => {
    const before = seen.length;
    const cases = [
      ['GET', '/q?__proto__[admin]=1'],
      ['GET', '/q?user[constructor][prototype][admin]=1'],
      ['GET', '/q?a.__proto__.b=1'],
      ['POST', '/j', 'application/json', '{"a":{"b":{"__proto__":{"admin":true}}}}'],
      ['POST', '/j', 'application/json', '{"constructor":{"prototype":{"admin":true}}}'],
      ['POST', '/j', 'application/vnd.api+json', '[{"__proto__":1}]'],
      ['POST', '/f', 'application/x-www-form-urlencoded', 'name=a&__proto__[admin]=1'],
    ];
    for (const [method, path, type, body] of cases) {
      const r = await request(port, method, path, type ? { headers: { 'content-type': type }, body } : {});
      assert.equal(r.status, 400, `${path} ${body ?? ''}`);
    }
    assert.equal(seen.length, before);
    assert.equal(lastEvent().type, 'pollution_rejected');
    // deep nesting is rejected before it reaches parsers in the app
    const deep = '['.repeat(100) + ']'.repeat(100);
    assert.equal((await request(port, 'POST', '/j', { headers: { 'content-type': 'application/json' }, body: deep })).status, 400);
  });

  // Found by an internal audit (2026-12-18)
  test('bodies are inspected on every method, encoded bodies are refused, and Connection cannot drop end-to-end headers', async () => {
    const before = seen.length;
    // body parsers commonly parse bodies on GET too
    assert.equal((await request(port, 'GET', '/j', { headers: { 'content-type': 'application/json' }, body: '{\"__proto__\":{\"admin\":true}}' })).status, 400);
    // apps configured for extra JSON types
    assert.equal((await request(port, 'POST', '/j', { headers: { 'content-type': 'text/json' }, body: '{\"__proto__\":1}' })).status, 400);
    // a deflated form body would be inflated and parsed by the app, unseen by Shield
    const { deflateSync } = await import('node:zlib');
    const packed = deflateSync('a=1&__proto__[isAdmin]=1');
    assert.equal((await request(port, 'POST', '/f', { headers: { 'content-type': 'application/x-www-form-urlencoded', 'content-encoding': 'deflate' }, body: packed })).status, 415);
    assert.equal(seen.length, before);
    // Connection: host, cookie must not strip the validated Host or other end-to-end headers
    const r = await request(port, 'GET', '/conn', { headers: { connection: 'host, cookie, x-drop-me', cookie: 'sid=1', 'x-drop-me': '1' } });
    assert.equal(r.status, 200);
    assert.equal(last().headers.host, HOST);
    assert.equal(last().headers.cookie, 'sid=1');
    assert.equal(last().headers['x-drop-me'], undefined);
  });

  test('clean JSON and form bodies pass through byte for byte', async () => {
    const body = '{"name":"lee","tags":["a","b"],"nested":{"constructorName":"x"}}';
    const r = await request(port, 'POST', '/j', { headers: { 'content-type': 'application/json' }, body });
    assert.equal(r.status, 200);
    assert.equal(r.json.body, body);
    const form = 'name=lee&prototypeId=3';
    assert.equal((await request(port, 'POST', '/f', { headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form })).json.body, form);
  });

  test('cross-site state-changing requests are rejected; same-site and allowed origins pass', async () => {
    assert.equal((await request(port, 'POST', '/transfer', { headers: { origin: 'https://evil.example', 'content-type': 'text/plain' }, body: 'x' })).status, 403);
    assert.equal((await request(port, 'POST', '/transfer', { headers: { 'sec-fetch-site': 'cross-site', 'content-type': 'text/plain' }, body: 'x' })).status, 403);
    assert.equal((await request(port, 'POST', '/transfer', { headers: { origin: 'null', 'content-type': 'text/plain' }, body: 'x' })).status, 403);
    assert.equal((await request(port, 'POST', '/transfer', { headers: { origin: `http://${HOST}`, 'content-type': 'text/plain' }, body: 'x' })).status, 200);
    assert.equal((await request(port, 'POST', '/transfer', { headers: { origin: 'https://partner.example', 'content-type': 'text/plain' }, body: 'x' })).status, 200);
    // GET stays allowed cross-site (links, images)
    assert.equal((await request(port, 'GET', '/page', { headers: { 'sec-fetch-site': 'cross-site' } })).status, 200);
  });

  test('unknown Host headers are rejected (DNS rebinding)', async () => {
    const r = await request(port, 'GET', '/', { headers: { host: 'evil.example' } });
    assert.equal(r.status, 400);
    assert.equal(lastEvent().type, 'invalid_host');
  });

  test('unsupported methods and upgrades are rejected', async () => {
    assert.equal((await request(port, 'TRACE', '/')).status, 405);
    assert.equal((await request(port, 'PROPFIND', '/')).status, 405);
    const up = await raw(port, `GET /ws HTTP/1.1\r\nHost: ${HOST}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`);
    assert.match(up, /^HTTP\/1\.1 501/);
  });

  test('request smuggling signals are rejected', async () => {
    const before = seen.length;
    const r = await raw(port, `POST /x HTTP/1.1\r\nHost: ${HOST}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHost: ${HOST}\r\n\r\n`);
    assert.match(r, /^HTTP\/1\.1 400/);
    assert.ok(!r.includes('"/admin"'), 'smuggled request reached the app');
    assert.equal(seen.length, before);
  });

  test('oversized bodies are rejected, declared or streamed', async () => {
    const before = seen.length;
    assert.equal((await request(port, 'POST', '/up', { headers: { 'content-type': 'application/json' }, body: JSON.stringify({ a: 'x'.repeat(2000) }) })).status, 413);
    assert.equal(seen.length, before);
    const chunked = await raw(port, `POST /up HTTP/1.1\r\nHost: ${HOST}\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n${(800).toString(16)}\r\n${'x'.repeat(800)}\r\n${(800).toString(16)}\r\n${'x'.repeat(800)}\r\n0\r\n\r\n`);
    assert.ok(!/^HTTP\/1\.1 200/.test(chunked), chunked.slice(0, 40));
  });

  test('upstream 5xx bodies are replaced so stack traces and SQL errors do not leak', async () => {
    const r = await request(port, 'GET', '/boom');
    assert.equal(r.status, 500);
    assert.equal(r.text, 'Internal Server Error\n');
    assert.equal(lastEvent().type, 'upstream_error');
  });

  test('cookies get SameSite when missing (Secure only over https)', async () => {
    const r = await request(port, 'GET', '/cookie');
    assert.deepEqual(r.headers['set-cookie'], ['sid=abc; Path=/; HttpOnly; SameSite=Lax', 'pref=1; SameSite=Strict']);
    const s = await request(port, 'GET', '/cookie', { headers: { 'x-forwarded-proto': 'https' } });
    assert.deepEqual(s.headers['set-cookie'], ['sid=abc; Path=/; HttpOnly; Secure; SameSite=Lax', 'pref=1; SameSite=Strict; Secure']);
    assert.equal(s.headers['strict-transport-security'], 'max-age=63072000; includeSubDomains');
  });
});

describe('shield: upstream failures and config', () => {
  test('a down upstream returns 502', async () => {
    const srv = net.createServer();
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const deadPort = srv.address().port;
    await new Promise((r) => srv.close(r));
    const s = await createShield({ upstream: `http://127.0.0.1:${deadPort}`, env: 'test', onEvent: () => {} }).listen(0, '127.0.0.1');
    try {
      const r = await request(s.address().port, 'GET', '/', { headers: { host: 'localhost' } });
      assert.equal(r.status, 502);
    } finally {
      await new Promise((r) => s.close(r));
    }
  });

  test('a request with two hosts does not reach the app, though the first is allowed', async () => {
    const seen = [];
    const up = http.createServer((q, r) => { seen.push(q.url); r.end('ok'); });
    await new Promise((r) => up.listen(0, '127.0.0.1', r));
    const s = await createShield({ upstream: `http://127.0.0.1:${up.address().port}`, env: 'test', allowedHosts: ['app.test'], onEvent: () => {} }).listen(0, '127.0.0.1');
    try {
      const ask = (path, more) => raw(s.address().port, `GET ${path} HTTP/1.1\r\nHost: app.test\r\n${more}Connection: close\r\n\r\n`);
      assert.match(await ask('/one', ''), /^HTTP\/1\.1 200/);
      assert.match(await ask('/two', 'Host: evil.test\r\n'), /^HTTP\/1\.1 400/);
      assert.deepEqual(seen, ['/one']);
    } finally {
      s.close();
      up.close();
    }
  });

  test('smuggling check holds even when mounted on a lenient parser (insecureHTTPParser)', async () => {
    const seen = [];
    const up = http.createServer((q, r) => { seen.push(q.url); r.end('ok'); });
    await new Promise((r) => up.listen(0, '127.0.0.1', r));
    const shield = createShield({ upstream: `http://127.0.0.1:${up.address().port}`, env: 'test', onEvent: () => {} });
    const s = http.createServer({ insecureHTTPParser: true }, shield.handle);
    await new Promise((r) => s.listen(0, '127.0.0.1', r));
    try {
      const r = await raw(s.address().port, 'POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n');
      assert.match(r, /^HTTP\/1\.1 400/);
      assert.deepEqual(seen, []);
    } finally {
      await new Promise((r) => s.close(r));
      await new Promise((r) => up.close(r));
    }
  });

  test('rate limiting', async () => {
    const up = http.createServer((q, r) => r.end('ok'));
    await new Promise((r) => up.listen(0, '127.0.0.1', r));
    const s = await createShield({ upstream: `http://127.0.0.1:${up.address().port}`, env: 'test', rateLimit: { max: 2 }, onEvent: () => {} }).listen(0, '127.0.0.1');
    try {
      const codes = [];
      for (let i = 0; i < 3; i++) codes.push((await request(s.address().port, 'GET', '/', { headers: { host: 'localhost' } })).status);
      assert.deepEqual(codes, [200, 200, 429]);
    } finally {
      await new Promise((r) => s.close(r));
      await new Promise((r) => up.close(r));
    }
  });

  test('rate limiting groups IPv6 clients by /64, however the proxy writes the address', async () => {
    const up = http.createServer((q, r) => r.end('ok'));
    await new Promise((r) => up.listen(0, '127.0.0.1', r));
    const s = await createShield({ upstream: `http://127.0.0.1:${up.address().port}`, env: 'test', trustProxy: true, rateLimit: { max: 3 }, onEvent: () => {} }).listen(0, '127.0.0.1');
    const from = async (xff) => (await request(s.address().port, 'GET', '/', { headers: { host: 'localhost', 'x-forwarded-for': xff } })).status;
    try {
      // four addresses in 2001:db8:1:2::/64, spelled four ways: one client, so the fourth request is limited
      const one = ['2001:db8:1:2::1', '2001:DB8:1:2:ffff:ffff:ffff:ffff', '[2001:0db8:0001:0002::abcd]:443', '2001:db8:1:2::9%eth0'];
      const codes = [];
      for (const ip of one) codes.push(await from(`203.0.113.9, ${ip}`));
      assert.deepEqual(codes, [200, 200, 200, 429]);
      // the next /64 is another client
      assert.equal(await from('2001:db8:1:3::1'), 200);
      // an IPv4-mapped address is its IPv4 client, in dotted or hex form
      const mapped = [];
      for (const ip of ['10.0.0.1', '::ffff:10.0.0.1', '::ffff:a00:1', '::FFFF:0a00:0001']) mapped.push(await from(ip));
      assert.deepEqual(mapped, [200, 200, 200, 429]);
    } finally {
      await new Promise((r) => s.close(r));
      await new Promise((r) => up.close(r));
    }
  });

  test('a shared rate-limit store: two Shields share one limit; while it fails, each still limits', async () => {
    const up = http.createServer((q, r) => r.end('ok'));
    await new Promise((r) => up.listen(0, '127.0.0.1', r));
    const counts = new Map();
    let down = false;
    const store = {
      async increment(key, windowMs) {
        if (down) throw new Error('store down');
        counts.set(key, (counts.get(key) ?? 0) + 1);
        return { count: counts.get(key), resetMs: windowMs };
      },
    };
    const seenEvents = [];
    const make = () => createShield({ upstream: `http://127.0.0.1:${up.address().port}`, env: 'test', rateLimit: { max: 2, store }, onEvent: (e) => seenEvents.push(e) }).listen(0, '127.0.0.1');
    const servers = [await make(), await make()];
    const get = async (s) => (await request(s.address().port, 'GET', '/', { headers: { host: 'localhost' } })).status;
    try {
      assert.deepEqual([await get(servers[0]), await get(servers[1]), await get(servers[0])], [200, 200, 429]);
      assert.deepEqual([...counts.keys()], ['lootless:shield:127.0.0.1']);
      down = true;
      assert.deepEqual([await get(servers[1]), await get(servers[1]), await get(servers[1])], [200, 200, 429]);
      assert.deepEqual(seenEvents.filter((e) => e.type === 'rate_limit_store_error').map((e) => e.detail), ['store down']);
    } finally {
      for (const s of servers) await new Promise((r) => s.close(r));
      await new Promise((r) => up.close(r));
    }
  });

  test('a client that leaves while the rate-limit store is asked costs no upstream request', async () => {
    let asked = 0;
    const up = http.createServer((q, r) => { asked++; r.end('ok'); });
    await new Promise((r) => up.listen(0, '127.0.0.1', r));
    // the store answers once every client has left, however slow the machine is
    let waiting = 0;
    let answer;
    const left = new Promise((r) => { answer = r; });
    const store = { increment: async (key, windowMs) => { waiting++; await left; return { count: 1, resetMs: windowMs }; } };
    const s = await createShield({ upstream: `http://127.0.0.1:${up.address().port}`, env: 'test', rateLimit: { max: 1000, store, storeTimeoutMs: 20_000 }, onEvent: () => {} }).listen(0, '127.0.0.1');
    try {
      const until = async (what, ok) => {
        for (let i = 0; i < 200 && !(await ok()); i++) await new Promise((r) => setTimeout(r, 25));
        assert.ok(await ok(), what);
      };
      const clients = Array.from({ length: 60 }, (_, i) => {
        const c = net.connect(s.address().port, '127.0.0.1', () => {
          c.write(i % 2 ? 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n' : 'POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n12345');
        });
        return c.on('error', () => {});
      });
      await until('every request asks the store', () => waiting === 60);
      for (const c of clients) c.destroy();
      await until('every client has left', () => new Promise((r) => s.getConnections((e, n) => r(n === 0))));
      answer();
      await new Promise((r) => setTimeout(r, 200));
      assert.equal(asked, 0);
      assert.equal((await request(s.address().port, 'GET', '/', { headers: { host: 'localhost' } })).status, 200);
    } finally {
      await new Promise((r) => s.close(r));
      await new Promise((r) => up.close(r));
    }
  });

  test('an upstream that answers before it has read the body: the connection takes the next request, and closes with its client', async () => {
    const up = http.createServer((q, r) => { if (q.url === '/early') r.writeHead(401).end('no'); else r.end('ok'); });
    await new Promise((r) => up.listen(0, '127.0.0.1', r));
    const s = await createShield({ upstream: `http://127.0.0.1:${up.address().port}`, env: 'test', onEvent: () => {} }).listen(0, '127.0.0.1');
    const early = 'POST /early HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 900000\r\n\r\n';
    try {
      const c = net.connect(s.address().port, '127.0.0.1', () => c.write(`${early}${'x'.repeat(900_000)}GET /next HTTP/1.1\r\nHost: localhost\r\n\r\n`));
      let out = '';
      c.on('error', () => {}).on('data', (d) => { out += d; });
      for (let i = 0; i < 30 && !out.includes(' 200 OK'); i++) await new Promise((r) => setTimeout(r, 50));
      assert.match(out, /401 Unauthorized[^]*200 OK/);
      c.destroy();
      // the same with a client that leaves halfway through its body
      await Promise.all(Array.from({ length: 40 }, () => new Promise((r) => {
        const d = net.connect(s.address().port, '127.0.0.1', () => { d.write(early + 'x'.repeat(700_000)); setTimeout(() => { d.destroy(); r(); }, 60); });
        d.on('error', () => {}).resume();
      })));
      let open;
      for (let i = 0; i < 20 && open !== 0; i++) {
        await new Promise((r) => setTimeout(r, 50));
        open = await new Promise((r) => s.getConnections((e, n) => r(n)));
      }
      assert.equal(open, 0);
    } finally {
      await new Promise((r) => s.close(r));
      await new Promise((r) => up.close(r));
    }
  });

  test('client addresses in any header, and cookies a browser would not take for __Host-, do not reach the app; refused requests count', async () => {
    let seenHeaders;
    const up = http.createServer((q, r) => { seenHeaders = q.headers; r.end('ok'); });
    await new Promise((r) => up.listen(0, '127.0.0.1', r));
    const got = [];
    const s = await createShield({ upstream: `http://127.0.0.1:${up.address().port}`, env: 'test', rateLimit: { max: 4 }, onEvent: (e) => got.push(e.type) }).listen(0, '127.0.0.1');
    const names = ['client-ip', 'x-original-forwarded-for', 'x-forwarded', 'forwarded-for', 'x-remote-ip', 'x-remote-addr', 'x-originating-ip', 'x-envoy-external-address', 'x-azure-clientip', 'x-appengine-user-ip', 'fly-client-ip', 'cf-connecting-ipv6', 'cf-pseudo-ipv4', 'x-real-ip', 'true-client-ip', 'wl-proxy-client-ip'];
    const get = async (url, headers = {}) => (await request(s.address().port, 'GET', url, { headers: { host: 'localhost', ...headers } })).status;
    try {
      assert.equal(await get('/', { ...Object.fromEntries(names.map((n) => [n, '6.6.6.6'])), 'x-request-id': 'kept', cookie: '\u00a0__Host-sid=attacker; __Host-sid=victim; name=caf\u00e9' }), 200);
      assert.deepEqual(names.filter((n) => n in seenHeaders), []);
      assert.equal(seenHeaders['x-request-id'], 'kept');
      assert.equal(seenHeaders.cookie, '__Host-sid=victim; name=caf\u00e9');
      await get('/', { cookie: '\u00a0__Host-sid=attacker' });
      assert.equal('cookie' in seenHeaders, false);
      const statuses = [];
      for (let i = 0; i < 6; i++) statuses.push(await get('/..%2f'));
      assert.deepEqual(statuses, [400, 400, 429, 429, 429, 429]);
      assert.equal(got.filter((e) => e === 'rate_limited').length, 1);
    } finally {
      await new Promise((r) => s.close(r));
      await new Promise((r) => up.close(r));
    }
  });

  test('configuration fails closed', () => {
    assert.throws(() => createShield({ upstream: 'http://127.0.0.1:1', env: 'production' }), /allowedHosts/);
    assert.throws(() => createShield({ upstream: 'http://127.0.0.1:1', env: 'test', pollutonGuard: false }), /unknown option/);
    assert.throws(() => createShield({ upstream: 'http://127.0.0.1:1', env: 'test', limits: { body: '10mb' } }), /positive integer/);
    assert.throws(() => createShield({ upstream: 'https://127.0.0.1:1', env: 'test' }), /http/);
    assert.throws(() => createShield({ upstream: 'http://127.0.0.1:1/api', env: 'test' }), /plain/);
    assert.throws(() => createShield({ upstream: 'http://127.0.0.1:1', env: 'test', allowedOrigins: ['*'] }), /exact https/);
    assert.throws(() => createShield({ env: 'test' }), /upstream/);
    // no env and no NODE_ENV: production, so allowedHosts is required
    const saved = process.env.NODE_ENV;
    delete process.env.NODE_ENV;
    try {
      assert.throws(() => createShield({ upstream: 'http://127.0.0.1:1' }), /allowedHosts/);
    } finally {
      if (saved !== undefined) process.env.NODE_ENV = saved;
    }
  });
});
