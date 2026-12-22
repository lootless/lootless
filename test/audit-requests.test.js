// What a remote client's request goes through: Shield, bodies, connections.
import { test, describe, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { Readable } from 'node:stream';
import { createApp } from '../src/index.js';
import { createShield } from '../src/shield.js';
import { endStalled } from '../src/socket-close.js';
import { parseBody } from '../src/body.js';
import { parseMultipart } from '../src/multipart.js';

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const HOST = 'app.test';
const SECRET = 'a-test-secret-of-32-bytes-or-more!!';
const cleanup = [];
after(() => cleanup.forEach((f) => f()));
const listening = async (server) => {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  cleanup.push(() => (server.close(), server.closeAllConnections()));
  return server.address().port;
};

/** A Shield in front of an app that answers with what it received. */
async function shield(options = {}, handler) {
  const seen = [];
  const upstream = http.createServer(handler ?? ((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; }).on('end', () => {
      seen.push({ url: req.url, headers: req.headers, body });
      res.end('ok');
    });
  }));
  const upstreamPort = await listening(upstream);
  const events = [];
  const server = createShield({ upstream: `http://127.0.0.1:${upstreamPort}`, env: 'test', allowedHosts: [HOST], csrf: false, onEvent: (e) => { events.push(e); }, ...options }).createServer();
  return { port: await listening(server), events, seen, server };
}
const send = (port, { method = 'GET', path = '/', headers = {}, body, from = '127.0.0.1' } = {}) => new Promise((resolve, reject) => {
  const req = http.request({ host: '127.0.0.1', port, method, path, localAddress: from, agent: false, headers: { host: HOST, ...headers } }, (res) => {
    let text = '';
    res.on('data', (c) => { text += c; }).on('end', () => resolve({ status: res.statusCode, text }));
  });
  req.on('error', reject);
  req.end(body);
});
const raw = (port, text) => {
  const c = net.connect(port, '127.0.0.1', () => c.write(text));
  c.on('error', () => {});
  cleanup.push(() => c.destroy());
  return c;
};

describe('[audit] Shield', () => {
  const UPGRADE = `GET / HTTP/1.1\r\nHost: ${HOST}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`;

  test('an upgrade whose client resets the connection does not end the process', async () => {
    const { port } = await shield({ rateLimit: false });
    for (let i = 0; i < 30; i++) {
      const c = raw(port, UPGRADE);
      await new Promise((resolve) => {
        c.once('data', (d) => {
          assert.match(String(d), /^HTTP\/1\.1 501/);
          c.resetAndDestroy();
          resolve();
        });
      });
    }
    await wait(100); // an unhandled error would have failed this test
    assert.equal((await send(port)).status, 200);
  });

  test('upgrades count toward the rate limit, and leave no connection', async () => {
    const { port, events, server } = await shield({ rateLimit: { max: 5 } });
    const clients = Array.from({ length: 20 }, () => net.connect({ port, host: '127.0.0.1', allowHalfOpen: true }));
    for (const c of clients) c.on('error', () => {}).resume().write(UPGRADE); // they never close their side
    await wait(2600);
    assert.deepEqual([events.filter((e) => e.type === 'upgrade_rejected').length, events.filter((e) => e.type === 'rate_limited').length], [5, 1]);
    assert.equal(await new Promise((resolve) => server.getConnections((_, n) => resolve(n))), 0);
    for (const c of clients) c.destroy();
  });

  test('slow bodies from one client do not hold the upstream for the others', async () => {
    const { port } = await shield();
    for (let i = 0; i < 300; i++) {
      raw(port, `POST /a HTTP/1.1\r\nHost: ${HOST}\r\nContent-Type: application/octet-stream\r\n${i % 2 ? 'Content-Length: 1000' : 'Transfer-Encoding: chunked'}\r\n\r\n${i % 2 ? 'x' : '1\r\nx\r\n'}`);
      if (i % 50 === 49) await wait(80); // Windows refuses a burst of more than about 230
    }
    await wait(300);
    const answer = await Promise.race([send(port, { from: '127.0.0.2' }), wait(3000)]);
    assert.equal(answer?.status, 200);
  });

  test('limits.concurrent: more requests of one client wait their turn, and one that leaves gives up its place', async () => {
    let now = 0;
    let most = 0;
    const { port } = await shield({ limits: { concurrent: 2 } }, async (req, res) => {
      most = Math.max(most, ++now);
      res.once('close', () => { now--; });
      await wait(30);
      res.end('ok');
    });
    const leaving = Array.from({ length: 5 }, () => raw(port, `GET / HTTP/1.1\r\nHost: ${HOST}\r\n\r\n`));
    const all = Array.from({ length: 12 }, () => send(port));
    await wait(15);
    for (const c of leaving) c.destroy();
    assert.deepEqual([...new Set((await Promise.all(all)).map((r) => r.status))], [200]);
    assert.equal(most, 2);
    assert.equal((await send(port)).status, 200);
  });

  test('pollution keys are found whatever the Content-Type says', async () => {
    const { port, seen } = await shield();
    const json = '{"a":{"__proto__":{"admin":1}}}';
    const big = `${' '.repeat(70_000)}{"pad":"${'x'.repeat(70_000)}","__proto__":{"admin":1}}`;
    for (const [type, body, chunked] of [
      ['text/plain', json], ['application/octet-stream', json], ['application/csp-report', json], ['multipart/form-data; boundary=x', json], [undefined, json], [undefined, `\ufeff \n${json}`],
      ['application/octet-stream', big], ['text/plain', json, true], ['application/octet-stream', big, true], [undefined, 'x=1&__proto__[admin]=1'], ['text/plain', 'a.constructor.prototype.b=1'],
    ]) {
      const r = await send(port, { method: 'POST', headers: { ...(type && { 'content-type': type }), ...(chunked ? { 'transfer-encoding': 'chunked' } : { 'content-length': Buffer.byteLength(body) }) }, body });
      assert.equal(r.status, 400, `${type} ${body.slice(0, 40)} ${chunked}`);
    }
    assert.equal((await send(port, { path: '/?a=1;__proto__[x]=1' })).status, 400);
    assert.equal(seen.length, 0);
    // and what only looks like it goes on, byte for byte
    for (const [type, body, chunked] of [
      ['text/plain', 'the prototype. of a constructor'], ['text/plain', '{ not json __proto__'], ['application/octet-stream', '[1,2'], ['application/octet-stream', '{"a":1}', true], ['application/octet-stream', ` ${'y'.repeat(200_000)}`],
      ['application/octet-stream', `  ${'z'.repeat(200_000)}`, true], ['application/octet-stream', ' '.repeat(90_000), true], [undefined, 'a=1&b=2'], ['application/octet-stream', ''],
    ]) {
      const r = await send(port, { method: 'POST', headers: { ...(type && { 'content-type': type }), ...(chunked ? { 'transfer-encoding': 'chunked' } : { 'content-length': Buffer.byteLength(body) }) }, body });
      assert.equal(r.status, 200, `${type} ${body.slice(0, 40)}`);
      assert.equal(seen.pop().body, body);
    }
  });

  test('events name the path, not the query; identity headers and odd header names do not pass', async () => {
    const { port, events, seen } = await shield();
    await send(port, { path: '/reset?token=SECRET', headers: { host: 'evil.test' } });
    assert.equal(events[0].path, '/reset');
    assert.ok(!JSON.stringify(events).includes('SECRET'));
    await send(port, { headers: { 'x-remote-user': 'admin', 'remote-user': 'admin', 'x.real.ip': '1.2.3.4', 'x-matched-path': '/admin', 'x-ok': '1' } });
    const { headers } = seen.pop();
    for (const h of ['x-remote-user', 'remote-user', 'x.real.ip', 'x-matched-path']) assert.equal(headers[h], undefined, h);
    assert.equal(headers['x-ok'], '1');
    const behind = await shield({ trustProxy: true }); // a login proxy in front of Shield may say who it is
    await send(behind.port, { headers: { 'remote-user': 'alice' } });
    assert.equal(behind.seen.pop().headers['remote-user'], 'alice');
  });
});

describe('[audit] app and Shield', () => {
  test('an async event callback that fails breaks nothing', async () => {
    const fails = async () => { throw new Error('the log server is down'); };
    const { port } = await shield({ onEvent: fails });
    const app = createApp({ env: 'test', secret: SECRET, allowedHosts: [HOST], onSecurityEvent: fails });
    app.get('/', { public: true }, () => 'ok');
    const appPort = await listening(http.createServer(app.handle));
    for (const p of [port, appPort]) assert.equal((await send(p, { headers: { host: 'evil.test' } })).status, 400);
    await wait(50); // an unhandled rejection would have failed this test
  });

  test('a client that stops reading loses its connection; a handler that takes its time does not', async () => {
    const server = http.createServer(async (req, res) => {
      if (req.url === '/big') return new Readable({ read() { this.push(Buffer.alloc(65536)); } }).pipe(res); // no end
      await wait(900);
      res.end('done');
    });
    endStalled(server, 300, 300);
    const port = await listening(server);
    const c = net.connect(port, '127.0.0.1', () => c.write(`GET /big HTTP/1.1\r\nHost: ${HOST}\r\n\r\n`));
    c.pause().on('error', () => {});
    await wait(100);
    assert.equal(await new Promise((resolve) => server.getConnections((_, n) => resolve(n))), 1);
    assert.equal((await send(port, { path: '/slow' })).text, 'done');
    await wait(500);
    assert.equal(await new Promise((resolve) => server.getConnections((_, n) => resolve(n))), 0);
    c.destroy();
  });

  test('the servers of the app and Shield have that timer', async () => {
    const app = createApp({ env: 'test', secret: SECRET, allowedHosts: [HOST] });
    const server = await app.listen(0);
    cleanup.push(() => server.close());
    assert.equal(server.timeout, 60_000);
    assert.equal((await shield()).server.timeout, 60_000);
  });
});

describe('[audit] app', () => {
  test('a route with a raised bodyLimit authenticates before it reads the body', async () => {
    const app = createApp({ env: 'test', secret: SECRET, allowedHosts: [HOST], authenticate: () => null });
    app.post('/import', { bodyLimit: 50_000_000, csrf: false }, () => 'ok');
    const port = await listening(http.createServer(app.handle));
    const c = raw(port, `POST /import HTTP/1.1\r\nHost: ${HOST}\r\nContent-Type: application/json\r\nContent-Length: 40000000\r\n\r\n[`);
    const answer = await Promise.race([new Promise((resolve) => c.once('data', (d) => resolve(String(d).slice(0, 12)))), wait(3000)]);
    assert.equal(answer, 'HTTP/1.1 401');
  });

  test('JSON: dangerous keys are dropped at any depth and in any spelling, without the cost of a reviver', () => {
    const parse = (text) => parseBody(Buffer.from(text), 'application/json', 100);
    for (const key of ['__proto__', 'constructor', 'prototype', '\\u005f_proto__', 'c\\u006fnstructor']) {
      assert.deepEqual(Reflect.ownKeys(parse(`{"a":[{"b":{"${key}":{"x":1},"c":2}}],"${key}":1}`).a[0].b), ['c'], key);
      assert.deepEqual(Reflect.ownKeys(parse(`{"${key}":1,"d":3}`)), ['d'], key);
    }
    const text = `[${'{},'.repeat(700_000)}{}]`;
    const cost = (f) => {
      const start = process.cpuUsage();
      f();
      const { user, system } = process.cpuUsage(start);
      return user + system;
    };
    const ours = Math.min(...[1, 2, 3].map(() => cost(() => parse(text))));
    const reviver = Math.min(...[1, 2].map(() => cost(() => JSON.parse(text, (k, v) => v))));
    assert.ok(ours < reviver / 2, `${ours}us, with a reviver ${reviver}us`);
  });

  test('multipart: parts of files not chosen are counted too', () => {
    const part = '--x\r\nContent-Disposition: form-data; name="f"; filename=""\r\n\r\n\r\n';
    const options = { maxFiles: 1, maxFields: 3, maxFileBytes: 100, maxFieldBytes: 100, types: new Set() };
    assert.equal(parseMultipart(Buffer.from(`${part.repeat(4)}--x--\r\n`), 'x', options).files.length, 0);
    assert.throws(() => parseMultipart(Buffer.from(`${part.repeat(5)}--x--\r\n`), 'x', options), { status: 413 });
  });
});

describe('[audit] requests, second round', () => {
  test('a body that starts like JSON and is not is still read as the form it may be', async () => {
    const { port } = await shield({ rateLimit: false });
    for (const headers of [{}, { 'content-type': 'text/plain' }]) {
      for (const start of ['{', '[', '']) assert.equal((await send(port, { method: 'POST', headers, body: `${start}=1&__proto__[x]=1` })).status, 400, start);
      assert.equal((await send(port, { method: 'POST', headers, body: '{ a = 1; b = 2 }' })).status, 200);
    }
  });

  test('pairs without end are not read one by one', async () => {
    const { port } = await shield({ rateLimit: false });
    const form = { 'content-type': 'application/x-www-form-urlencoded' };
    assert.equal((await send(port, { method: 'POST', headers: form, body: `${'a;'.repeat(100_000)}` })).status, 200);
    assert.equal((await send(port, { method: 'POST', headers: form, body: `a=constructor${';a'.repeat(100_000)}` })).status, 400);
    assert.equal((await send(port, { method: 'POST', headers: form, body: 'a=1;%5f_proto__[x]=1' })).status, 400);
  });

  test('a refusal while the body is still coming ends the connection', async () => {
    const { port } = await shield({ rateLimit: { max: 1, windowMs: 60_000 } });
    await send(port);
    const c = raw(port, `POST / HTTP/1.1\r\nHost: ${HOST}\r\nContent-Type: image/png\r\nContent-Length: 1000\r\n\r\nabc`);
    let text = '';
    c.on('data', (d) => { text += d; });
    await Promise.race([new Promise((resolve) => c.once('close', resolve)), wait(3000).then(() => assert.fail('still open'))]);
    assert.match(text, /^HTTP\/1\.1 429[\s\S]*connection: close/i);
  });

  test('a client that reads nothing is ended though it sends something now and then', async () => {
    const server = http.createServer((req, res) => { Readable.from((function* () { for (;;) yield Buffer.alloc(100_000); })()).pipe(res); });
    endStalled(server, 300, 1_500);
    const port = await listening(server);
    const c = raw(port, `GET / HTTP/1.1\r\nHost: ${HOST}\r\n\r\n`);
    c.pause();
    const poke = setInterval(() => c.write('\r\n'), 100);
    const slow = raw(port, `GET / HTTP/1.1\r\nHost: ${HOST}\r\n\r\n`);
    slow.pause();
    let got = 0;
    const read = setInterval(() => { for (let i = 0; i < 30; i++) got += slow.read()?.length ?? 0; }, 20); // on Linux, 300 ms and more without progress
    try {
      const count = () => new Promise((resolve) => server.getConnections((_, n) => resolve(n)));
      for (let i = 0; i < 40 && (await count()) < 2; i++) await wait(10);
      for (let i = 0; i < 40 && (await count()) > 1; i++) await wait(100);
      assert.equal(await count(), 1);
      const before = got;
      await wait(2_000);
      assert.ok(got > before, 'the one that reads slowly goes on');
      assert.equal(await count(), 1);
    } finally {
      clearInterval(poke);
      clearInterval(read);
    }
  });

  test('limits.body raised for the whole app: authentication comes first too', async () => {
    let parsed = 0;
    const app = createApp({ env: 'test', secret: SECRET, allowedHosts: ['localhost'], limits: { body: 5_000_000 }, logger: { info() {}, warn() {}, error() {} }, authenticate: () => null });
    app.post('/x', { csrf: false }, () => { parsed++; return {}; });
    const port = await listening(http.createServer(app.handle));
    const c = raw(port, 'POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 4000000\r\n\r\n{');
    const head = await Promise.race([new Promise((resolve) => c.once('data', String).once('data', (d) => resolve(String(d)))), wait(3000).then(() => 'nothing')]);
    assert.match(head, /^HTTP\/1\.1 401/);
    assert.equal(parsed, 0);
  });

  test('bodies of one client that wait for their turn do not use up the room of the others', async () => {
    const waiting = [];
    let hold = true;
    const { port } = await shield({ rateLimit: false, limits: { concurrent: 1, body: 2_000_000 } }, (req, res) => {
      req.resume().on('end', () => (hold ? waiting.push(res) : res.end('ok')));
    });
    const body = Buffer.alloc(60_000, 97); // read in full before its turn
    const headers = { 'content-type': 'text/plain' };
    const errors = [];
    const statuses = [];
    const many = [];
    for (let i = 0; i < 400; i++) {
      many.push(send(port, { method: 'POST', headers, body, from: '127.0.0.2' }).then((r) => statuses.push(r.status), (e) => errors.push(e.code)));
      if (i % 40 === 39) await wait(30); // not more at once than a listener takes
    }
    for (let i = 0; i < 100 && statuses.length < 100; i++) await wait(50);
    assert.ok(statuses.length >= 100 && statuses.every((s) => s === 429), `past its share of the memory: ${statuses.length} ${[...new Set(statuses)]} ${errors.slice(0, 3)} ${errors.length}`);
    const others = Promise.all([1, 2, 3].map(() => send(port, { method: 'POST', headers, body })));
    await wait(200);
    hold = false;
    for (const res of waiting) res.end('ok');
    assert.deepEqual((await others).map((r) => r.status), [200, 200, 200]);
    await Promise.all(many);
  });
});
