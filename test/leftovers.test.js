// Low-severity findings of the context-free review of 0.10.0 (AUDITS #35) that 0.10.1 left out.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { s } from '../src/index.js';
import { createIsolation } from '../src/isolation/index.js';
import { start } from './helpers.js';

test('wildcard segments are checked as named parameters are, or by a schema; static files keep their names', async () => {
  const dir = fs.mkdtempSync(path.join(tmpdir(), 'lootless-wild-'));
  fs.writeFileSync(path.join(dir, 'a b é.txt'), 'named');
  const t = await start((app) => {
    app.get('/w/*', { public: true }, (ctx) => ({ at: ctx.params['*'] }));
    app.get('/declared/*', { public: true, params: { '*': s.array(s.string({ max: 10 })) } }, (ctx) => ({ at: ctx.params['*'] }));
    app.static('/files', dir);
  });
  try {
    assert.deepEqual((await t.request('GET', '/w/a/b-1.txt')).json, { at: ['a', 'b-1.txt'] });
    for (const p of ['/w/%3Cscript%3E', '/w/a/%3Cb', '/w/a%20b', `/w/${'x'.repeat(201)}`]) assert.equal((await t.request('GET', p)).status, 404, p);
    assert.deepEqual((await t.request('GET', '/declared/a%20b/%3Cc')).json, { at: ['a b', '<c'] });
    assert.equal((await t.request('GET', `/declared/${'x'.repeat(11)}`)).status, 400);
    assert.equal((await t.request('GET', '/files/a%20b%20%C3%A9.txt')).text, 'named');
  } finally {
    await t.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('requests refused before a route is found count toward the limit, whose event comes once per client and window', async () => {
  const events = [];
  const t = await start((app) => app.get('/', { public: true }, () => ({ ok: true })), { rateLimit: { max: 4 }, trustProxy: true, onSecurityEvent: (e) => events.push(e.type) });
  try {
    const statuses = [];
    for (const [method, p, headers] of [['GET', '/', { host: 'evil.test' }], ['GET', '/%zz', {}], ['PROPFIND', '/', {}], ['GET', '/none', {}], ['GET', '/', {}], ['GET', '/', { host: 'evil.test' }], ['GET', '/', {}]]) statuses.push((await t.request(method, p, { headers })).status);
    assert.deepEqual(statuses, [400, 400, 501, 404, 429, 429, 429]);
    assert.deepEqual(events, ['invalid_host', 'bad_path', 'rate_limited']);
    for (let i = 0; i < 6; i++) await t.request('GET', '/', { headers: { 'x-forwarded-for': '10.0.0.9' } });
    assert.deepEqual(events, ['invalid_host', 'bad_path', 'rate_limited', 'rate_limited'], 'another client has an event of its own');
  } finally {
    await t.close();
  }
});

test('a static file that changes size while it is served never sends more than its Content-Length, nor leaves the client waiting', async () => {
  const dir = fs.mkdtempSync(path.join(tmpdir(), 'lootless-grow-'));
  const file = path.join(dir, 'log.txt');
  const t = await start((app) => app.static('/files', dir));
  const { open } = fs;
  const get = (size, change) => new Promise((resolve) => {
    fs.writeFileSync(file, 'A'.repeat(size));
    fs.open = (...a) => { // between the stat and the read
      if (a[0] === file || String(a[0]).endsWith('log.txt')) change();
      return open(...a);
    };
    let out = '';
    const c = net.connect(t.port, '127.0.0.1', () => c.write('GET /files/log.txt HTTP/1.1\r\nHost: app.test\r\n\r\n'));
    c.on('data', (d) => { out += d; }).on('error', () => {});
    let closed = false;
    c.on('close', () => { closed = true; });
    const read = () => {
      const [head, ...body] = out.split('\r\n\r\n');
      return { announced: Number(/content-length: (\d+)/i.exec(head)?.[1]), sent: body.join('').length, closed };
    };
    // until the response is there, or its connection closed; then a little longer, for what should not come
    const from = Date.now();
    const poll = setInterval(() => {
      if (!closed && !(read().sent >= read().announced) && Date.now() - from < 10_000) return;
      clearInterval(poll);
      setTimeout(() => { c.destroy(); resolve(read()); }, 200);
    }, 20);
  });
  try {
    assert.deepEqual(await get(1000, () => fs.appendFileSync(file, 'HTTP/1.1 200 OK')), { announced: 1000, sent: 1000, closed: false });
    assert.deepEqual(await get(0, () => fs.appendFileSync(file, 'x')), { announced: 0, sent: 0, closed: false });
    assert.deepEqual(await get(200_000, () => fs.truncateSync(file, 10)).then((r) => ({ announced: r.announced, short: r.sent <= 10, closed: r.closed })), { announced: 200_000, short: true, closed: true });
    assert.equal((await t.request('GET', '/files/log.txt')).status, 200);
  } finally {
    fs.open = open;
    await t.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('a transformer result loses __proto__ keys at any depth, and keeps its order', async () => {
  const iso = createIsolation({ env: 'test' });
  const t = iso.transformer({ source: new URL('./fixtures/transform/deep.wasm.js', import.meta.url), runners: 1, log() {} });
  try {
    let v = await t.run('deep');
    for (let i = 0; i < 200; i++) v = v.v;
    assert.equal(JSON.stringify(v), '{"b":1,"a":[1,{"c":3}]}');
  } finally {
    await iso.close();
  }
});
