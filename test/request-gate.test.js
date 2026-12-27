// src/request-gate.js, and that Shield and the Lootless server refuse the same requests with it.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { createApp, s } from '../src/index.js';
import { createShield } from '../src/shield.js';
import { Refusal, checkFraming, parseTarget, headerKind, dropInternalHeaders } from '../src/request-gate.js';

const raw = (port, text) => new Promise((resolve, reject) => {
  const c = net.connect(port, '127.0.0.1', () => c.write(text));
  let got = '';
  c.setEncoding('latin1').on('data', (d) => { got += d; }).on('end', () => resolve(got)).on('error', reject);
  c.setTimeout(5000, () => c.destroy(new Error('no answer')));
});
const status = async (port, target, headers = '') => Number((await raw(port, `GET ${target} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n${headers}\r\n`)).slice(9, 12));

const TWO_READINGS = ['/a/..%2fb', '/a%5cb', '/a\\b', '/a%00', '/a/../b', '/a/%2e%2e/b', '/a/./b', '//a', '/a//b', '/..;/a', '/a/.;x/b', '/a/%2e%2e;x/b', '/a%0ab', '/a%', '/a%ff', '/a#b', '/#', '/a?x=1#y'];

describe('request gate', () => {
  test('a target with two readings is refused; another gives its decoded segments and its query', () => {
    for (const t of [...TWO_READINGS, 'http://app.test/a', '*', '', undefined, `/${'a'.repeat(8192)}`]) {
      const r = parseTarget(t, { allowSemicolon: true });
      assert.ok(r instanceof Refusal, String(t).slice(0, 40));
      assert.equal(r.status, 400);
      assert.equal(r.event, 'bad_path');
    }
    assert.deepEqual(parseTarget('/'), { segments: [], search: '' });
    assert.deepEqual(parseTarget('/a/b%20c/?x=%2f..;#'.slice(0, -1)), { segments: ['a', 'b c'], search: 'x=%2f..;' });
    assert.deepEqual(parseTarget('/a;v=1', { allowSemicolon: true }), { segments: ['a;v=1'], search: '' });
    assert.ok(parseTarget('/a;v=1') instanceof Refusal);
    assert.ok(parseTarget('/abc', { maxUrl: 3 }) instanceof Refusal);
  });

  test('where the body ends has one reading', () => {
    assert.equal(checkFraming({}, new Array(1998)), null);
    assert.equal(checkFraming({}, new Array(2000))?.event, 'smuggling_rejected');
    for (const h of [{}, { 'content-length': '0' }, { 'content-length': '12' }, { 'transfer-encoding': 'Chunked' }]) assert.equal(checkFraming(h), null);
    for (const h of [
      { 'content-length': '1', 'transfer-encoding': 'chunked' }, { 'transfer-encoding': 'gzip, chunked' }, { 'transfer-encoding': 'identity' }, { 'transfer-encoding': '' },
      { 'content-length': '+1' }, { 'content-length': '1, 1' }, { 'content-length': '0x1' }, { 'content-length': '' }, { 'content-length': '9'.repeat(16) },
    ]) assert.equal(checkFraming(h)?.event, 'smuggling_rejected', JSON.stringify(h));
  });

  test('a header is known in every spelling that is read as its name', () => {
    for (const h of ['x-middleware-subrequest', 'x_middleware_subrequest', 'x.original.url', 'x-http-method-override', 'x_http-method']) assert.equal(headerKind(h), 'internal', h);
    for (const h of ['x-forwarded-for', 'x_real_ip', 'forwarded', 'cf-connecting-ip']) assert.equal(headerKind(h), 'forwarding', h);
    for (const h of ['remote-user', 'x_remote_user', 'x-auth-request-email']) assert.equal(headerKind(h), 'user', h);
    for (const h of ['host', 'cookie', 'x-csrf-token', 'x-requested-with', 'my_header', 'x-middlewares']) assert.equal(headerKind(h), null, h);
  });
});

describe('request gate in the Lootless server', () => {
  let server;
  let port;
  const events = [];
  before(async () => {
    const app = createApp({ env: 'test', secret: 'x'.repeat(48), allowedHosts: ['app.test'], rateLimit: false, onSecurityEvent: (e) => events.push(e), logger: { info() {}, warn() {}, error() {} } });
    const seen = ({ req }) => ({ url: req.headers['x-original-url'] ?? null, distinct: Object.keys(req.headersDistinct), raw: req.rawHeaders.filter((_, i) => i % 2 === 0) });
    app.get('/seen', { public: true }, seen);
    app.get('/any/:name', { public: true, params: { name: s.string({ max: 50 }) } }, (ctx) => ctx.params);
    app.post('/body', { public: true, csrf: false, body: { a: s.string() } }, (ctx) => ctx.body);
    // in a server of the developer's own, with a parser told to be lenient
    server = http.createServer({ insecureHTTPParser: true }, app.handle);
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
  });
  after(() => server.close());

  test('a refused path is an event with its reason', async () => {
    for (const t of TWO_READINGS) {
      events.length = 0;
      assert.equal(await status(port, t.replace('/a', '/any/a')), 400, t);
      assert.deepEqual(events.map((e) => e.type), ['bad_path'], t);
      assert.equal(typeof events[0].reason, 'string');
    }
    assert.equal(await status(port, '/any/a;v=1'), 200);
  });

  test('a request with two hosts is refused', async () => {
    const two = ['Host', 'app.test', 'X-A', '1', 'hOST', 'evil.test'];
    assert.equal(checkFraming({ host: 'app.test' }, two)?.detail, 'more than one host');
    assert.equal(checkFraming({ host: 'app.test' }, ['X-A', 'host', 'Host', 'app.test', 'X-B', 'host']), null);
    assert.equal(await status(port, '/seen'), 200);
    for (const other of ['evil.test', 'app.test']) assert.equal(await status(port, '/seen', `Host: ${other}\r\n`), 400);
  });

  test('two ways to read where the body ends are refused under a lenient parser too', async () => {
    events.length = 0;
    const res = await raw(port, 'POST /body HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 9\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n{"a":"b"}\r\n0\r\n\r\n');
    assert.match(res, /^HTTP\/1\.1 400 /);
    assert.deepEqual(events.map((e) => [e.type, e.reason]), [['smuggling_rejected', 'content-length with transfer-encoding']]);
  });

  test('internal headers do not reach the handler, in any of the places Node keeps them', async () => {
    events.length = 0;
    const res = await raw(port, 'GET /seen HTTP/1.1\r\nHost: app.test\r\nX-Original-URL: /admin\r\nx_middleware_subrequest: 1\r\nX-Original-URL: /b\r\nX-Kept: 1\r\nConnection: close\r\n\r\n');
    assert.deepEqual(JSON.parse(res.split('\r\n\r\n')[1]), { url: null, distinct: ['host', 'x-kept', 'connection'], raw: ['Host', 'X-Kept', 'Connection'] });
    assert.deepEqual(events.map((e) => [e.type, e.headers]), [['header_stripped', 'x-original-url,x_middleware_subrequest']]);
  });

  test('headers read before the gate are cleaned as well', () => {
    const req = new http.IncomingMessage(new net.Socket());
    req.rawHeaders = ['Host', 'a', 'X-HTTP-Method-Override', 'DELETE'];
    assert.ok(req.headers !== undefined && req.headersDistinct !== undefined);
    req.headers['x-http-method-override'] = 'DELETE';
    req.headersDistinct['x-http-method-override'] = ['DELETE'];
    assert.deepEqual(dropInternalHeaders(req), ['x-http-method-override']);
    assert.deepEqual([Object.keys(req.headersDistinct).includes('x-http-method-override'), req.headers['x-http-method-override'], req.rawHeaders], [false, undefined, ['Host', 'a']]);
    assert.deepEqual(dropInternalHeaders(req), []);
  });
});

test('Shield and the Lootless server refuse the same paths', async () => {
  const app = createApp({ env: 'test', secret: 'x'.repeat(48), allowedHosts: ['app.test'], rateLimit: false, logger: { info() {}, warn() {}, error() {} } });
  app.get('/', { public: true }, () => 'ok');
  const server = await app.listen(0);
  const shield = await createShield({ env: 'test', upstream: `http://127.0.0.1:${server.address().port}`, allowedHosts: ['app.test'], rateLimit: false, onEvent() {} }).listen(0);
  try {
    for (const t of TWO_READINGS) assert.deepEqual([await status(server.address().port, t), await status(shield.address().port, t)], [400, 400], t);
  } finally {
    shield.close();
    server.close();
  }
});
