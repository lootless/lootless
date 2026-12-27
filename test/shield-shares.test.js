// Shield: what one client may hold (connections to the upstream, memory), names and charsets as the app reads them, and
// headers only a proxy has a reason to send.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { createShield } from '../src/shield.js';
import { headerKind } from '../src/request-gate.js';

async function setup(t, options = {}, answer = (req, res) => { req.resume(); req.on('end', () => res.end(JSON.stringify(req.headers))); }) {
  const upstream = http.createServer(answer);
  upstream.on('connection', (s) => s.on('error', () => {}));
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const events = [];
  const server = await createShield({ upstream: `http://127.0.0.1:${upstream.address().port}`, env: 'test', onEvent: (e) => events.push(e), ...options }).listen(0);
  t.after(() => {
    server.closeAllConnections();
    server.close();
    upstream.closeAllConnections();
    upstream.close();
  });
  const send = (method, path, { headers = {}, body, from } = {}) =>
    new Promise((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port: server.address().port, method, path, agent: false, headers: { host: 'localhost', ...(from ? { 'x-forwarded-for': from } : {}), ...headers } }, (res) => {
        let text = '';
        res.on('data', (d) => (text += d));
        res.on('end', () => resolve({ status: res.statusCode, text }));
      });
      req.on('error', reject);
      req.end(body);
    });
  // a request that sends its head and the start of its body, and then nothing
  const stall = (from, head, start) =>
    new Promise((resolve) => {
      const s = net.connect(server.address().port, '127.0.0.1', () => s.write(`POST / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: ${from}\r\n${head}\r\n\r\n${start}`, () => resolve(s)));
      s.on('error', () => {});
      t.after(() => s.destroy());
    });
  return { server, upstream, events, send, stall };
}
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

describe('shares', () => {
  test('uploads that stall, from many addresses, leave connections to the others', async (t) => {
    const { send, stall, upstream } = await setup(t, { trustProxy: true });
    for (let c = 0; c < 6; c++) await Promise.all(Array.from({ length: 64 }, () => stall(`10.0.0.${c}`, 'Content-Type: application/octet-stream\r\nContent-Length: 1000000', 'x')));
    await wait(300);
    const connections = await new Promise((r) => upstream.getConnections((_, n) => r(n)));
    assert.ok(connections > 40 && connections <= 128, `${connections}`);
    const before = performance.now();
    assert.equal((await send('GET', '/', { from: '10.0.1.1' })).status, 200);
    assert.ok(performance.now() - before < 3000);
  });

  test('requests the app is slow to answer: a new client still finds a place, and those that wait get theirs', async (t) => {
    const open = [];
    const { send } = await setup(t, { trustProxy: true }, (req, res) => (req.url === '/slow' ? open.push(res) : res.end('ok')));
    const slow = [];
    for (let c = 0; c < 6; c++) {
      for (let i = 0; i < 64; i++) {
        slow.push(send('GET', '/slow', { from: `10.0.0.${c}` }));
        if (i % 16 === 15) await wait(20); // not more at once than a listener takes
      }
    }
    await wait(800);
    assert.ok(open.length < 256, `${open.length}`);
    assert.equal((await send('GET', '/', { from: '10.0.1.1' })).status, 200);
    let answered = 0;
    const timer = setInterval(() => { for (const res of open.splice(0)) { answered++; res.end('ok'); } }, 20);
    const all = await Promise.all(slow);
    clearInterval(timer);
    assert.equal(answered, 384);
    assert.ok(all.every((r) => r.status === 200));
  });

  test('a share set by hand is what one client gets', async (t) => {
    const open = [];
    const { send } = await setup(t, { limits: { concurrent: 200 } }, (req, res) => open.push(res));
    const all = [];
    for (let i = 0; i < 200; i++) {
      all.push(send('GET', '/'));
      if (i % 20 === 19) await wait(20); // not more at once than a listener takes
    }
    for (let i = 0; i < 100 && open.length < 200; i++) await wait(50);
    assert.equal(open.length, 200);
    for (const res of open) res.end();
    await Promise.all(all);
  });

  test('bodies that arrive slowly count in memory, and are let go', async (t) => {
    const { send, stall, events } = await setup(t, { trustProxy: true, timeouts: { request: 60_000 } });
    const part = `{"a":"${'x'.repeat(900_000)}`;
    const sockets = await Promise.all(Array.from({ length: 40 }, () => stall('10.0.0.1', 'Content-Type: application/json\r\nContent-Length: 1000000', part)));
    const count = () => events.filter((e) => e.type === 'too_many_concurrent').length;
    for (let i = 0; i < 50 && count() < 20; i++) await wait(100); // the bodies take their time on a busy machine
    await wait(700);
    const refused = count();
    assert.ok(refused >= 20 && refused < 40, `${refused}`);
    const json = { headers: { 'content-type': 'application/json' }, body: JSON.stringify({ a: 'x'.repeat(800_000) }) };
    assert.equal((await send('POST', '/', { ...json, from: '10.0.1.1' })).status, 200);
    for (const s of sockets) s.destroy();
    await wait(300);
    assert.equal((await send('POST', '/', { ...json, from: '10.0.0.1' })).status, 200);
  });
});

describe('a record in use', () => {
  test('is not forgotten: a body on its way, and another request that ends meanwhile, give no second share', async (t) => {
    const open = [];
    const { send, stall } = await setup(t, { limits: { concurrent: 8 } }, (req, res) => (req.url === '/slow' ? open.push(res) : res.end('ok')));
    for (let round = 0; round < 4; round++) {
      const body = await stall('10.0.0.1', 'Content-Type: application/json\r\nContent-Length: 9', '');
      await wait(40);
      if (open.length < 8) assert.equal((await send('GET', '/')).status, 200);
      for (let i = 0; i < 8; i++) send('GET', '/slow').catch(() => {});
      await wait(60);
      body.destroy();
      await wait(60);
      assert.ok(open.length <= 8, `${open.length} at once`);
    }
    assert.equal(open.length, 8);
  });
});

describe('what the app reads', () => {
  test('names as qs reads them: it ends one at "]=" when there is one', async (t) => {
    const { send } = await setup(t);
    const form = { 'content-type': 'application/x-www-form-urlencoded' };
    for (const bad of ['a[x=1][constructor][prototype][p]=1', '[=][__proto__][p]=1', 'a%5Bx=1%5D%5Bconstructor%5D=1', 'b=1&a[x=1][con%73tructor]=1']) {
      assert.equal((await send('GET', `/?${bad}`)).status, 400, bad);
      assert.equal((await send('POST', '/', { headers: form, body: bad })).status, 400, bad);
    }
    for (const good of ['q=constructor', 'a[x=1][y]=1', 'q=a]=constructor', 'filter[name]=prototype']) assert.equal((await send('GET', `/?${good}`)).status, 200, good);
  });

  test('a charset it does not read as UTF-8 is refused whatever the type', async (t) => {
    const { send } = await setup(t);
    const body = '{"+AF8AXw-proto+AF8AXw-":{"p":1}}';
    for (const type of ['text/plain; charset=utf-7', 'application/octet-stream; charset=utf-16le', 'multipart/form-data; boundary=x; charset=utf-7']) assert.equal((await send('POST', '/', { headers: { 'content-type': type }, body })).status, 415, type);
    for (const type of ['text/plain; charset=utf-7; boundary=charset1', 'text/plain; charset*=utf-7', 'text/plain; boundary="x; charset=utf-7"', 'text/plain; charset=shift_jis']) assert.equal((await send('POST', '/', { headers: { 'content-type': type }, body })).status, 415, type);
    for (const type of ['text/plain; charset=utf-8', 'text/plain', 'application/octet-stream', 'multipart/form-data; boundary=charset1', 'text/plain; charset=koi8-r', 'application/octet-stream; charset=binary']) assert.equal((await send('POST', '/', { headers: { 'content-type': type }, body: 'hello' })).status, 200, type);
  });

  test("body: 'any': no _method in JSON either", async (t) => {
    const { send } = await setup(t, { routes: { 'POST /item/:id': { body: 'any' } } });
    const post = (type, body) => send('POST', '/item/1', { headers: { 'content-type': type }, body }).then((r) => r.status);
    assert.equal(await post('application/json', '{"_method":"DELETE"}'), 400);
    assert.equal(await post('application/vnd.api+json', '{"_method":"DELETE"}'), 400);
    assert.equal(await post('application/json', '{"a":{"_method":"x"}}'), 200);
    assert.equal(await post('application/json', '[1]'), 200);
    // however the type is written that some app reads as one of the two
    for (const type of ['', 'application/x-www-form-urlencoded, x', 'application/x-www-form-urlencoded x', 'application/x-www-form-urlencoded']) assert.equal(await post(type, 'a=1&_method=DELETE'), 400, type);
    for (const type of ['', 'text/json', 'application/json, x', 'text/plain; a=/json']) assert.equal(await post(type, '{"_method":"DELETE"}'), 400, type);
    for (const type of ['', 'application/x-www-form-urlencoded']) assert.equal(await post(type, '{"x":"&_method=DELETE&"}'), 400, type); // both at once
    assert.equal(await post('application/json', '{"x":"&_method=DELETE&"}'), 200);
    assert.equal(await post('text/plain', '_method=DELETE'), 400);
    assert.equal(await post('', 'a=1&b=_method'), 200);
    assert.equal(await post('image/png', '_method=DELETE'), 200); // a file
  });
});

describe('headers', () => {
  const STEERING = ['proxy', 'x-sendfile-type', 'x-accel-mapping'];
  const USER = ['x-original-uri', 'x-script-name', 'x-goog-authenticated-user-email', 'cf-access-authenticated-user-email', 'x-ms-client-principal', 'x-ms-client-principal-name', 'x-amzn-oidc-identity', 'tailscale-user-login', 'x-authentik-username', 'remote-roles', 'x-forwarded-user', 'x-forwarded-email', 'ssl-client-verify', 'x-vouch-user', 'x-consumer-username', 'x-client-cert', 'x-amzn-mtls-clientcert-subject'];

  test('what only a proxy sends is taken out unless one is trusted; what nobody has a reason to send, always', async (t) => {
    const headers = Object.fromEntries([...STEERING, ...USER, 'cf-access-jwt-assertion', 'x-request-id'].map((h) => [h, 'v']));
    for (const trustProxy of [false, true]) {
      const { send } = await setup(t, { trustProxy });
      const got = JSON.parse((await send('GET', '/', { headers })).text);
      for (const h of STEERING) assert.equal(got[h], undefined, h);
      for (const h of USER) assert.equal(got[h], trustProxy ? 'v' : undefined, `${h} ${trustProxy}`);
      assert.equal(got['cf-access-jwt-assertion'], 'v'); // signed: the app checks it
      assert.equal(got['x-request-id'], 'v');
    }
  });

  test('ordinary headers are none of these', () => {
    for (const h of ['host', 'cookie', 'authorization', 'accept', 'x-csrf-token', 'x-api-key', 'x-user-id', 'user-agent', 'x-schema', 'proxy-connection']) assert.equal(headerKind(h), null, h);
  });
});
