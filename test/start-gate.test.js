// The request gate under lootless-start (src/start-gate.js): servers of every kind Node has, unchanged apps, each mode.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http2 from 'node:http2';
import net from 'node:net';
import { cpSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPolicy } from '../src/policy.js';
import { policyChanges } from '../src/policy-diff.js';

const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
const SERVER = fileURLToPath(new URL('./fixtures/gate-server.mjs', import.meta.url));

/** Run a server under lootless-start; use(port, stderr()). */
async function serve(kind, { gate, allow = {}, args = [], env = {} } = {}, use) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-gate-')));
  cpSync(SERVER, path.join(dir, 'server.mjs'));
  writeFileSync(path.join(dir, 'package.json'), '{}');
  writeFileSync(path.join(dir, 'package-lock.json'), '{}');
  if (gate) writeFileSync(path.join(dir, 'lootless.policy.json'), JSON.stringify({ version: 1, allow, gate }));
  const child = spawn(process.execPath, [START, ...args, path.join(dir, 'server.mjs'), kind], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, ...env } });
  const gone = new Promise((r) => child.once('close', r));
  let err = '';
  let out = '';
  child.stderr.setEncoding('utf8').on('data', (c) => { err += c; });
  try {
    const port = await new Promise((resolve, reject) => {
      child.stdout.setEncoding('utf8').on('data', (c) => { out += c; const m = /port (\d+)/.exec(out); if (m) resolve(Number(m[1])); });
      child.once('exit', (code) => reject(new Error(`the server ended (${code}): ${err}`)));
    });
    await use(port, () => err.split('\n').filter((l) => l.includes('request gate')), () => out);
  } finally {
    child.kill(); // SIGTERM, which lootless-start passes on: killed outright, it would leave the app running
    await gone;
    rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  }
}
const raw = (port, text) => new Promise((resolve) => {
  const c = net.connect(port, '127.0.0.1', () => c.write(text, 'latin1'));
  let got = '';
  c.setEncoding('latin1').on('data', (d) => { got += d; }).on('error', () => {}).on('close', () => resolve({ status: Number(got.slice(9, 12)), text: got, body: got.split('\r\n\r\n')[1] ?? '' }));
  c.setTimeout(8000, () => c.destroy());
});
const get = (port, target, headers = '', method = 'GET') => raw(port, `${method} ${target} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n${headers}\r\n`);
const settle = () => new Promise((r) => setTimeout(r, 100)); // stderr comes on another pipe

const BAD = ['/a%2fb', '/a%5cb', '/a\\b', '/%00', '/../a', '/%2e%2e/a', '/..;/a', '//a', '/a%0ab', '/%ff', '/a#b', 'http://b/a'];
const FORGED = 'X-Original-URL: /admin\r\nx_http_method_override: DELETE\r\nX-HTTP-Method-Override: DELETE\r\nX-Nextjs-Data: 1\r\nX-Kept: 1\r\n';
const TWO_LENGTHS = 'POST /a HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n';

describe('request gate under lootless-start', { concurrency: 3 }, () => {
  test('report, without a policy: nothing changes, and stderr says what enforce would do', () => serve('http', {}, async (port, log) => {
    for (const t of BAD) {
      const r = await get(port, t);
      assert.deepEqual([r.status, JSON.parse(r.body).url], [200, t], t);
    }
    const r = JSON.parse((await get(port, '/a?token=secret', FORGED)).body);
    assert.deepEqual([r.override, r.original, r.next], ['DELETE', '/admin', '1']);
    assert.equal((await get(port, '/%61dmin')).status, 200);
    await settle();
    for (const rule of ['encoded-separator', 'dot-segment', 'empty-segment', 'control-character', 'encoding', 'fragment', 'target']) assert.equal(log().filter((l) => l.includes(`(${rule}); it would be refused by lootless-start --gate enforce`)).length, 1, rule);
    assert.ok(log().some((l) => l.includes('x-original-url,x_http_method_override,x-http-method-override') && l.includes('it would be taken out')));
    assert.ok(log().some((l) => l.includes('/%61dmin: an encoded letter')));
    assert.ok(!log().join().includes('secret'));
  }));

  test('enforce: 400 before the app, forged headers taken out, the rest as it came', () => serve('http', { args: ['--gate', 'enforce'] }, async (port, log) => {
    for (const t of BAD) assert.equal((await get(port, t)).status, 400, t);
    for (const t of ['/', '/a/', '/a;v=1/b', '/a%20b/%C3%A9?next=%2F..%2f//x', `/a?q=${'x'.repeat(12_000)}`]) assert.equal(JSON.parse((await get(port, t)).body).url, t);
    assert.equal(JSON.parse((await get(port, '*', '', 'OPTIONS')).body).url, '*');
    const r = JSON.parse((await get(port, '/a', FORGED)).body);
    assert.deepEqual([r.override, r.original, r.next, r.raw], [null, null, '1', ['x-nextjs-data', 'x-kept']]);
    assert.equal((await get(port, '/%61dmin')).status, 200, 'said only');
    await settle();
    assert.ok(log().some((l) => l.endsWith('(dot-segment); refused')));
  }));

  test('a refused request with a body still being sent gets its answer, and the next connection too', () => serve('http', { args: ['--gate', 'enforce'] }, async (port) => {
    const r = await raw(port, `POST /../a HTTP/1.1\r\nHost: a\r\nContent-Length: 1000000\r\n\r\n${'x'.repeat(1000)}`);
    assert.equal(r.status, 400);
    assert.equal((await get(port, '/a')).status, 200);
  }));

  for (const kind of ['late', 'continue']) {
    test(`enforce: ${kind}`, () => serve(kind, { gate: { mode: 'enforce' } }, async (port) => {
      const expect = kind === 'continue' ? 'Expect: 100-continue\r\n' : '';
      const bad = await get(port, '/a/%2e%2e/b', expect);
      assert.ok(bad.text.startsWith('HTTP/1.1 400'), bad.text);
      const ok = await get(port, '/a', expect + FORGED);
      assert.ok(ok.text.includes('"url":"/a"') && ok.text.includes('"original":null'), ok.text);
    }));
  }

  test('enforce: upgrades (WebSocket) are requests too, and one that is reset ends nothing', () => serve('upgrade', { gate: { mode: 'enforce' } }, async (port) => {
    const ask = (t, h = '') => raw(port, `GET ${t} HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n${h}\r\n`);
    assert.equal((await ask('/a/../b')).status, 400);
    assert.match((await ask('/ws', FORGED)).text, /^HTTP\/1\.1 101 [^]*X-Url: \/ws\r\nX-Original: none/);
    await Promise.all(Array.from({ length: 30 }, () => new Promise((r) => {
      const c = net.connect(port, '127.0.0.1', () => { c.write('GET /../b HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n'); setImmediate(() => c.resetAndDestroy()); });
      c.on('error', () => {}).on('close', r);
    })));
    assert.equal((await get(port, '/a')).status, 200);
  }));

  for (const kind of ['http2', 'http2-stream', 'http2-session']) {
    test(`enforce: ${kind}`, () => serve(kind, { gate: { mode: 'enforce' } }, async (port) => {
      const session = http2.connect(`http://127.0.0.1:${port}`);
      session.on('error', () => {});
      const ask = (p, h = {}) => new Promise((resolve, reject) => {
        const s = session.request({ ':path': p, ...h });
        let status;
        let body = '';
        s.setEncoding('utf8').on('response', (x) => { status = x[':status']; }).on('data', (d) => { body += d; }).on('error', reject).on('close', () => resolve({ status, body }));
      });
      try {
        for (const p of ['/a%2fb', '/a/../b', '//a']) assert.equal((await ask(p)).status, 400, p);
        const named = (authority, host) => ask('/a', { ':authority': authority, host }).then((r) => r.status);
        assert.deepEqual([await named('a.example', 'b.example'), await named('a.example', 'a.example:1'), await named('A.example', 'a.example')], [400, 400, 200]);
        // the port of the scheme says nothing new, and that of another scheme does
        assert.deepEqual([await named('a.example', 'a.example:80'), await named('a.example:80', 'a.example'), await named('a.example', 'a.example:443')], [200, 200, 400]);
        // one whose body never ends is closed all the same
        const open = session.request({ ':path': '//a', ':method': 'POST' });
        open.on('error', () => {}).resume();
        await new Promise((resolve, reject) => { open.once('close', resolve); setTimeout(() => reject(new Error('still open')), 5000).unref(); });
        const r = JSON.parse((await ask('/a', { 'x-original-url': '/admin', 'x-kept': '1' })).body);
        assert.deepEqual([r.url, r.original, r.raw], ['/a', null, ['x-kept']]);
      } finally {
        session.destroy();
      }
    }));
  }

  test('a lenient parser: said in report, ignored in enforce, whichever way it was asked for', async () => {
    await serve('lenient', {}, async (port, log) => {
      assert.equal((await raw(port, TWO_LENGTHS)).status, 200);
      await settle();
      assert.ok(log().some((l) => l.includes('(lenient-parser); it would be ignored')) && log().some((l) => l.includes('(framing)')));
    });
    await serve('lenient', { gate: { mode: 'enforce' } }, async (port) => assert.equal((await raw(port, TWO_LENGTHS)).status, 400));
    await serve('http', { gate: { mode: 'enforce' }, env: { NODE_OPTIONS: '--insecure-http-parser' } }, async (port, log) => {
      // refused by Node's parser itself, so before the gate
      assert.equal((await raw(port, 'GET /a HTTP/1.1\r\nHost: a\r\nX-A: a\x01b\r\nConnection: close\r\n\r\n')).status, 400);
      await settle();
      assert.ok(log().some((l) => l.includes('--insecure-http-parser')));
    });
    // the exception: the parser is lenient, and the gate still refuses two lengths
    await serve('lenient', { gate: { mode: 'enforce', except: [{ rule: 'lenient-parser', reason: 'an old device' }] } }, async (port) => {
      assert.equal((await raw(port, 'GET /a HTTP/1.1\r\nHost: a\r\nX-A: a\x01b\r\nConnection: close\r\n\r\n')).status, 200);
      assert.equal((await raw(port, TWO_LENGTHS)).status, 400);
    });
  });

  test('exceptions let through what they name, and nothing behind it', () => serve('http', { gate: { mode: 'enforce', except: [{ rule: 'encoded-separator', reason: 'project paths' }, { header: 'X-HTTP-Method-Override', reason: 'old clients' }] } }, async (port) => {
    assert.equal((await get(port, '/projects/group%2Fname')).status, 200);
    for (const t of ['/a%2f..%2fb', '/a/..%2fb', '/%2e%2e%5cb', '/a%2f..;x', '/%00', '//a']) assert.equal((await get(port, t)).status, 400, t);
    const r = JSON.parse((await get(port, '/a', FORGED)).body);
    assert.deepEqual([r.override, r.original], ['DELETE', null]);
  }));

  for (const [how, options] of [['a policy', { gate: { mode: 'enforce' }, allow: { worker: { reason: 'the server' } } }], ['options', { args: ['--allow-worker', '--gate', 'enforce'] }]]) {
    test(`enforce: a server in a worker, with ${how}`, () => serve('worker', options, async (port) => {
      assert.equal((await get(port, '//a')).status, 400);
      assert.equal((await get(port, '/a')).status, 200);
    }));
  }

  test('what follows a refused request on its connection does not reach the app', () => serve('log', { args: ['--gate', 'enforce'] }, async (port, log, out) => {
    const r = await raw(port, 'GET /first HTTP/1.1\r\nHost: a\r\n\r\nPOST /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\nGET /second HTTP/1.1\r\nHost: a\r\n\r\n');
    assert.deepEqual(r.text.match(/HTTP\/1\.1 \d+/g), ['HTTP/1.1 200', 'HTTP/1.1 400']);
    await get(port, '/last');
    await settle();
    assert.deepEqual(out().match(/app .*/g), ['app /first', 'app /last']);
  }));

  test('headers past the number Node reads: refused, since they are not known', () => serve('http', { args: ['--gate', 'enforce'] }, async (port) => {
    for (const last of ['X-Original-URL: /admin', 'Transfer-Encoding: gzip, chunked']) assert.ok([400, 431].includes((await get(port, '/a', `${'a:\r\n'.repeat(998)}${last}\r\n`)).status), last);
    assert.equal((await get(port, '/a', 'a:\r\n'.repeat(900))).status, 200);
  }));

  test('exceptions for the target and its encoding leave the other rules', async () => {
    const ask = (rules, good, bad) => serve('http', { gate: { mode: 'enforce', except: rules.map((rule) => ({ rule, reason: 'an old client' })) } }, async (port) => {
      for (const t of good) assert.equal((await get(port, t)).status, 200, t);
      for (const t of bad) assert.equal((await get(port, t)).status, 400, t);
    });
    await ask(['target'], ['http://b/a', 'http://b', 'http://b?x'], ['http://b/../a', 'http://b//a', '//a', 'http://b/a%2fb']);
    await ask(['encoding'], ['/caf%e9', '/100%'], ['/a%0ab%ff', '/%2e%2e;%ff', '/%2e%2e/%ff', '/a%2f%ff']);
    await ask(['encoding', 'encoded-separator'], ['/a%2f%ff'], ['/a%2f%2e%2e%2fb%ff']);
  });

  for (const [how, options] of [['a policy', { gate: { mode: 'enforce' }, allow: { childProcess: { reason: 'cluster' } } }], ['options', { args: ['--allow-child-process', '--gate', 'enforce'] }]]) {
    test(`enforce: a server in a cluster, with ${how}`, () => serve('cluster', options, async (port) => {
      assert.equal((await get(port, '//a')).status, 400);
      assert.equal((await get(port, '/a')).status, 200);
    }));
  }

  test('off: silent', () => serve('lenient', { args: ['--gate', 'off'] }, async (port, log) => {
    assert.equal((await get(port, '//a')).status, 200);
    await settle();
    assert.deepEqual(log(), []);
  }));

  test('a flood of refused requests is a few lines, not one each', () => serve('http', { args: ['--gate', 'enforce'] }, async (port, log) => {
    for (let i = 0; i < 10; i++) await Promise.all(Array.from({ length: 20 }, () => get(port, '//a')));
    await settle();
    assert.equal(log().length, 1);
  }));
});

test('a server of createApp is left to the app, unless something else listens for its requests', async () => {
  const { installGate } = await import('../src/start-gate.js');
  const { createApp } = await import('../src/index.js');
  const lines = [];
  assert.equal(installGate({ mode: 'enforce', log: (l) => lines.push(l) }), true);
  const app = createApp({ env: 'development', logger: { info() {}, warn() {}, error() {} } });
  app.get('/', { public: true }, () => 'ok');
  const server = await app.listen(0);
  const { port } = server.address();
  const ask = (t, h) => raw(port, `GET ${t} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n${h ?? ''}\r\n`);
  try {
    assert.equal((await ask('//a')).status, 400);
    assert.deepEqual(lines, []);
    const got = [];
    server.on('checkContinue', (req, res) => { got.push(req.url); res.end(); });
    assert.equal((await ask('//a', 'Expect: 100-continue\r\n')).status, 400);
    server.prependListener('request', (req) => got.push(req.url));
    assert.equal((await ask('/a/../b')).status, 400);
    assert.deepEqual(got, []);
    assert.equal(lines.length, 2);
  } finally {
    server.close();
  }
});

test('gate in the policy: checked as the rest is, and a review sees what it lets through', () => {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-gate-')));
  const file = path.join(dir, 'lootless.policy.json');
  writeFileSync(path.join(dir, 'package-lock.json'), '{}');
  const load = (gate) => {
    writeFileSync(file, JSON.stringify({ version: 1, gate }));
    return loadPolicy(file).gate;
  };
  try {
    assert.deepEqual(load(undefined), { mode: 'report', except: [], headers: [] });
    assert.deepEqual(load({ mode: 'enforce', except: [{ rule: 'fragment', reason: 'old links' }, { header: 'X-Method-Override', reason: 'old clients' }] }), { mode: 'enforce', except: ['fragment'], headers: ['x-method-override'] });
    for (const [gate, why] of [
      [{ mode: 'on' }, /gate\.mode/], [{ mode: 'off' }, /reason/], [{ mod: 'off' }, /unknown key "mod"/], [{ except: [{ rule: 'framing', reason: 'because' }] }, /unknown rule "framing"/],
      [{ except: [{ rule: 'fragment' }] }, /reason/], [{ except: [{ reason: 'because' }] }, /needs a "rule" or a "header"/], [{ except: [{ header: 'cookie', reason: 'because' }] }, /that the gate takes out/], [[], /must be an object/],
    ]) assert.throws(() => load(gate), why, JSON.stringify(gate));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  const p = (gate) => ({ version: 1, ...(gate ? { gate } : {}) });
  const sections = (a, b) => { const c = policyChanges(a, b); return [c.widened.map((x) => x.section), c.narrowed.map((x) => x.section)]; };
  const except = [{ rule: 'fragment', reason: 'old links' }];
  assert.deepEqual(sections(p(), p({ mode: 'enforce' })), [[], ['gate.mode']]);
  assert.deepEqual(sections(p({ mode: 'enforce' }), p()), [['gate.mode'], []]);
  assert.deepEqual(sections(p(), p({ mode: 'report' })), [[], []]);
  assert.deepEqual(sections(p(), p({ mode: 'off', reason: 'why' })), [['gate.mode'], []]);
  assert.deepEqual(sections(p({ mode: 'enforce' }), p({ mode: 'enforce', except })), [['gate.except'], []]);
  assert.deepEqual(sections(p({ mode: 'enforce', except }), p({ mode: 'enforce' })), [[], ['gate.except']]);
});
