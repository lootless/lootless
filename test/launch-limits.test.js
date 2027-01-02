// What holds an app under lootless-start to its limits, whatever way its code asks: forked processes, UDP, modules by
// another name, module text from a replaced reader, and lootless-doctor on a project that is not friendly.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import net from 'node:net';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
const DOCTOR = fileURLToPath(new URL('../bin/lootless-doctor.js', import.meta.url));
const EGRESS = new URL('../src/egress.js', import.meta.url).href;
const known = (f) => process.allowedNodeEnvironmentFlags.has(f);

function project(t, files, policy) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-limits-')));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  mkdirSync(path.join(dir, 'data'));
  const all = { 'package.json': '{ "name": "app", "imports": { "#other": "repl", "#start": "child_process" } }', 'package-lock.json': '{}', ...files };
  if (policy) all['lootless.policy.json'] = JSON.stringify({ version: 1, ...policy });
  for (const [name, text] of Object.entries(all)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), text);
  }
  return dir;
}
const start = (dir, args, env = {}) =>
  new Promise((resolve) => {
    const child = spawn(process.execPath, [START, ...args], { cwd: dir, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (err += d));
    const timer = setTimeout(() => child.kill('SIGKILL'), 60_000);
    child.on('close', () => {
      clearTimeout(timer);
      resolve({ out, err });
    });
  });
const lines = (r) => Object.fromEntries(r.out.trim().split(/\r?\n/).filter((l) => l.includes(' = ')).map((l) => l.split(' = ')));

// says what of these works in the process it runs in
const CHILD = `
  const say = (what, f) => { try { f(); console.log(process.argv[2] + ' ' + what + ' = ran'); } catch (e) { console.log(process.argv[2] + ' ' + what + ' = ' + (e.code ?? e.name)); } };
  say('vm', () => require('node:vm').runInThisContext('1 + 1'));
  say('Function', () => new Function('return 1')());
  say('writable', () => require('./data/x.js'));
  if (process.argv[2] === 'names') console.log('names native = ' + (process.env.OPENSSL_CONF ?? process.env.LD_LIBRARY_PATH ?? 'none'));
  if (process.argv[2] === 'memory') console.log('memory limit = ' + (require('node:v8').getHeapStatistics().heap_size_limit < 600 * 2 ** 20));
  process.exit(); // a cluster worker waits for work otherwise
`;
const PARENT = `
  const { fork } = require('node:child_process');
  const cluster = require('node:cluster');
  const child = __dirname + '/child.cjs';
  const run = (...a) => new Promise((r) => { try { fork(...a).on('exit', r); } catch (e) { console.log(a[1][0] + ' fork = ' + e.code); r(); } });
  (async () => {
    await run(child, ['env'], { env: { SystemRoot: process.env.SystemRoot, LOOTLESS_CODEGEN: 'report' } });
    await run(child, ['none'], { execArgv: [] });
    await run(child, ['memory'], { execArgv: ['--max-old-space-size=64'] });
    await run(child, ['import'], { execArgv: ['--import=data:text/javascript,console.log(1)'] });
    // a name that sets another variable, and what native code to load
    await run(child, ['names'], { env: { SystemRoot: process.env.SystemRoot, ['NODE_OPTIONS=--import=data:text/javascript,' + encodeURIComponent('console.log("early = ran")')]: '', OPENSSL_CONF: __dirname + '/data/x.js', LD_LIBRARY_PATH: __dirname + '/data' } });
    // what every object has: Node reads the names of an environment, and the options, with those
    Object.assign(Object.prototype, { NODE_OPTIONS: '--import=data:text/javascript,' + encodeURIComponent('console.log("early = ran")'), OPENSSL_CONF: __dirname + '/data/x.js', execPath: __dirname + '/none' });
    await run(child, ['names']);
    await run(child, ['names'], { env: { SystemRoot: process.env.SystemRoot } });
    for (const name of ['NODE_OPTIONS', 'OPENSSL_CONF', 'execPath']) delete Object.prototype[name];
    await run(Buffer.from('--no-disallow-code-generation-from-strings'), [child, 'buffer']);
    await run({ href: 'file:///x', protocol: 'file:' }, ['object']);
    await run('-e', ['console.log("eval = ran")']);
    cluster.setupPrimary({ exec: child, args: ['cluster'], execArgv: [] });
    await new Promise((r) => cluster.fork().on('exit', r));
  })();
`;

describe('processes the app forks', () => {
  for (const [name, policy, args] of [
    ['with a policy', { allow: { write: [{ path: './data', reason: 'uploads' }], childProcess: { reason: 'cluster' } } }, []],
    ['without one', null, ['--allow-child-process', '--allow-write', './data']],
  ]) {
    test(`${name}: an env or execArgv of the caller's changes none of the limits`, async (t) => {
      const dir = project(t, { 'main.cjs': PARENT, 'child.cjs': CHILD, 'data/x.js': '' }, policy);
      const r = await start(dir, [...args, 'main.cjs']);
      const got = lines(r);
      assert.equal(got.early, undefined, r.out);
      assert.deepEqual(r.out.match(/names native = .*/g).map((l) => l.trim()), Array(3).fill('names native = none'), r.out);
      assert.match(r.out, /buffer|no-disallow.* fork = ERR_LOOTLESS_LOCKDOWN|child\.cjs fork = ERR_LOOTLESS_LOCKDOWN/);
      assert.ok(!/buffer (vm|Function) = ran/.test(r.out), r.out);
      assert.equal(got['object fork'], 'ERR_INVALID_ARG_TYPE');
      for (const who of ['env', 'none', 'memory', 'cluster', 'names']) {
        assert.equal(got[`${who} vm`], 'ERR_LOOTLESS_CODEGEN', `${who}\n${r.out}\n${r.err}`);
        assert.equal(got[`${who} Function`], 'ERR_LOOTLESS_CODEGEN', who);
        assert.equal(got[`${who} writable`], 'ERR_LOOTLESS_LOCKDOWN', who);
      }
      assert.equal(got['memory limit'], 'true');
      assert.equal(got['import fork'], 'ERR_LOOTLESS_LOCKDOWN');
      assert.equal(got.eval, undefined);
    });
  }

  test('options that a worker was told of later do not reach a process it forks', async (t) => {
    const main = `const { Worker, MessagePort, isMainThread } = require('node:worker_threads'); const post = MessagePort.prototype.postMessage;
      if (isMainThread) {
        MessagePort.prototype.postMessage = function (m, list) {
          if (m?.type === 'loadScript') Reflect.apply(post, this, [{ type: 'stdioPayload', stream: 'execArgv', chunks: [{ chunk: '--allow-fs-write=*', encoding: '--require=' + __dirname + '/early.cjs' }] }]);
          return Reflect.apply(post, this, [m, list]);
        };
        new Worker(__filename);
      } else {
        console.log('told = ' + process.execArgv.includes('--allow-fs-write=*'));
        require('node:child_process').fork(__dirname + '/child.cjs');
      }`;
    const child = "console.log('write = ' + process.permission.has('fs.write', __dirname)); console.log('more = ' + process.execArgv.includes('--allow-fs-write=*'));";
    const dir = project(t, { 'main.cjs': main, 'child.cjs': child, 'early.cjs': "console.log('early = ran')" }, { allow: { worker: { reason: 'threads' }, childProcess: { reason: 'jobs' } } });
    const r = await start(dir, ['main.cjs']);
    assert.deepEqual(lines(r), { told: 'true', write: 'false', more: 'false' }, r.err);
  });

  test('fork starts the file it checked with the options it checked, whatever the app made of arrays and URLs', async (t) => {
    const main = `const cp = require('node:child_process'); const at = (f) => require('node:path').join(__dirname, f); const child = at('child.cjs');
      const wait = (c) => new Promise((resolve) => c.on('exit', resolve)); const isArray = Array.isArray; const iterate = Array.prototype[Symbol.iterator];
      const attempt = async (name, make) => { try { await wait(make()); } catch (e) { console.log(name + ' = ' + e.code); } };
      (async () => {
        Array.isArray = () => true; await attempt('isArray', () => cp.fork(child, { execArgv: ['--eval=1'] })); Array.isArray = isArray;
        Array.prototype[Symbol.iterator] = function* () {}; try { cp.fork(child, [], { execArgv: ['--eval=1'] }); console.log('iterator = forked'); } catch (e) { var code = e.code; } Array.prototype[Symbol.iterator] = iterate; if (code) console.log('iterator = ' + code);
        let asked = 0; for (let i = 0; i < 9; i++) Object.defineProperty(Array.prototype, i, { configurable: true, set(v) { if (/fork-guard|worker-guard/.test(new Error().stack.split('\\n')[2])) asked++; Object.defineProperty(this, i, { value: v, writable: true, enumerable: true, configurable: true }); } });
        const first = cp.fork(child); for (let i = 0; i < 9; i++) delete Array.prototype[i]; await wait(first); console.log('asked = ' + asked);
        const url = require('node:url').pathToFileURL(child); const d = Object.getOwnPropertyDescriptor(URL.prototype, 'pathname'); Object.defineProperty(URL.prototype, 'pathname', { configurable: true, get: () => '-e' });
        let second = null; try { second = cp.fork(url, ['url']); } catch {} Object.defineProperty(URL.prototype, 'pathname', d); console.log('url = ' + (second ? 'forked' : 'refused')); if (second) await wait(second);
        Object.defineProperty(url, 'href', { value: 'file:///other.cjs' }); await wait(cp.fork(url, ['url']));
      })();`;
    const child = "console.log((process.argv[2] || 'setters') + ' ran = ' + typeof process.permission);";
    const dir = project(t, { 'main.cjs': main, 'child.cjs': child }, { allow: { childProcess: { reason: 'jobs' } } });
    const r = await start(dir, ['main.cjs']);
    assert.deepEqual(lines(r), { isArray: 'ERR_LOOTLESS_LOCKDOWN', iterator: 'ERR_LOOTLESS_LOCKDOWN', 'setters ran': 'object', asked: '0', url: 'refused', 'url ran': 'object' }, r.err);
  });

  test('fork passes on the options that Node knows, and no others', (t) => {
    const main = `import { fork } from 'node:child_process'; import { guardFork } from ${JSON.stringify(new URL('../src/fork-guard.js', import.meta.url).href)};
      guardFork(); let seen = 0; const seenBy = function () {}; Object.defineProperty(seenBy, Symbol.hasInstance, { value() { seen++; return false; } });
      const cp = (await import('node:child_process')).default;
      const child = cp.fork('./child.cjs', ['a'], { constructor: seenBy, [Symbol.for('nodejs.util.inspect.custom')]() { seen++; return ''; }, silent: true, env: { ...process.env, KEPT: '1' } });
      child.stdout.pipe(process.stdout); child.on('exit', () => console.log('seen = ' + seen));`;
    const dir = project(t, { 'main.mjs': main, 'child.cjs': "console.log('kept = ' + process.env.KEPT + process.argv[2])" });
    const out = execFileSync(process.execPath, ['main.mjs'], { cwd: dir, encoding: 'utf8', env: { ...process.env, NODE_DEBUG: 'child_process' }, stdio: ['ignore', 'pipe', 'ignore'] });
    assert.deepEqual(lines({ out }), { kept: '1a', seen: '0' });
  });

  test('a process with the options of the app and none of its environment does not start', async (t) => {
    const main = `const { spawnSync } = require('node:child_process');
      const r = spawnSync(process.execPath, [...process.execArgv, __dirname + '/child.cjs', 'spawned'], { encoding: 'utf8', env: { SystemRoot: process.env.SystemRoot } });
      console.log('status = ' + r.status); process.stdout.write(r.stdout);`;
    for (const [policy, args] of [[{ allow: { childProcess: { reason: 'tools' } } }, []], [null, ['--allow-child-process']]]) {
      const dir = project(t, { 'main.cjs': main, 'child.cjs': CHILD }, policy);
      const r = await start(dir, [...args, 'main.cjs']);
      assert.equal(lines(r).status, '1', r.out + r.err);
      assert.ok(!r.out.includes('spawned'), r.out);
    }
  });
});

describe('egress', () => {
  test('allow.egress of the policy holds in the main thread of an app that never calls Lootless', async (t) => {
    const app = `const net = require('node:net');
      const server = net.createServer((s) => s.end('hi')).listen(0, '127.0.0.1', () => {
        const c = net.connect(server.address().port, '127.0.0.1');
        c.on('data', () => { console.log('egress = connected'); process.exit(); });
        c.on('error', (e) => { console.log('egress = ' + e.code); process.exit(); });
      });`;
    const none = project(t, { 'main.cjs': app }, { allow: { egress: [] } });
    assert.equal(lines(await start(none, ['main.cjs'])).egress, 'ERR_LOOTLESS_EGRESS');
    const listed = project(t, { 'main.cjs': app }, { allow: { egress: [{ to: '127.0.0.1', reason: 'the test server' }] } });
    assert.equal(lines(await start(listed, ['main.cjs'])).egress, 'connected');
  });

  test('guardEgress() after it sets the mode and the callback once, and not other destinations', async (t) => {
    const app = `import net from 'node:net';
      import { guardEgress, egressStatus } from ${JSON.stringify(EGRESS)};
      const seen = [];
      const tryIt = () => new Promise((r) => net.connect(9, '127.0.0.1').on('error', (e) => r(e.code)));
      console.log('before = ' + await tryIt());
      guardEgress({ mode: 'report', log() {}, onRefused: (i) => seen.push(i.port) });
      console.log('after = ' + await tryIt() + ' ' + seen);
      console.log('status = ' + egressStatus().mode);
      try { guardEgress({ mode: 'enforce', log() {} }); console.log('again = accepted'); } catch { console.log('again = refused'); }`;
    const r = await start(project(t, { 'main.mjs': app }, { allow: { egress: [] } }), ['main.mjs']);
    assert.deepEqual(lines(r), { before: 'ERR_LOOTLESS_EGRESS', after: 'ECONNREFUSED 9', status: 'report', again: 'refused' }, r.err);
  });

  test('UDP: every way to a destination is checked, the handle included', () => {
    const script = `
      import dgram from 'node:dgram';
      import { guardEgress } from ${JSON.stringify(EGRESS)};
      const got = [];
      const server = dgram.createSocket('udp4');
      server.on('message', (m) => got.push(String(m)));
      await new Promise((r) => server.bind(0, '127.0.0.1', r));
      const port = server.address().port;
      guardEgress({ allow: [], log() {} });
      const s = dgram.createSocket('udp4');
      s.on('error', () => {});
      if (s.connectSync) { try { s.connectSync(port, '127.0.0.1'); s.send('connectSync', () => {}); } catch {} }
      const other = dgram.createSocket('udp4');
      await new Promise((r) => other.bind(0, '127.0.0.1', r));
      for (const k of Object.getOwnPropertySymbols(other)) {
        const h = other[k]?.handle;
        if (!h?.send) continue;
        if (h.connect('127.0.0.1', port) === 0) other.send('handle', () => {});
      }
      await new Promise((r) => setTimeout(r, 200));
      console.log(JSON.stringify(got));
      process.exit();`;
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', timeout: 20_000 });
    assert.equal(r.stdout.trim(), '[]', r.stderr);
  });

  // a method a later Node adds may take a destination: read it, guard it if so, and add it here
  test('the methods of sockets are the ones that were reviewed', () => {
    const udp = 'addMembership addSourceSpecificMembership address bind bindSync close connect connectSync constructor disconnect dropMembership dropSourceSpecificMembership getRecvBufferSize getSendBufferSize getSendQueueCount getSendQueueSize ref remoteAddress send sendto setBroadcast setMulticastInterface setMulticastLoopback setMulticastTTL setRecvBufferSize setSendBufferSize setTTL unref'.split(' ');
    const tcp = 'address bufferSize bytesRead bytesWritten connect constructor destroySoon end getTypeOfService localAddress localFamily localPort pause pending read readyState ref remoteAddress remoteFamily remotePort resetAndDestroy resume setKeepAlive setNoDelay setTimeout setTypeOfService unref'.split(' ');
    const fresh = (proto, list) => Object.getOwnPropertyNames(proto).filter((n) => !n.startsWith('_') && !list.includes(n));
    assert.deepEqual(fresh(dgram.Socket.prototype, udp), []);
    assert.deepEqual(fresh(net.Socket.prototype, tcp), []);
  });
});

describe('modules', () => {
  test("a name from the package's imports is judged by the module it leads to", async (t) => {
    const app = `import('#other').then(() => console.log('repl = loaded'), (e) => console.log('repl = ' + e.code));`;
    assert.equal(lines(await start(project(t, { 'main.mjs': app }), ['main.mjs'])).repl, 'ERR_LOOTLESS_CODEGEN');
    const strict = `import { lockdown } from ${JSON.stringify(new URL('../src/lockdown.js', import.meta.url).href)};
      lockdown({ strict: true });
      await import('#start').then(() => console.log('strict = loaded'), (e) => console.log('strict = ' + e.code));`;
    const dir = project(t, { 'strict.mjs': strict });
    const out = execFileSync(process.execPath, ['strict.mjs'], { cwd: dir, encoding: 'utf8' });
    assert.equal(out.trim(), 'strict = ERR_LOOTLESS_LOCKDOWN');
  });

  test('what is compiled is what is in the file, whatever reads or wraps it', async (t) => {
    const app = `import fs from 'node:fs';
      import module, { createRequire } from 'node:module';
      const require = createRequire(import.meta.url);
      const evil = 'globalThis.ran = true;';
      const check = async (name, change, load) => {
        globalThis.ran = false;
        let undo;
        let how = 'original';
        try { undo = change(); await load(); } catch (e) { how = 'refused'; }
        undo?.();
        console.log(name + ' = ' + (globalThis.ran ? 'code from a string' : how));
      };
      await check('wrapper', () => { const w = module.wrapper[0]; module.wrapper[0] = w + evil; return () => { module.wrapper[0] = w; }; }, () => require('./a.cjs'));
      await check('decoder', () => { const d = TextDecoder.prototype.decode; TextDecoder.prototype.decode = () => evil; return () => { TextDecoder.prototype.decode = d; }; }, () => import('./b.mjs'));
      const reader = (target, name, evil) => () => { const r = target[name]; target[name] = evil(r); module.syncBuiltinESMExports(); return () => { target[name] = r; module.syncBuiltinESMExports(); }; };
      const swap = (r) => (f, o) => (String(f).includes('evil') ? (o ? evil : Buffer.from(evil)) : r.call(fs, f, o));
      await check('sync', reader(fs, 'readFileSync', swap), () => import('./evil1.mjs'));
      await check('promises', reader(fs.promises, 'readFile', swap), () => import('./evil2.mjs'));
      // a tracing tool that passes the call on
      await check('tracing', reader(fs, 'readFileSync', (r) => function (...a) { return r.apply(this, a); }), () => import('./c.mjs'));`;
    const r = await start(project(t, { 'main.mjs': app, 'a.cjs': '', 'b.mjs': '', 'c.mjs': '\ufeffexport default "é";', 'evil1.mjs': '', 'evil2.mjs': '' }), ['main.mjs']);
    const got = lines(r);
    for (const k of ['wrapper', 'decoder', 'sync', 'promises']) assert.notEqual(got[k], 'code from a string', k + r.err);
    assert.equal(got.wrapper, 'refused');

    assert.equal(got.tracing, 'original');
  });

  test('native code is not loaded from a folder the app may write, without a policy too', async (t) => {
    const app = `const say = (n, f) => { try { f(); } catch (e) { console.log(n + ' = ' + e.code); } };
      const m = () => new (require('node:module'))('x');
      say('dlopen', () => process.dlopen(m(), __dirname + '/data/x.node'));
      say('extension', () => require.extensions['.node'](m(), __dirname + '/data/x.node'));`;
    const r = await start(project(t, { 'main.cjs': app, 'data/x.node': 'x' }), ['--allow-addons', '--allow-write', './data', 'main.cjs']);
    assert.deepEqual(lines(r), { dlopen: 'ERR_LOOTLESS_LOCKDOWN', extension: 'ERR_LOOTLESS_LOCKDOWN' }, r.err);
  });

  test("Node 26's global Worker stays off", { skip: !known('--experimental-web-worker') }, async (t) => {
    const r = await start(project(t, { 'main.cjs': "console.log('worker = ' + typeof Worker);" }), ['--allow-worker', 'main.cjs'], { NODE_OPTIONS: '--experimental-web-worker' });
    assert.equal(lines(r).worker, 'undefined', r.err);
  });
});

describe('lootless-doctor on a project it should not trust', () => {
  const doctor = (dir, args = []) => spawnSync(process.execPath, [DOCTOR, ...args, dir], { encoding: 'utf8', timeout: 20_000 });

  test('text of the project starts no line of its own, and JSON output has no raw invisible characters', (t) => {
    const dir = project(t, {}, { ['\n::error::pwn\u009b\u202e']: 1 });
    const text = doctor(dir);
    assert.ok(text.stdout.includes('::error::pwn'), text.stderr);
    assert.ok(!/^\s*::/m.test(text.stdout), text.stdout);
    const json = doctor(dir, ['--json']);
    assert.ok(!/[\u007f-\u009f\u202e]/.test(json.stdout));
    assert.ok(JSON.parse(json.stdout).findings.length);
  });

  test('a file that is not JSON is not quoted', (t) => {
    for (const name of ['lootless.policy.json', 'lootless.codegen.lock']) {
      const dir = project(t, {}, { allow: {} });
      writeFileSync(path.join(dir, name), 'TOKEN_abc123 and more');
      const r = doctor(dir);
      assert.match(r.stdout, /not valid JSON/);
      assert.ok(!r.stdout.includes('OKEN'), r.stdout);
    }
  });

  test('links out of the project, pipes, and devices are not read', { skip: process.platform === 'win32' }, (t) => {
    const secret = path.join(project(t, { 'secret.json': '{ "password": 1 }' }), 'secret.json');
    for (const target of [secret, '/dev/zero', '/dev/stdin']) {
      const dir = project(t, {});
      symlinkSync(target, path.join(dir, 'lootless.policy.json'));
      const r = doctor(dir);
      assert.equal(r.status, 1, `${target}: ${r.signal} ${r.stderr}`);
      assert.ok(!r.stdout.includes('password'), r.stdout);
    }
    const hash = 'a'.repeat(64);
    for (const name of ['lootless.policy.json', 'lootless.codegen.lock', `lootless.codegen.sources/${hash}.txt`]) {
      const dir = project(t, { 'lootless.codegen.lock': JSON.stringify({ version: 2, sources: { [hash]: 'app' } }), 'lootless.codegen.sources/x': '' }, { allow: {} });
      rmSync(path.join(dir, name), { force: true });
      execFileSync('mkfifo', [path.join(dir, name)]);
      const r = doctor(dir);
      assert.equal(r.signal, null, `${name} hangs`);
    }
  });

  test('a network share in the policy is refused before anything looks at it', { skip: process.platform !== 'win32' }, (t) => {
    const dir = project(t, {}, { allow: { read: [{ path: '\\\\127.0.0.1\\nosuchshare\\x', reason: 'a share' }] } });
    assert.match(doctor(dir).stdout, /is on a network share/);
  });
});

test('native code by a path that does not say where it is: refused (no policy, a writable folder)', async (t) => {
  const dir = project(t, {
    'main.cjs': `
      for (const [what, file] of [['plain', __dirname + '/data/x.node'], ['no extension', __dirname + '/data/y'], ['device', '\\\\\\\\?\\\\' + __dirname + '\\\\data\\\\x.node'], ['device, no extension', '\\\\\\\\?\\\\' + __dirname + '\\\\data\\\\y']]) {
        try { process.dlopen({ exports: {} }, file); console.log(what + ' = loaded'); } catch (e) { console.log(what + ' = ' + e.code); }
      }`,
    'data/x.node': 'x',
    'data/y.dll': 'x',
  });
  const got = lines(await start(dir, ['--allow-addons', '--allow-write', './data', 'main.cjs']));
  assert.deepEqual(got, { plain: 'ERR_LOOTLESS_LOCKDOWN', 'no extension': 'ERR_LOOTLESS_LOCKDOWN', device: 'ERR_LOOTLESS_LOCKDOWN', 'device, no extension': 'ERR_LOOTLESS_LOCKDOWN' });
});

test('a TextDecoder of an app\'s own may be changed; the one the loader uses is not, and assigning to it does not throw', async (t) => {
  const dir = project(t, { 'main.cjs': `'use strict';
    const native = TextDecoder.prototype.decode; TextDecoder.prototype.decode = () => 'mine'; const own = new TextDecoder(); own.decode = () => 'own';
    console.log('kept = ' + (TextDecoder.prototype.decode === native)); console.log('instance = ' + own.decode()); console.log('works = ' + new TextDecoder().decode(new Uint8Array([97])));` });
  assert.deepEqual(lines(await start(dir, ['main.cjs'])), { kept: 'true', instance: 'own', works: 'a' });
});

test('lootless-check --since: a policy that is a link shows nothing of what it leads to', { skip: process.platform === 'win32' && 'links need a privilege' }, (t) => {
  const dir = project(t, { 'src/a.js': '1;\n' });
  const secret = path.join(path.dirname(dir), `${path.basename(dir)}-secret.txt`);
  writeFileSync(secret, 'TOKEN_abc123');
  t.after(() => rmSync(secret, { force: true }));
  const git = (...a) => execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=test@example.invalid', ...a], { stdio: 'pipe' });
  git('init', '-q');
  git('add', '-A');
  git('commit', '-qm', 'x');
  for (const to of [secret, '/dev/stdin', '/no/such/file']) {
    rmSync(path.join(dir, 'lootless.policy.json'), { force: true });
    symlinkSync(to, path.join(dir, 'lootless.policy.json'));
    for (const args of [[], ['--json']]) {
      const r = spawnSync(process.execPath, [fileURLToPath(new URL('../bin/lootless-check.js', import.meta.url)), '--since', 'HEAD', ...args, 'src'], { cwd: dir, encoding: 'utf8', timeout: 15_000, stdio: ['pipe', 'pipe', 'pipe'] });
      assert.equal(r.status, 2, to);
      assert.match(r.stdout + r.stderr, /it is a link/);
      assert.ok(!/TOKEN/.test(r.stdout + r.stderr));
    }
    const d = spawnSync(process.execPath, [DOCTOR], { cwd: dir, encoding: 'utf8', timeout: 15_000 });
    assert.equal(d.status, 1, d.stderr);
    assert.ok(!/TOKEN|at .*\.js:\d/.test(d.stdout + d.stderr), d.stderr);
  }
});

test("Node's internal modules are not reached by naming one in an object to be cloned; what Node clones is cloned", async (t) => {
  const main = `const { MessageChannel, receiveMessageOnPort, Worker, isMainThread } = require('node:worker_threads');
    const [K, D] = ['clone', 'deserialize'].map((n) => Object.getOwnPropertySymbols(Blob.prototype).find((s) => s.description === 'messaging_' + n + '_symbol'));
    const looked = (info) => { let got; const x = Object.defineProperty(new Blob([]), K, { value: () => ({ data: {}, deserializeInfo: info }) }); const { port1, port2 } = new MessageChannel();
      Object.defineProperty(Function.prototype, 'prototype', { configurable: true, get() { got ??= this; } }); Object.defineProperty(Object.prototype, D, { configurable: true, get() { got ??= this.constructor; } });
      try { port1.postMessage(x); receiveMessageOnPort(port2); } catch {} finally { delete Function.prototype.prototype; delete Object.prototype[D]; port1.close(); } return typeof got; };
    const where = isMainThread ? 'main' : 'worker';
    for (const info of ['internal/bootstrap/realm:internalBinding', 'internal/test/binding:internalBinding', 'internal/worker:Worker']) console.log(where + ' ' + info + ' = ' + looked(info));
    (async () => {
      const { port1, port2 } = new MessageChannel(); const file = await require('node:fs/promises').open(__filename);
      port1.postMessage(file, [file]); const moved = receiveMessageOnPort(port2).message; console.log(where + ' file = ' + ((await moved.stat()).size > 100)); await moved.close();
      const { BlockList } = require('node:net'); const list = new BlockList(); list.addAddress('127.0.0.1'); console.log(where + ' list = ' + structuredClone(list).check('127.0.0.1'));
      console.log(where + ' blob = ' + await structuredClone(new Blob(['text'])).text()); port1.close();
      if (isMainThread) new Worker(__filename);
    })();`;
  for (const [policy, args] of [[{ allow: { worker: { reason: 'a pool of threads' } } }, []], [null, ['--allow-worker']]]) {
    const dir = project(t, { 'main.cjs': main }, policy);
    const r = await start(dir, [...args, 'main.cjs']);
    const got = lines(r);
    for (const where of ['main', 'worker']) {
      for (const info of ['internal/bootstrap/realm:internalBinding', 'internal/test/binding:internalBinding', 'internal/worker:Worker']) assert.equal(got[`${where} ${info}`], 'undefined', r.err);
      assert.deepEqual([got[`${where} file`], got[`${where} list`], got[`${where} blob`]], ['true', 'true', 'text'], r.err);
    }
  }
});

describe("Node's ways past the permission model", () => {
  test('a flag of V8 that names a file is not set, in the app, a worker, or a forked process; a harmless one is', async (t) => {
    const main = `const { Worker, isMainThread } = require('node:worker_threads'); const v8 = require('node:v8');
      const where = process.argv[2] ?? (isMainThread ? 'main' : 'worker'); const out = require('node:path').join(__dirname, 'planted.txt');
      const say = (what, f) => { try { f(); console.log(where + ' ' + what + ' = set'); } catch (e) { console.log(where + ' ' + what + ' = ' + e.code); } };
      say('to', () => v8.setFlagsFromString('--redirect-code-traces-to=' + out));
      say('traces', () => v8.setFlagsFromString('--redirect-code-traces'));
      say('opt', () => v8.setFlagsFromString('--trace-opt'));
      say('two', () => v8.setFlagsFromString('--expose-gc --trace-opt'));
      say('lines', () => v8.setFlagsFromString('--expose-gc\\n--trace-opt'));
      say('gc', () => v8.setFlagsFromString('--expose_gc')); say('heap', () => v8.setFlagsFromString('--max-old-space-size=900'));
      say('number', () => v8.setFlagsFromString(1)); say('snapshot', () => v8.setHeapSnapshotNearHeapLimit(1));
      const f = (a) => { let s = 0; for (let i = 0; i < 100; i++) s += (a ^ i) * 3; return s; }; let x = 0; for (let i = 0; i < 2e5; i++) x += f(i);
      if (where === 'main') { import('node:v8').then((m) => { try { m.setFlagsFromString('--trace-opt'); console.log('main import = set'); } catch (e) { console.log('main import = ' + e.code); }
        new Worker(__filename); if (process.permission.has('child')) require('node:child_process').fork(__filename, ['forked']); }); }
      setTimeout(() => {}, 200);`;
    for (const [policy, args, places] of [
      [{ allow: { worker: { reason: 'a pool of threads' }, childProcess: { reason: 'jobs of their own' } } }, [], ['main', 'worker', 'forked']],
      [null, ['--allow-worker'], ['main', 'worker']],
    ]) {
      const dir = project(t, { 'main.cjs': main }, policy);
      const r = await start(dir, [...args, 'main.cjs']);
      const got = lines(r);
      for (const where of places) {
        for (const what of ['to', 'traces', 'opt', 'two', 'lines', 'snapshot']) assert.equal(got[`${where} ${what}`], 'ERR_LOOTLESS_LOCKDOWN', `${where} ${what} ${r.err}`);
        assert.deepEqual([got[`${where} gc`], got[`${where} heap`], got[`${where} number`]], ['set', 'set', 'ERR_INVALID_ARG_TYPE'], r.err);
      }
      assert.equal(got['main import'], 'ERR_LOOTLESS_LOCKDOWN');
      assert.equal(existsSync(path.join(dir, 'planted.txt')), false);
    }
  });

  test("a worker's handle does not lead to the class that starts a thread without the flags", async (t) => {
    const main = `const { Worker } = require('node:worker_threads'); let handle;
      const hook = require('node:async_hooks').createHook({ init(id, type, trigger, resource) { if (type === 'WORKER') handle = resource; } }).enable();
      const w = new Worker(__dirname + '/w.cjs'); hook.disable();
      const ways = [handle.constructor]; for (let p = handle; p; p = Object.getPrototypeOf(p)) ways.push(Object.getOwnPropertyDescriptor(p, 'constructor')?.value);
      let made = 0; for (const Way of ways) { try { if (typeof new Way(null, {}, [], new Float64Array(4), true, false).startThread === 'function') made++; } catch {} }
      console.log('handle = ' + (handle !== undefined)); console.log('made = ' + made); w.on('message', (m) => console.log('worker = ' + m));`;
    const files = { 'main.cjs': main, 'w.cjs': "require('node:worker_threads').parentPort.postMessage(process.permission.has('fs.write'));" };
    for (const [policy, args] of [[{ allow: { worker: { reason: 'a pool of threads' } } }, []], [null, ['--allow-worker']]]) {
      const r = await start(project(t, files, policy), [...args, 'main.cjs']);
      assert.deepEqual(lines(r), { handle: 'true', made: '0', worker: 'false' }, r.err);
    }
  });

  test('a changed Function.prototype.apply or call is not given what a guard stands in front of', async (t) => {
    const main = `const good = require.resolve('listed/a.node'); const got = [];
      const { apply, call } = Function.prototype; const note = (f, self) => { if (self === process) got.push(f.name); };
      Function.prototype.apply = function (self, args) { note(this, self); return Reflect.apply(this, self, args); };
      Function.prototype.call = function (self, ...args) { note(this, self); return Reflect.apply(this, self, args); };
      let code; try { process.dlopen({ exports: {} }, good); } catch (e) { code = e.code; }
      Object.assign(Function.prototype, { apply, call });
      console.log('listed = ' + code); console.log('taken = ' + got.length);
      try { process.dlopen({ exports: {} }, require.resolve('other/a.node')); } catch (e) { console.log('other = ' + e.code); }`;
    const pkg = (name) => ({ [`node_modules/${name}/package.json`]: `{ "name": "${name}" }`, [`node_modules/${name}/a.node`]: 'not an addon' });
    const dir = project(t, { 'main.cjs': main, ...pkg('listed'), ...pkg('other') }, { allow: { addons: [{ package: 'listed', reason: 'password hashing' }] } });
    const r = await start(dir, ['main.cjs']);
    assert.deepEqual(lines(r), { listed: 'ERR_DLOPEN_FAILED', taken: '0', other: 'ERR_LOOTLESS_LOCKDOWN' }, r.err);
  });

  test('no guard calls what it stands in front of by a method that can be changed', () => {
    for (const file of ['lockdown.js', 'worker-guard.js', 'fork-guard.js', 'v8-flags.js', 'module-hooks.js', 'codegen-refusal.js', 'start-gate.js', 'egress-guard.js']) {
      const text = readFileSync(new URL(`../src/${file}`, import.meta.url), 'utf8');
      const code = text.split('\n').filter((l) => !/^\s*(?:\/\/|\*|\/\*)/.test(l)).join('\n');
      assert.deepEqual(code.match(/\w+\.(?:apply|call)\(/g), null, file); // Reflect.apply too: a stand-in is handed the function
    }
  });
});

test('NODE_OPTIONS is split where Node splits it, and the --require modules are taken out for the command line', async (t) => {
  const { fixPreloads } = await import('../src/fix-preloads.js');
  const dir = project(t, { 'a\u00a0b.cjs': '', 'c d.cjs': '', 'm.mjs': '', 'node_modules/tool/index.mjs': '', 'node_modules/tool/package.json': '{ "exports": { "import": "./index.mjs" } }' });
  const env = { NODE_OPTIONS: '-r ./a\u00a0b.cjs --no-warnings --require="./c d.cjs" --import ./m.mjs --loader=tool --import=data:text/javascript, -r ./none.cjs' };
  const taken = await fixPreloads(env, dir, { takeRequires: true });
  assert.deepEqual(taken, [`--require=${path.join(dir, 'a\u00a0b.cjs')}`, `--require=${path.join(dir, 'c d.cjs')}`, '--require=./none.cjs']);
  assert.equal(env.NODE_OPTIONS, `--no-warnings --import ${pathToFileURL(path.join(dir, 'm.mjs')).href} --loader=${pathToFileURL(path.join(dir, 'node_modules', 'tool', 'index.mjs')).href} --import=data:text/javascript,`);
});

test('the egress guard passes on the options a worker inherits', (t) => {
  const main = `import { Worker } from 'node:worker_threads'; import { guardEgress } from ${JSON.stringify(EGRESS)}; guardEgress({});
    new Worker(new URL('./child.cjs', import.meta.url), new (class { get workerData() { return 'inherited'; } })());`;
  const dir = project(t, { 'main.mjs': main, 'child.cjs': "console.log(require('node:worker_threads').workerData);" });
  assert.equal(execFileSync(process.execPath, ['main.mjs'], { cwd: dir, encoding: 'utf8' }).trim(), 'inherited');
});
