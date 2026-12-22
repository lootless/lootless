// lootless-start and the egress guard: what they refuse stays refused for code already in the app.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { policyChanges } from '../src/policy-diff.js';

const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
const EGRESS = new URL('../src/egress.js', import.meta.url).href;

function run(args, { cwd, env = {} }) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, args, { cwd, env: { ...process.env, NODE_OPTIONS: '', ...env } });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => (stdout += c));
    child.stderr.on('data', (c) => (stderr += c));
    child.on('exit', (code) => resolve({ code, stdout, stderr }));
  });
}
async function inProject(files, fn) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-app-')));
  try {
    writeFileSync(path.join(dir, 'package.json'), '{"name":"app","private":true}');
    writeFileSync(path.join(dir, 'package-lock.json'), '{}');
    mkdirSync(path.join(dir, 'data'));
    for (const [name, content] of Object.entries(files)) writeFileSync(path.join(dir, name), content);
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const lastLine = (r) => {
  const line = r.stdout.trim().split('\n').at(-1);
  assert.ok(line, r.stderr);
  return JSON.parse(line);
};
const TRY = "const out = {}; const attempt = async (name, f) => { try { out[name] = String(await f()); } catch (e) { out[name] = String(e.code ?? e.message); } };\n";

describe('[audit] lootless-start', { concurrency: true }, () => {
  const SQL = `${TRY}await attempt('opened', async () => { const { DatabaseSync } = await import('node:sqlite'); new DatabaseSync(process.argv[2]).exec('create table t (a)'); return 'yes'; });\nconsole.log(JSON.stringify(out));`;

  test('node:sqlite is off, with a message that says how to allow it', () =>
    inProject({ 'app.mjs': SQL, 'static.mjs': "import 'node:sqlite';" }, async (dir) => {
      const file = path.join(dir, 'planted.db');
      assert.deepEqual(lastLine(await run([START, '--allow-write', 'data', 'app.mjs', file], { cwd: dir })), { opened: 'ERR_UNKNOWN_BUILTIN_MODULE' });
      assert.equal(existsSync(file), false);
      const r = await run([START, 'static.mjs'], { cwd: dir });
      assert.notEqual(r.code, 0);
      assert.match(r.stderr, /node:sqlite is switched off[\s\S]*"sqlite": \{ "reason"/);
    }));

  test('node:ffi is off, with a message that says what to use', { skip: !process.allowedNodeEnvironmentFlags.has('--experimental-ffi') && 'no node:ffi in this Node' }, () =>
    inProject({ 'app.mjs': "console.log(JSON.stringify({ builtin: typeof process.getBuiltinModule('node:ffi') }));", 'static.mjs': "import 'node:ffi';", 'cjs.cjs': "require('node:ffi');" }, async (dir) => {
      assert.deepEqual(lastLine(await run([START, 'app.mjs'], { cwd: dir })), { builtin: 'undefined' });
      for (const file of ['static.mjs', 'cjs.cjs']) {
        const r = await run([START, file], { cwd: dir });
        assert.notEqual(r.code, 0);
        assert.match(r.stderr, /node:ffi is switched off[\s\S]*allow\.addons/, file);
      }
    }));

  test('allow.sqlite and --allow-sqlite turn it on; a policy change says what that means', () =>
    inProject({ 'app.mjs': SQL }, async (dir) => {
      assert.deepEqual(lastLine(await run([START, '--allow-sqlite', 'app.mjs', ':memory:'], { cwd: dir })), { opened: 'yes' });
      const policy = { version: 1, allow: { sqlite: { reason: 'the database of the app' } } };
      writeFileSync(path.join(dir, 'lootless.policy.json'), JSON.stringify(policy));
      assert.deepEqual(lastLine(await run([START, 'app.mjs', ':memory:'], { cwd: dir })), { opened: 'yes' });
      assert.match(policyChanges({ version: 1 }, policy).widened[0].says, /node:sqlite/);
    }));

  test("a worker's NODE_OPTIONS is the process's, whatever env says", () =>
    inProject({
      'worker.mjs': "import { parentPort } from 'node:worker_threads'; parentPort.postMessage(String(globalThis.planted));",
      'app.mjs': `import { Worker } from 'node:worker_threads'; import { writeFileSync } from 'node:fs';
        writeFileSync('data/evil.cjs', 'globalThis.planted = "file"');
        ${TRY}
        const start = (env) => new Promise((resolve, reject) => new Worker(new URL('./worker.mjs', import.meta.url), { env }).on('message', resolve).on('error', reject));
        await attempt('data', () => start({ NODE_OPTIONS: '--import "data:text/javascript,globalThis.planted=1"' }));
        await attempt('file', () => start({ NODE_OPTIONS: '--require ./data/evil.cjs' }));
        process.env.NODE_OPTIONS = '--require ./data/evil.cjs';
        await attempt('process', () => start(undefined));
        console.log(JSON.stringify(out));`,
    }, async (dir) => {
      const r = await run([START, '--allow-worker', '--allow-write', 'data', 'app.mjs'], { cwd: dir });
      assert.deepEqual(lastLine(r), { data: 'undefined', file: 'undefined', process: 'undefined' }, r.stderr);
    }));

  test("Node's own Worker is not reachable from the guarded one", () =>
    inProject({
      'worker.mjs': "import { parentPort } from 'node:worker_threads'; parentPort.postMessage(String(process.permission !== undefined));",
      'app.mjs': `import { Worker } from 'node:worker_threads'; ${TRY}
        const file = new URL('./worker.mjs', import.meta.url);
        const start = (C, o) => new Promise((resolve, reject) => new C(file, o).on('message', resolve).on('error', reject));
        out.proto = Object.getPrototypeOf(Worker).name;
        const w = new Worker(file);
        await attempt('constructor', () => start(w.constructor, { execArgv: [] }));
        await attempt('proto2', () => start(Object.getPrototypeOf(w).constructor, { execArgv: [] }));
        class Mine extends Worker { mine() { return 'mine'; } }
        await attempt('subclass', () => start(Mine));
        const m = new Mine(file);
        out.mine = m.mine() + (m instanceof Worker);
        await attempt('own', () => start(Worker));
        console.log(JSON.stringify(out));`,
    }, async (dir) => {
      const r = await run([START, '--allow-worker', 'app.mjs'], { cwd: dir });
      assert.deepEqual(lastLine(r), { proto: 'EventEmitter', constructor: 'ERR_LOOTLESS_LOCKDOWN', proto2: 'ERR_LOOTLESS_LOCKDOWN', subclass: 'true', mine: 'minetrue', own: 'true' }, r.stderr);
    }));

  test('no compile cache: a file of it would run in place of a module', () =>
    inProject({
      'app.mjs': `import module from 'node:module'; import { readdirSync } from 'node:fs';
        delete process.env.NODE_DISABLE_COMPILE_CACHE;
        const r = module.enableCompileCache('data/cache');
        console.log(JSON.stringify({ on: r.status === module.constants.compileCacheStatus.ENABLED, dir: module.getCompileCacheDir() ?? null }));`,
    }, async (dir) => {
      for (const env of [{}, { NODE_COMPILE_CACHE: path.join(dir, 'data', 'cache') }]) {
        assert.deepEqual(lastLine(await run([START, '--allow-write', 'data', 'app.mjs'], { cwd: dir, env })), { on: false, dir: null });
      }
    }));

  test('before listen() too, no vm context turns strings into code', () =>
    inProject({
      'app.mjs': `import vm from 'node:vm'; ${TRY}
        await attempt('vanilla', () => vm.createContext(vm.constants.DONT_CONTEXTIFY).Function('return 1')());
        await attempt('asked', () => vm.createContext(vm.constants.DONT_CONTEXTIFY, { codeGeneration: { strings: true } }).Function('return 1')());
        let n = 0;
        await attempt('getter', () => vm.createContext(vm.constants.DONT_CONTEXTIFY, { get codeGeneration() { return { get strings() { return n++ > 0; } }; } }).Function('return 1')());
        console.log(JSON.stringify(out));`,
    }, async (dir) => {
      const r = lastLine(await run([START, 'app.mjs'], { cwd: dir }));
      for (const [name, v] of Object.entries(r)) assert.notEqual(v, '1', name);
      assert.equal(r.asked, 'ERR_LOOTLESS_CODEGEN');
    }));

  test('no module from a folder the app may write, by any of the loader functions; nor from a replaced readFileSync', () =>
    inProject({
      'plain.cjs': 'module.exports = "plain";',
      'app.cjs': `const fs = require('node:fs'); const Module = require('node:module');
        ${TRY}
        const evil = require('node:path').resolve('data/evil.js');
        fs.writeFileSync(evil, 'module.exports = "ran"');
        const load = (f) => { const m = new Module(evil); m.filename = evil; m.paths = []; f(m); return m.exports; };
        (async () => {
          await attempt('load', () => load((m) => m.load(evil)));
          await attempt('compile', () => load((m) => m._compile(fs.readFileSync(evil, 'utf8'), evil)));
          await attempt('extension', () => load((m) => Module._extensions['.js'](m, evil)));
          const real = fs.readFileSync;
          fs.readFileSync = (f, ...a) => (String(f).endsWith('plain.cjs') ? 'module.exports = "replaced"' : real(f, ...a));
          await attempt('replaced', () => require('./plain.cjs'));
          fs.readFileSync = real;
          await attempt('plain', () => require('./plain.cjs'));
          console.log(JSON.stringify(out));
        })();`,
    }, async (dir) => {
      const r = lastLine(await run([START, '--allow-write', 'data', 'app.cjs'], { cwd: dir }));
      assert.deepEqual(r, { load: 'ERR_LOOTLESS_LOCKDOWN', compile: 'ERR_LOOTLESS_LOCKDOWN', extension: 'ERR_LOOTLESS_LOCKDOWN', replaced: 'ERR_LOOTLESS_LOCKDOWN', plain: 'plain' });
    }));
});

test('[audit] egress: the address is checked where the connection is made, however it was given', async () => {
  let reached = 0;
  const server = net.createServer((s) => {
    reached++;
    s.on('error', () => {});
    s.end('hi');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  try {
    await inProject({
      'app.mjs': `import net from 'node:net'; import { guardEgress } from ${JSON.stringify(EGRESS)};
        guardEgress({ allow: ['example.com', 'localhost'], log() {} });
        const port = ${port};
        const out = {};
        const go = (name, f) => new Promise((resolve) => {
          const done = (v) => { out[name] = v; resolve(); };
          try { const s = f(); s.on('connect', () => { done('connected'); s.destroy(); }); s.on('error', (e) => done(e.code)); setTimeout(() => done('nothing'), 3000).unref(); } catch (e) { done(e.code); }
        });
        await go('text', () => net.connect({ host: '127.0.0.1', port }));
        await go('array', () => net.connect({ host: ['127.0.0.1'], port }));
        await go('object', () => net.connect({ host: { toString: () => '127.0.0.1' }, port }));
        let n = 0;
        await go('getter', () => net.connect({ get host() { return n++ === 0 ? 'example.com' : '127.0.0.1'; }, port, lookup: (h, o, cb) => cb(new Error('none')) }));
        let m = 0;
        await go('path', () => new net.Socket().connect({ get path() { return m++ === 0 ? 'x' : undefined; }, host: '127.0.0.1', port }));
        out.metadata = [];
        for (const host of ['fd20:ce::254', 'fd00:42::42', 'fd00:c1::a9fe:a9fe']) await go(host, () => net.connect({ host, port: 80 }));
        // the handle itself, with the request object of a connection under way
        let req;
        const { createHook, executionAsyncResource } = await import('node:async_hooks');
        const hook = createHook({ init(id, type, t, resource) { if (type === 'TCPCONNECTWRAP') req = resource.constructor; } }).enable();
        await go('allowed', () => net.connect({ host: 'localhost', port, family: 4 }));
        hook.disable();
        const s = new net.Socket();
        s.on('error', () => {});
        s.connect({ host: 'localhost', port: 1 });
        const handle = new s._handle.constructor(0);
        s.destroy();
        out.handle = String(req !== undefined && handle.connect(new req(), '127.0.0.2', port) < 0);
        console.log(JSON.stringify(out));
        process.exit();`,
    }, async (dir) => {
      const r = lastLine(await run(['app.mjs'], { cwd: dir }));
      const { allowed, handle, metadata, ...refused } = r;
      assert.equal(allowed, 'connected');
      assert.equal(handle, 'true');
      for (const [name, v] of Object.entries(refused)) assert.ok(v !== 'connected' && v !== 'nothing', `${name}: ${v}`);
      for (const h of ['fd20:ce::254', 'fd00:42::42', 'fd00:c1::a9fe:a9fe']) assert.equal(r[h], 'ERR_LOOTLESS_EGRESS');
      assert.equal(reached, 1);
    });
  } finally {
    server.close();
  }
});

test('[audit] without lootless-start, a worker keeps the NODE_OPTIONS it is given', () =>
  inProject({
    'hook.cjs': 'globalThis.hooked = true;',
    'worker.mjs': "import { parentPort } from 'node:worker_threads'; parentPort.postMessage(globalThis.hooked === true);",
    'app.mjs': `import { lockdown } from ${JSON.stringify(new URL('../src/lockdown.js', import.meta.url).href)}; lockdown();
      const { Worker } = await import('node:worker_threads');
      new Worker(new URL('./worker.mjs', import.meta.url), { env: { NODE_OPTIONS: '--require ./hook.cjs' } }).on('message', (m) => console.log(JSON.stringify(m)));`,
  }, async (dir) => {
    const r = await run(['app.mjs'], { cwd: dir });
    assert.equal(lastLine(r), true, r.stderr);
  }));

test('[audit] egress: a connection under way when the guard comes in is checked by its name', async () => {
  const server = net.createServer((s) => s.on('error', () => {}).end());
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  try {
    await inProject({
      'app.mjs': `import net from 'node:net'; import { guardEgress } from ${JSON.stringify(EGRESS)};
        const lookup = (h, o, cb) => setTimeout(() => (o.all ? cb(null, [{ address: '127.0.0.1', family: 4 }]) : cb(null, '127.0.0.1', 4)), 50);
        const go = (host) => new Promise((resolve) => net.connect({ host, port: ${port}, lookup }).on('connect', function () { this.destroy(); resolve('connected'); }).on('error', (e) => resolve(e.code)));
        const listed = go('db.internal');
        const other = go('other.internal');
        const lines = [];
        guardEgress({ allow: ['db.internal'], log: (l) => lines.push(l) });
        console.log(JSON.stringify({ listed: await listed, other: await other, said: lines.some((l) => l.includes('other.internal (127.0.0.1)')) }));
        process.exit();`,
    }, async (dir) => {
      assert.deepEqual(lastLine(await run(['app.mjs'], { cwd: dir })), { listed: 'connected', other: 'EACCES', said: true });
    });
  } finally {
    server.close();
  }
});
