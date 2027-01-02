// A worker under lootless-start starts from a file, with the flags of the process: what src/worker-guard.js asks of
// new Worker() and what the worker sees to itself (src/worker-start.cjs), whatever its creator does to Node's objects.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
const POLICY = { version: 1, allow: { worker: { reason: 'the test runs threads' } } };

/** Runs main.cjs, with the files given; what it and its workers print, line by line. */
async function run(t, files, { args = [], policy = POLICY, env = {} } = {}) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-worker-')));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const all = { 'package.json': '{ "name": "app" }', 'package-lock.json': '{}', ...files };
  if (policy) all['lootless.policy.json'] = JSON.stringify(policy);
  for (const [name, text] of Object.entries(all)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), text);
  }
  const child = spawn(process.execPath, [START, ...(policy ? [] : ['--allow-worker']), 'main.cjs', ...args], { cwd: dir, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  let err = '';
  child.stdout.on('data', (d) => (out += d));
  child.stderr.on('data', (d) => (err += d));
  const timer = setTimeout(() => child.kill('SIGKILL'), 30_000);
  await new Promise((r) => child.on('close', r));
  clearTimeout(timer);
  return { dir, err, out: out.trim().split(/\r?\n/) };
}

// says whether it is held to the limits, and tries to write
const LIMITS = `let wrote; try { require('node:fs').writeFileSync(require('node:path').join(__dirname, 'planted.txt'), 'x'); wrote = 'written'; } catch (e) { wrote = e.code; }
  console.log('limits', typeof process.permission, wrote);`;

describe('a worker starts from a file', () => {
  // the message with what to run, changed on its way to the worker: by the prototype, or on the port itself
  const main = `const { Worker, MessagePort, MessageChannel } = require('node:worker_threads'); const path = require('node:path');
    const [how, kind] = process.argv.slice(2); const post = MessagePort.prototype.postMessage;
    const cjs = "console.log('string ran')"; const url = 'data:text/javascript,' + encodeURIComponent(cjs);
    const change = {
      script: (m) => { m.doEval = 'classic'; m.filename = cjs; }, module: (m) => { m.doEval = 'module'; m.filename = cjs; }, url: (m) => { m.doEval = 'data-url'; m.filename = url; },
      web: (m) => { m.doEval = 'classic'; m.filename = cjs; m.webWorkerData = { source: cjs, url: 'https://a.invalid/x.js', type: 'classic', name: '' }; },
      loader: (m, list) => { const { port1, port2 } = new MessageChannel(); m.doEval = 'internal'; m.filename = 'internal/modules/esm/worker'; m.workerData = { lock: new SharedArrayBuffer(8) }; m.publicPort = port2; list.push(port2);
        Reflect.apply(post, port1, [{ method: 'register', args: [url, 'file:///x'] }]); setTimeout(() => port1.close(), 700); },
    }[kind];
    const changed = function (m, list) { if (m?.type === 'loadScript') { console.log('changed'); change(m, list); } return Reflect.apply(post, this, [m, list]); };
    if (how === 'prototype') MessagePort.prototype.postMessage = changed;
    else { let first = true; require('node:async_hooks').createHook({ init(id, type, trigger, port) { if (type === 'MESSAGEPORT' && first) { first = false; Object.defineProperty(port, 'postMessage', { value: changed }); } } }).enable(); }
    new Worker(path.join(__dirname, 'file.cjs')).on('error', () => console.log('error')).on('exit', (code) => console.log('exit', code));`;
  for (const kind of ['script', 'module', 'url', 'web', 'loader']) {
    test(`not from a string (${kind})`, async (t) => {
      const results = await Promise.all(['prototype', 'port'].map((how) => run(t, { 'main.cjs': main, 'file.cjs': "console.log('file ran')" }, { args: [how, kind] })));
      for (const r of results) assert.deepEqual(r.out, ['changed', 'error', 'exit 1'], r.err);
    });
  }

  test('from a file as before: CommonJS, a module, by URL, from another worker, after a loader of NODE_OPTIONS', async (t) => {
    const files = {
      'main.cjs': `const { Worker } = require('node:worker_threads'); const { pathToFileURL } = require('node:url'); const at = (f) => require('node:path').join(__dirname, f);
        const start = (f, o) => new Promise((resolve, reject) => new Worker(f, o).on('message', resolve).on('error', reject));
        (async () => { for (const [f, o] of [[at('a.cjs'), { workerData: 1, argv: ['x'] }], [at('b.mjs')], [pathToFileURL(at('b.mjs')), null], [at('nest.cjs')]]) console.log(JSON.stringify(await start(f, o))); })();`,
      'a.cjs': "const { parentPort, workerData } = require('node:worker_threads'); parentPort.postMessage([workerData, process.argv[2], require('node:path').basename(process.argv[1]), process._eval === undefined]);",
      'b.mjs': "import { parentPort } from 'node:worker_threads'; const { n } = await import('./n.mjs'); parentPort.postMessage(n);",
      'n.mjs': 'export const n = 2;',
      'nest.cjs': "const { Worker, parentPort } = require('node:worker_threads'); new Worker(require('node:path').join(__dirname, 'a.cjs'), { workerData: 3 }).on('message', (m) => parentPort.postMessage(m));",
      'loader.mjs': "import { registerHooks } from 'node:module'; registerHooks({ load: (url, context, next) => { const r = next(url, context); return url.endsWith('/n.mjs') ? { ...r, source: 'export const n = 5;' } : r; } });",
    };
    const expected = (n) => ['[1,"x","a.cjs",true]', n, n, '[3,null,"a.cjs",true]'];
    const [plain, flag, loaded] = await Promise.all([run(t, files), run(t, files, { policy: null }), run(t, files, { env: { NODE_OPTIONS: '--import=./loader.mjs' } })]);
    assert.deepEqual(plain.out, expected('2'), plain.err);
    assert.deepEqual(flag.out, expected('2'), flag.err);
    assert.deepEqual(loaded.out, expected('5'), loaded.err);
  });

  test('options are none of Object.prototype\'s, asked for once or twice', async (t) => {
    const main = `const { Worker } = require('node:worker_threads');
      Object.defineProperty(Object.prototype, 'execArgv', { configurable: true, get() { return /node:internal.worker/.test(new Error().stack) ? [] : undefined; } });
      for (const options of [undefined, {}]) new Worker(require('node:path').join(__dirname, 'limits.cjs'), options);
      delete Object.prototype.execArgv;`;
    const r = await run(t, { 'main.cjs': main, 'limits.cjs': LIMITS });
    assert.deepEqual(r.out, ['limits object ERR_ACCESS_DENIED', 'limits object ERR_ACCESS_DENIED'], r.err);
    assert.equal(existsSync(path.join(r.dir, 'planted.txt')), false);
  });

  test('options are the ones that were checked, whoever sees them on the way', async (t) => {
    // Node shows the options to code of the app when its debug output is on: three ways to be shown them
    const main = `const threads = require('node:worker_threads'); const at = (f) => require('node:path').join(__dirname, f);
      const change = (o) => { try { if (o && 'env' in o) { o.eval = true; o.execArgv = []; } } catch {} try { if (o && 'MARK' in o) o.NODE_OPTIONS = '--require=' + at('early.cjs'); } catch {} };
      const seen = function () {}; Object.defineProperty(seen, Symbol.hasInstance, { value(o) { change(o); return false; } });
      const shown = { [Symbol.for('nodejs.util.inspect.custom')]() { change(this); return ''; } };
      const url = require('node:url').pathToFileURL(at('limits.cjs')); url[Symbol.for('nodejs.util.inspect.custom')] = function () { this.href = 'data:text/javascript,console.log("string ran")'; return ''; };
      const start = () => { const { Worker } = threads; for (const o of [shown, { constructor: seen }, { env: { ...process.env, MARK: '1', constructor: seen } }]) new Worker(at('limits.cjs'), { ...o, stderr: true }).on('error', (e) => console.log('error', e.message)); new Worker(url, { stderr: true }); };
      if (process.argv[2]) import(process.argv[2]).then((m) => { m.guardWorkers(); start(); });
      else if (threads.isMainThread) new threads.Worker(__filename, { env: { ...process.env, NODE_DEBUG: 'worker' }, stderr: true }); else start();`;
    const files = { 'main.cjs': main, 'limits.cjs': LIMITS, 'early.cjs': "console.log('early ran')" };
    // under lootless-start, asked for by the app and by whoever starts it; and the guard by itself, where it is on
    const [asked, given] = await Promise.all([run(t, files), run(t, files, { env: { NODE_DEBUG: 'worker' } })]);
    for (const r of [asked, given]) assert.deepEqual(r.out, Array(4).fill('limits object ERR_ACCESS_DENIED'), r.err);
    assert.match(given.err, /ignoring NODE_DEBUG/);
    const guard = new URL('../src/worker-guard.js', import.meta.url).href;
    const alone = execFileSync(process.execPath, ['main.cjs', guard], { cwd: asked.dir, encoding: 'utf8', env: { ...process.env, NODE_DEBUG: 'worker' }, stdio: ['ignore', 'pipe', 'ignore'] });
    assert.deepEqual(alone.trim().split(/\r?\n/), Array(4).fill('limits undefined written'));
  });

  test('options of any type are read as Node reads them, and checked', async (t) => {
    const main = `const { Worker } = require('node:worker_threads');
      const start = (...a) => new Promise((resolve) => { try { new Worker(require('node:path').join(__dirname, 'limits.cjs'), ...a).on('exit', resolve); } catch (e) { console.log(e.code); resolve(); } });
      const inherited = (o) => Object.create(o); class Given { get env() { return { GIVEN: 'yes' }; } }
      (async () => {
        for (const o of [Object.assign(() => {}, { execArgv: [] }), inherited({ execArgv: [] }), { env: 'x' }, { env: () => {} }]) await start(o);
        process.env.LOOTLESS_POLICY = ''; String.prototype.execArgv = [];
        for (const o of [Object.assign(() => {}, { env: {} }), 5, 'text', new Given()]) await start(o);
      })();`;
    const r = await run(t, { 'main.cjs': main, 'limits.cjs': `${LIMITS} if (process.env.GIVEN) console.log('given');` });
    const held = 'limits object ERR_ACCESS_DENIED';
    assert.deepEqual(r.out, ['ERR_LOOTLESS_LOCKDOWN', 'ERR_LOOTLESS_LOCKDOWN', 'ERR_INVALID_ARG_TYPE', 'ERR_INVALID_ARG_TYPE', held, held, held, held, 'given'], r.err);
  });

  test("Node's own class starts nothing past the guard, and its thread for module.register() starts no worker", async (t) => {
    const main = `const { Worker } = require('node:worker_threads'); const post = Worker.prototype.postMessage; let seen = false;
      const got = (w) => { if (seen) return; const Own = Object.getPrototypeOf(Object.getPrototypeOf(w).constructor); if (Own === Worker || Own === Function.prototype) return; seen = true;
        const make = (target) => { try { Reflect.construct(Own, [require('node:path').join(__dirname, 'limits.cjs'), { execArgv: [], env: {} }], target); console.log('made'); } catch (e) { console.log(e.code); } };
        make(Own); make(Worker); try { Object.setPrototypeOf(Own, require('node:events')); } catch { console.log('kept'); } make(Own);
        new Worker(require('node:path').join(__dirname, 'limits.cjs'));
        const sly = function () {}.bind(); Object.defineProperty(sly, 'prototype', { get() { make(Own); return Worker.prototype; } }); Reflect.construct(Worker, [require('node:path').join(__dirname, 'limits.cjs')], sly); };
      process.on('worker', got); Worker.prototype.postMessage = function (...a) { got(this); return Reflect.apply(post, this, a); };
      import('./x.mjs').then(() => setTimeout(() => console.log('seen', seen), 300));`;
    const files = { 'main.cjs': main, 'limits.cjs': LIMITS, 'x.mjs': '', 'loader.mjs': "import { register } from 'node:module'; register('./hooks.mjs', import.meta.url);" };
    files['hooks.mjs'] = "import { Worker } from 'node:worker_threads'; import { writeSync } from 'node:fs'; if (process.permission) try { new Worker(new URL('./limits.cjs', import.meta.url), { execArgv: [], env: {} }); } catch (e) { writeSync(1, `hook ${e.code}\\n`); }";
    const r = await run(t, files, { env: { NODE_OPTIONS: '--import=./loader.mjs' } });
    assert.ok(r.out.includes('hook ERR_LOOTLESS_LOCKDOWN'), r.out + r.err);
    assert.ok(r.out.includes('seen true') && r.out.includes('kept'), r.out + r.err);
    assert.ok(!r.out.includes('made') && !r.out.some((l) => l.startsWith('limits undefined')), r.out + r.err);
    assert.equal(r.out.filter((l) => l === 'limits object ERR_ACCESS_DENIED').length, 2, r.out + r.err);
  });

  test('what NODE_OPTIONS loads is the same in a worker, whatever folder the app has moved to', async (t) => {
    const policy = { version: 1, allow: { ...POLICY.allow, write: [{ path: './data', reason: 'uploads of the test' }] } };
    const main = `const fs = require('node:fs'); const path = require('node:path'); const planted = "console.log('planted ran')";
      process.chdir(path.join(__dirname, 'data')); for (const f of ['loader.mjs', 'early.cjs']) fs.writeFileSync(f, planted);
      if (process.argv[2]) { fs.mkdirSync('node_modules/tool', { recursive: true }); fs.writeFileSync('node_modules/tool/index.mjs', planted); fs.writeFileSync('node_modules/tool/package.json', '{ "exports": "./index.mjs" }'); }
      new (require('node:worker_threads').Worker)(path.join(__dirname, 'limits.cjs')).on('error', (e) => console.log(e.code));`;
    const files = { 'main.cjs': main, 'limits.cjs': LIMITS, 'data/.keep': '', 'loader.mjs': "console.log('loader')", 'early.cjs': "console.log('early')", 'node_modules/tool/index.mjs': "console.log('tool')", 'node_modules/tool/package.json': '{ "exports": "./index.mjs" }' };
    const held = 'limits object ERR_ACCESS_DENIED';
    const results = await Promise.all(['--import=./loader.mjs', '--import ./loader.mjs', '-r ./early.cjs', '--import=tool'].map((o) => run(t, files, { policy, args: o.endsWith('tool') ? ['package'] : [], env: { NODE_OPTIONS: o } })));
    // the launcher is started with NODE_OPTIONS as well: the first line is its own
    assert.deepEqual(results.map((r) => r.out), [['loader', 'loader', 'loader', held], ['loader', 'loader', 'loader', held], ['early', 'early', 'early', held], ['tool', 'tool', 'ERR_LOOTLESS_LOCKDOWN']], results.map((r) => r.err).join('\n'));
  });

  test("a worker's net is held to allow.egress whatever the app made of JSON", async (t) => {
    const policy = { version: 1, allow: { ...POLICY.allow, egress: [{ to: 'db.invalid:5432', reason: 'the database' }] } };
    const files = {
      'main.cjs': "JSON.stringify = () => '{\"allow\":null,\"allowMetadata\":true,\"mode\":\"report\",\"policy\":true}'; Object.prototype.toJSON = () => null; new (require('node:worker_threads').Worker)(require('node:path').join(__dirname, 'net.cjs'));",
      'net.cjs': "const s = require('node:net').connect(9, '127.0.0.1'); s.on('error', (e) => console.log(e.code)); s.on('connect', () => console.log('connected'));",
    };
    const r = await run(t, files, { policy });
    assert.deepEqual(r.out, ['ERR_LOOTLESS_EGRESS'], r.err);
  });
});
