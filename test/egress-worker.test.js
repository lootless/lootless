// Egress in worker threads: a worker has a net and dgram of its own. A worker created after the guard gets it, with the
// same options, before its own first line; under lootless-start with a policy, from its first line in any case.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const EGRESS = new URL('../src/egress.js', import.meta.url).href;
const EGRESS_PATH = fileURLToPath(EGRESS).replace(/\\/g, '/'); // forward slashes: it goes through two levels of quoting
const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));

// the worker tries the metadata address over TCP and UDP and reports what happened (no answer in time: not refused;
// without a route to it, ENETUNREACH: not refused either)
const WORKER = `
  import net from 'node:net';
  import dgram from 'node:dgram';
  import { parentPort, workerData, Worker } from 'node:worker_threads';
  const tcp = () => new Promise((resolve) => {
    const s = net.connect(80, '169.254.169.254');
    const t = setTimeout(() => { s.destroy(); resolve('not refused'); }, 1500);
    s.on('error', (e) => { clearTimeout(t); resolve(e.code); });
    s.on('connect', () => { clearTimeout(t); s.destroy(); resolve('connected'); });
  });
  const udp = () => new Promise((resolve) => {
    const s = dgram.createSocket('udp4');
    s.send('x', 80, '169.254.169.254', (e) => { s.close(); resolve(e ? e.code : 'sent'); });
  });
  // the guard's entry and its options are not left in the worker's environment (a child process would inherit them)
  const out = { tcp: await tcp(), udp: await udp(), leaked: Object.entries(process.env).filter(([k, v]) => /LOOTLESS_EGRESS/.test(k) || /egress-worker/.test(v)).map(([k]) => k).join(',') || false };
  if (workerData?.nest) {
    out.nested = await new Promise((resolve) => {
      const w = new Worker(new URL(import.meta.url), { workerData: {} });
      w.once('message', resolve);
      w.once('error', (e) => resolve('error: ' + e.message));
    });
  }
  parentPort.postMessage(out);
`;

const APP = (setup) => `
  import { Worker, SHARE_ENV } from 'node:worker_threads';
  const EVAL_SRC = ${JSON.stringify(EVAL)};
  const spawn = (opts = {}, file = new URL('./worker.mjs', import.meta.url)) => new Promise((resolve) => {
    let w;
    try { w = new Worker(file, opts); } catch (e) { return resolve('refused: ' + e.code); }
    w.once('message', resolve);
    w.once('error', (e) => resolve('error: ' + e.message));
  });
  ${setup}
  console.log(JSON.stringify(out));
  process.exit(0);
`;

function project(files) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-ew-')));
  const all = { 'package.json': '{"type":"module"}', 'package-lock.json': '{}', 'worker.mjs': WORKER, ...files };
  for (const [name, content] of Object.entries(all)) writeFileSync(path.join(dir, name), typeof content === 'string' ? content : JSON.stringify(content));
  return dir;
}
const lastJson = (r) => {
  try {
    return JSON.parse(r.stdout.trim().split('\n').pop());
  } catch {
    return { stdout: r.stdout, stderr: r.stderr, status: r.status };
  }
};
const env = { ...process.env, LOOTLESS_POLICY: '', LOOTLESS_EGRESS: '', NODE_OPTIONS: '' };
const REFUSED = { tcp: 'ERR_LOOTLESS_EGRESS', udp: 'ERR_LOOTLESS_EGRESS', leaked: false };
// an eval worker (CommonJS source): the same probe, and the worker's own guardEgress call with other options
const EVAL = `
  const net = require('node:net');
  const { parentPort } = require('node:worker_threads');
  const s = net.connect(80, '169.254.169.254');
  const t = setTimeout(() => { s.destroy(); parentPort.postMessage('not refused'); }, 1500);
  s.on('error', (e) => { clearTimeout(t); parentPort.postMessage(e.code); });
`;

describe('[egress] worker threads', () => {
  test('a worker created after the guard is guarded, whatever its options say', () => {
    const dir = project({
      'app.mjs': APP(`
        const before = await spawn();
        const { guardEgress } = await import(${JSON.stringify(EGRESS)});
        guardEgress({ log() {} });
        const out = {
          before,
          plain: await spawn(),
          ownExecArgv: await spawn({ execArgv: [] }),
          shareEnv: await spawn({ env: SHARE_ENV }),
          forgedEnv: await spawn({ env: { LOOTLESS_EGRESS: JSON.stringify({ allow: null, allowMetadata: true, mode: 'report' }) } }),
          nested: await spawn({ workerData: { nest: true } }),
          eval: await spawn({ eval: true }, ${'`'}${'$'}{EVAL_SRC}${'`'}),
          evalOwnGuard: await spawn({ eval: true }, ${'`'}require(${JSON.stringify(EGRESS_PATH)}).guardEgress({ allow: ['api.example.com'], log() {} });${'$'}{EVAL_SRC}${'`'}),
        };
      `),
    });
    try {
      const out = lastJson(spawnSync(process.execPath, ['app.mjs'], { cwd: dir, encoding: 'utf8', env, timeout: 60_000 }));
      // created before the guard: not covered (documented)
      assert.notEqual(out.before?.udp ?? 'ERR_LOOTLESS_EGRESS', 'ERR_LOOTLESS_EGRESS', JSON.stringify(out));
      assert.deepEqual(out.plain, REFUSED);
      assert.deepEqual(out.ownExecArgv, REFUSED);
      // SHARE_ENV: Node does not read a shared environment's NODE_OPTIONS for the worker, so the guard cannot be given
      assert.equal(out.shareEnv, 'refused: ERR_LOOTLESS_EGRESS');
      assert.deepEqual(out.forgedEnv, REFUSED);
      assert.deepEqual(out.nested, { ...REFUSED, nested: REFUSED });
      assert.equal(out.eval, 'ERR_LOOTLESS_EGRESS');
      // the worker keeps its creator's guard; its own call with other options does not throw
      assert.equal(out.evalOwnGuard, 'ERR_LOOTLESS_EGRESS');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // require() of an ES module links it in one native call; on Node 22 a thread ended during that call takes the process
  // with it, and an app may end a worker at any moment
  test("the worker's entry loads no ES module", { skip: !process.allowedNodeEnvironmentFlags.has('--experimental-require-module') && 'this Node has no switch for require() of ES modules' }, () => {
    const dir = project({
      'app.mjs': APP(`
        const { guardEgress } = await import(${JSON.stringify(EGRESS)});
        guardEgress({ log() {} });
        const out = { file: await spawn({ workerData: { nest: true } }), eval: await spawn({ eval: true }, EVAL_SRC) };
      `),
    });
    try {
      const out = lastJson(spawnSync(process.execPath, ['--no-experimental-require-module', 'app.mjs'], { cwd: dir, encoding: 'utf8', env, timeout: 60_000 }));
      assert.deepEqual(out, { file: { ...REFUSED, nested: REFUSED }, eval: 'ERR_LOOTLESS_EGRESS' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('src/egress-worker.cjs is what its sources generate (npm run build:egress-worker)', async () => {
    const { build } = await import('../scripts/build-egress-worker.js');
    const file = readFileSync(new URL('../src/egress-worker.cjs', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
    assert.ok(file === build(), 'src/egress-worker.cjs is out of step with its sources: npm run build:egress-worker');
    const loader = readFileSync(new URL('../src/loader-thread.cjs', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
    assert.ok(loader === build('loader-thread-entry.js'), 'src/loader-thread.cjs is out of step with its sources: npm run build:egress-worker');
  });

  test('the worker gets the same options: an allowed address stays allowed', () => {
    const dir = project({
      'app.mjs': APP(`
        const { guardEgress } = await import(${JSON.stringify(EGRESS)});
        guardEgress({ allowMetadata: true, log() {} });
        const out = { metadataAllowed: await spawn() };
      `),
    });
    try {
      const out = lastJson(spawnSync(process.execPath, ['app.mjs'], { cwd: dir, encoding: 'utf8', env, timeout: 60_000 }));
      assert.notEqual(out.metadataAllowed?.udp ?? 'ERR_LOOTLESS_EGRESS', 'ERR_LOOTLESS_EGRESS', JSON.stringify(out));
      assert.notEqual(out.metadataAllowed.tcp, 'ERR_LOOTLESS_EGRESS');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('after app.listen(), with lockdown wrapping Worker on top of the guard', () => {
    const INDEX = new URL('../src/index.js', import.meta.url).href;
    const dir = project({
      'app.mjs': APP(`
        const { createApp } = await import(${JSON.stringify(INDEX)});
        const app = createApp({ secret: 'x'.repeat(40), allowedHosts: ['a.test'], logger: { warn() {}, error() {}, info() {} }, env: 'production' });
        app.get('/', { public: true }, () => 'hi');
        const server = await app.listen(0);
        const out = { plain: await spawn(), shareEnv: await spawn({ env: SHARE_ENV }), nested: await spawn({ workerData: { nest: true } }) };
        server.close();
      `),
    });
    try {
      const out = lastJson(spawnSync(process.execPath, ['app.mjs'], { cwd: dir, encoding: 'utf8', env, timeout: 60_000 }));
      assert.deepEqual(out.plain, REFUSED, JSON.stringify(out));
      assert.equal(out.shareEnv, 'refused: ERR_LOOTLESS_LOCKDOWN');
      assert.deepEqual(out.nested, { ...REFUSED, nested: REFUSED });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('under lootless-start, with the app importing another copy of Lootless', () => {
    const dir = project({
      'app.mjs': APP(`
        const { guardEgress } = await import('./copy/src/egress.js');
        let guard = 'ok';
        try { guardEgress({ log() {} }); } catch (e) { guard = e.message; }
        const out = { guard, after: await spawn() };
      `),
    });
    cpSync(fileURLToPath(new URL('../src/', import.meta.url)), path.join(dir, 'copy', 'src'), { recursive: true });
    try {
      const out = lastJson(spawnSync(process.execPath, [START, '--allow-worker', 'app.mjs'], { cwd: dir, encoding: 'utf8', env, timeout: 60_000 }));
      assert.equal(out.guard, 'ok', JSON.stringify(out));
      assert.deepEqual(out.after, REFUSED);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  for (const [name, files, args] of [
    ['with a policy that allows workers', { 'lootless.policy.json': { version: 1, allow: { worker: { reason: 'jobs' } } } }, ['app.mjs']],
    ['with --allow-worker and no policy', {}, ['--allow-worker', 'app.mjs']],
  ]) {
    test(`under lootless-start ${name}`, () => {
      const policy = Boolean(files['lootless.policy.json']);
      const dir = project({
        ...files,
        'app.mjs': APP(`
          const before = await spawn();
          const { guardEgress } = await import(${JSON.stringify(EGRESS)});
          guardEgress({ log() {} });
          const out = { before, after: await spawn(), forgedEnv: await spawn({ env: { LOOTLESS_EGRESS: '' } }), nested: await spawn({ workerData: { nest: true } }) };
        `),
      });
      try {
        const out = lastJson(spawnSync(process.execPath, [START, ...args], { cwd: dir, encoding: 'utf8', env, timeout: 60_000 }));
        // with a policy, a worker is guarded from its first line, even one created before the main thread's guard
        if (policy) assert.deepEqual(out.before, REFUSED, JSON.stringify(out));
        else assert.notEqual(out.before?.udp ?? 'ERR_LOOTLESS_EGRESS', 'ERR_LOOTLESS_EGRESS', JSON.stringify(out));
        assert.deepEqual(out.after, REFUSED, JSON.stringify(out));
        assert.deepEqual(out.forgedEnv, REFUSED);
        assert.deepEqual(out.nested, { ...REFUSED, nested: REFUSED });
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  }
});
