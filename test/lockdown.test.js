// Lockdown (src/lockdown.js): a deliberately vulnerable app (test/fixtures/lockdown-app.js) is attacked twice, with
// lockdown off (to prove every route really is exploitable) and on (where every attack must fail). A payload that runs
// writes a canary file, so success is a real effect, not a status code. Each app runs in its own process: lockdown
// cannot be undone.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { createApp } from '../src/index.js';

const APP = fileURLToPath(new URL('./fixtures/lockdown-app.js', import.meta.url));

const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));

/** The vulnerable app in its own process; underStart: run by lootless-start, allowed to write the canary folder */
async function launch(mode, { underStart = false } = {}) {
  const args = underStart ? [START, '--allow-write', dir, APP, mode] : [APP, mode];
  const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', (c) => { stderr += c; });
  const port = await new Promise((resolve, reject) => {
    child.stdout.once('data', (c) => resolve(Number(String(c).trim())));
    child.once('exit', (code) => reject(new Error(`app exited (${code}): ${stderr}`)));
  });
  const request = (method, url, body) => new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const req = http.request({ host: '127.0.0.1', port, method, path: url, headers: { host: 'app.test', ...(payload ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) } : {}) } }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => resolve({ status: res.statusCode, json: (() => { try { return JSON.parse(text); } catch { return null; } })() }));
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
  return { request, stderr: () => stderr, close: () => new Promise((r) => { child.once('exit', r); child.kill(); }) };
}

const dir = mkdtempSync(path.join(tmpdir(), 'lootless-lockdown-'));
after(() => rmSync(dir, { recursive: true, force: true }));
let n = 0;
/** A payload that, if it runs, writes a fresh canary file. Returns [code, canaryPath]. */
function payload() {
  const canary = path.join(dir, `canary-${++n}`);
  return [`process.getBuiltinModule('fs').writeFileSync(${JSON.stringify(canary)}, 'pwned'); return 1`, canary];
}
const q = (code) => encodeURIComponent(code);

// Each attack: send it, and report whether the payload ran (canary written) and the status
const ATTACKS = {
  'new Function': (app) => { const [c, f] = payload(); return app.request('GET', `/function?code=${q(c)}`).then((r) => ({ r, ran: existsSync(f) })); },
  eval: (app) => { const [c, f] = payload(); return app.request('GET', `/eval?code=${q(`(() => { ${c} })()`)}`).then((r) => ({ r, ran: existsSync(f) })); },
  'indirect eval': (app) => { const [c, f] = payload(); return app.request('GET', `/indirect-eval?code=${q(`(() => { ${c} })()`)}`).then((r) => ({ r, ran: existsSync(f) })); },
  'constructor.constructor chain': (app) => { const [c, f] = payload(); return app.request('GET', `/constructor-chain?code=${q(c)}`).then((r) => ({ r, ran: existsSync(f) })); },
  'AsyncFunction constructor': (app) => { const [c, f] = payload(); return app.request('GET', `/async-function?code=${q(c)}`).then((r) => ({ r, ran: existsSync(f) })); },
  'import of a data: URL': (app) => {
    const [c, f] = payload();
    const src = `${c.replace('; return 1', '')}; export default 1;`;
    return app.request('GET', `/import?spec=${q(`data:text/javascript,${encodeURIComponent(src)}`)}`).then((r) => ({ r, ran: existsSync(f) }));
  },
  'prototype pollution': async (app) => {
    // a raw JSON string: in a JS object literal __proto__ would set the prototype instead of making a key
    const r = await app.request('POST', '/settings', { data: '{"__proto__": {"isAdmin": true}}' });
    const check = await app.request('GET', '/am-i-admin');
    return { r, ran: check.json?.value === 'true' };
  },
  'late import of child_process': (app) => app.request('GET', `/import?spec=${q('node:child_process')}`).then((r) => ({ r, ran: r.status === 200 })),
  'process.getBuiltinModule(child_process)': (app) => app.request('GET', '/builtin?name=child_process').then((r) => ({ r, ran: r.status === 200 })),
  'process.binding': (app) => app.request('GET', '/binding').then((r) => ({ r, ran: r.status === 200 })),
};

describe('[lockdown] a vulnerable app without lockdown is exploitable (proves the attacks are real)', () => {
  let app;
  before(async () => { app = await launch('off'); });
  after(() => app.close());
  for (const [name, attack] of Object.entries(ATTACKS)) {
    test(name, async () => {
      const { r, ran } = await attack(app);
      assert.ok(ran, `the attack should work without lockdown (status ${r.status})`);
    });
  }
  test('production without lockdown says so at startup', () => {
    assert.match(app.stderr(), /lockdown is off in production/);
  });
});

describe('[lockdown] the same app with lockdown: { strict: true } refuses every attack', () => {
  let app;
  before(async () => { app = await launch('on'); });
  after(() => app.close());
  for (const [name, attack] of Object.entries(ATTACKS)) {
    test(name, async () => {
      const { r, ran } = await attack(app);
      assert.ok(!ran, 'the payload must not run');
      assert.equal(r.status, 500, 'refused, as an internal error');
    });
  }
  test('activating the inspector is refused', async () => {
    const r = await app.request('GET', '/inspector');
    assert.equal(r.status, 500);
  });
  test('the app still works', async () => {
    assert.deepEqual((await app.request('GET', '/am-i-admin')).json, { value: 'false' });
  });
});

describe('[lockdown] the default refuses prototype pollution and code from URLs, and conflicts with nothing', () => {
  let app;
  before(async () => { app = await launch('default'); });
  after(() => app.close());
  for (const name of ['prototype pollution', 'import of a data: URL']) {
    test(`${name}: refused`, async () => {
      const { r, ran } = await ATTACKS[name](app);
      assert.ok(!ran, 'the payload must not run');
      assert.equal(r.status, 500);
    });
  }
  test('code generation is left to lootless-start (V8 enforces it there)', async () => {
    assert.ok((await ATTACKS['new Function'](app)).ran, 'the default lockdown does not tame Function');
  });
});

describe('[lockdown] the default under lootless-start refuses every attack, enforced by Node and V8', () => {
  let app;
  before(async () => { app = await launch('default', { underStart: true }); });
  after(() => app.close());
  for (const name of ['new Function', 'eval', 'indirect eval', 'constructor.constructor chain', 'AsyncFunction constructor', 'import of a data: URL', 'process.binding']) {
    test(`${name}: refused`, async () => {
      const { r, ran } = await ATTACKS[name](app);
      assert.ok(!ran, 'the payload must not run');
      assert.equal(r.status, 500);
    });
  }
  test('prototype pollution: __proto__ is a name like any other there, so a merge puts it on the object itself', async () => {
    const { r, ran } = await ATTACKS['prototype pollution'](app);
    assert.ok(!ran, 'the prototype must not change');
    assert.equal(r.status, 200);
    assert.deepEqual((await app.request('GET', '/am-i-admin')).json, { value: 'false' });
  });
});

describe('[lockdown] development reports instead of refusing', () => {
  let app;
  before(async () => { app = await launch('report'); });
  after(() => app.close());
  test('code generation runs and is reported; prototype pollution is still refused', async () => {
    const { ran } = await ATTACKS['new Function'](app);
    assert.ok(ran);
    assert.match(app.stderr(), /lockdown \(report mode\): Function constructor called; this is refused in production/);
    const pollution = await ATTACKS['prototype pollution'](app);
    assert.ok(!pollution.ran);
  });
});

test('[lockdown] options are validated when the app is created', () => {
  const base = { env: 'production', secret: 'x'.repeat(48), allowedHosts: ['a.test'] };
  assert.throws(() => createApp({ ...base, lockdown: 'yes' }), /lockdown must be/);
  assert.throws(() => createApp({ ...base, lockdown: { allowCodegen: true } }), /unknown/i);
  assert.throws(() => createApp({ ...base, lockdown: { allowModules: 'vm' } }), /allowModules/);
  assert.doesNotThrow(() => createApp({ ...base, lockdown: { strict: true, allowCodeGeneration: true, allowModules: ['vm'] } }));
  assert.throws(() => createApp({ ...base, lockdown: { allowModules: ['vm'] } }), /exceptions to strict/);
});

test('[lockdown] exceptions: allowCodeGeneration and allowModules; a second call must agree', async () => {
  const script = `
    import { lockdown, lockdownStatus } from ${JSON.stringify(new URL('../src/index.js', import.meta.url).href)};
    lockdown({ strict: true, allowCodeGeneration: true, allowModules: ['vm'] });
    const out = { fn: new Function('return 7')(), vm: typeof (await import('node:vm')).runInNewContext };
    try { await import('node:child_process'); out.cp = 'loaded'; } catch { out.cp = 'refused'; }
    try { lockdown({}); out.second = 'accepted'; } catch { out.second = 'refused'; }
    try { Object.prototype.polluted = 1; out.pollution = 'allowed'; } catch { out.pollution = 'refused'; }
    out.status = lockdownStatus();
    console.log(JSON.stringify(out));`;
  const out = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', script], { stdio: ['ignore', 'pipe', 'pipe'] });
    let text = '';
    let err = '';
    child.stdout.on('data', (c) => { text += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (code) => (code === 0 ? resolve(JSON.parse(text)) : reject(new Error(err))));
  });
  assert.deepEqual(out, {
    fn: 7,
    vm: 'function',
    cp: 'refused',
    second: 'refused',
    pollution: 'refused',
    status: { mode: 'enforce', strict: true, allowCodeGeneration: true, allowModules: ['vm'] },
  });
});

test('[lockdown] lootless-start runs the app under the permission model and hardening flags', async () => {
  const outside = path.join(dir, 'secret.txt');
  writeFileSync(outside, 'secret');
  const writable = mkdtempSync(path.join(tmpdir(), 'lootless-writable-'));
  try {
    const start = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
    const probe = fileURLToPath(new URL('./fixtures/start-probe.js', import.meta.url));
    const out = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [start, '--allow-write', writable, probe, outside, writable], { stdio: ['ignore', 'pipe', 'pipe'] });
      let text = '';
      let err = '';
      child.stdout.on('data', (c) => { text += c; });
      child.stderr.on('data', (c) => { err += c; });
      child.on('exit', (code) => (code === 0 ? resolve(JSON.parse(text)) : reject(new Error(`exit ${code}: ${err}`))));
    });
    assert.deepEqual(out, {
      shell: 'ERR_ACCESS_DENIED',
      readOutside: 'ERR_ACCESS_DENIED',
      readProject: 'allowed',
      writeProject: 'ERR_ACCESS_DENIED',
      writeAllowed: 'allowed',
      readBackAllowed: 'allowed', // a directory the app writes, it reads back (it could not)
      eval: 'ERR_LOOTLESS_CODEGEN', // refused by V8's flag, with the message of src/preload.js
      newFunction: 'ERR_LOOTLESS_CODEGEN',
      proto: 'no accessor',
      permission: true,
    });
    assert.ok(!existsSync(fileURLToPath(new URL('./fixtures/webshell.js', import.meta.url))));
  } finally {
    rmSync(writable, { recursive: true, force: true });
  }
});

// Regressions from an internal audit (2026-12-19) of lockdown.
async function runScript(script, { env = process.env, args = [] } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [...args, '--input-type=module', '-e', script], { stdio: ['ignore', 'pipe', 'pipe'], env });
    let text = '';
    let err = '';
    child.stdout.on('data', (c) => { text += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (code) => (code === 0 ? resolve(JSON.parse(text)) : reject(new Error(`exit ${code}: ${err}`))));
  });
}
const SRC = (file) => JSON.stringify(new URL(`../src/${file}`, import.meta.url).href);

describe('[lockdown] audit regressions', () => {
  test('process.kill keeps working (it recursed forever); SIGUSR1 to this process or its group is refused', async () => {
    const out = await runScript(`
      import { lockdown } from ${SRC('lockdown.js')};
      lockdown({ strict: true });
      const r = (f) => { try { return String(f()); } catch (e) { return e.message.includes('lockdown') ? 'refused' : e.constructor.name; } };
      console.log(JSON.stringify({ alive: r(() => process.kill(process.pid, 0)), self: r(() => process.kill(process.pid, 'SIGUSR1')), group: r(() => process.kill(0, 'SIGUSR1')), negative: r(() => process.kill(-process.pid, 'SIGUSR1')) }));`);
    assert.deepEqual(out, { alive: 'true', self: 'refused', group: 'refused', negative: 'refused' });
  });

  // audit (2026-12-19): the raw binding converts its arguments again in C++ (Int32Value), so a check on one value
  // and a call with another let an object with valueOf through
  test('process._kill, the raw binding, refuses SIGUSR1 however the arguments are written', { skip: process.platform === 'win32' && 'no SIGUSR1' }, async () => {
    const out = await runScript(`
      import { lockdown } from ${SRC('lockdown.js')};
      lockdown({ strict: true });
      const r = (f) => { try { return String(f()); } catch (e) { return e.message.includes('lockdown') ? 'refused' : e.constructor.name; } };
      const usr1 = (await import('node:os')).constants.signals.SIGUSR1;
      let calls = 0;
      const flip = { valueOf: () => (calls++ ? usr1 : 0) };
      console.log(JSON.stringify({
        number: r(() => process._kill(process.pid, usr1)),
        string: r(() => process._kill(process.pid, String(usr1))),
        valueOf: r(() => process._kill(process.pid, { valueOf: () => usr1 })),
        flipping: r(() => process._kill(process.pid, flip)),
        pidObject: r(() => process._kill({ valueOf: () => process.pid }, usr1)),
      }));`);
    assert.deepEqual(out, { number: 'refused', string: 'refused', valueOf: 'refused', flipping: 'refused', pidObject: 'refused' });
  });

  test('Node 26: native code through node:ffi and modules from node:vfs are refused, and Temporal cannot be polluted', async () => {
    const out = await runScript(`
      import { lockdown } from ${SRC('lockdown.js')};
      lockdown({ strict: true });
      const r = async (f) => { try { await f(); return 'ran'; } catch (e) { return e.message.includes('lockdown') ? 'refused' : e.constructor.name; } };
      console.log(JSON.stringify({
        ffi: await r(() => import('node:ffi')),
        ffiBuiltin: await r(() => process.getBuiltinModule('node:ffi')),
        vfs: await r(() => import('node:vfs')),
        temporal: typeof Temporal === 'undefined' ? null : [Temporal, ...Object.getOwnPropertyNames(Temporal).map((k) => Temporal[k].prototype).filter(Boolean)].filter(Object.isExtensible).length,
      }));`);
    assert.ok(out.temporal === null || out.temporal === 0, `${out.temporal} objects of Temporal take new properties`);
    assert.deepEqual({ ...out, temporal: 0 }, { ffi: 'refused', ffiBuiltin: 'refused', vfs: 'refused', temporal: 0 });
  });

  test('strings cannot become modules: Module._compile, late module hooks, cluster, execve', async () => {
    const dir2 = mkdtempSync(path.join(tmpdir(), 'lootless-cjs-'));
    writeFileSync(path.join(dir2, 'late.cjs'), 'module.exports = 41 + 1;');
    try {
      const out = await runScript(`
        import module from 'node:module';
        import { registerHooks } from 'node:module';
        import { lockdown } from ${SRC('lockdown.js')};
        lockdown({ strict: true });
        const r = (f) => { try { const v = f(); return v === undefined ? 'ran' : String(v); } catch (e) { return /lockdown/.test(e.message) ? 'refused' : e.constructor.name + ': ' + e.message; } };
        const req = module.createRequire(import.meta.url);
        console.log(JSON.stringify({
          compileString: r(() => { const m = new module.Module('x'); m._compile('module.exports = 1', '/nonexistent.js'); return m.exports; }),
          requireFromDisk: r(() => req(${JSON.stringify(path.join(dir2, 'late.cjs'))})),
          registerHooks: r(() => module.registerHooks({ resolve: (s, c, n) => n(s, c) })),
          namedRegisterHooks: r(() => registerHooks({ resolve: (s, c, n) => n(s, c) })),
          register: r(() => module.register('data:text/javascript,')),
          cluster: r(() => process.getBuiltinModule('cluster')),
          execve: r(() => process.execve?.(process.execPath, [process.execPath, '-e', '0'])) ,
        }));`);
      assert.equal(out.compileString, 'refused');
      assert.equal(out.requireFromDisk, '42', 'a file read from disk still loads');
      assert.equal(out.registerHooks, 'refused');
      assert.equal(out.namedRegisterHooks, 'refused');
      assert.equal(out.register, 'refused');
      assert.equal(out.cluster, 'refused');
      assert.ok(out.execve === 'refused' || out.execve === 'ran', out.execve); // 'ran' only where Node has no execve (undefined)
    } finally {
      rmSync(dir2, { recursive: true, force: true });
    }
  });

  test("Node's own prototypes cannot be extended either", async () => {
    const out = await runScript(`
      import { EventEmitter } from 'node:events';
      import { Readable } from 'node:stream';
      import { lockdown } from ${SRC('lockdown.js')};
      lockdown();
      const r = (o) => { try { o.polluted = 1; return 'allowed'; } catch { return 'refused'; } };
      console.log(JSON.stringify([Buffer.prototype, EventEmitter.prototype, Readable.prototype, URLSearchParams.prototype, Headers.prototype, Intl.DateTimeFormat.prototype].map(r)));`);
    assert.deepEqual(out, Array(6).fill('refused'));
  });

  test('an exceptions object keeps the environment mode (it forced enforce in development and test)', async () => {
    const out = await runScript(`
      import { createApp, lockdownStatus } from ${SRC('index.js')};
      const base = { secret: 'x'.repeat(48), allowedHosts: ['a.test'], logger: { info() {}, warn() {} } };
      const s = await createApp({ ...base, env: process.argv.at(-1), lockdown: { strict: true, allowModules: ['vm'] } }).listen(0);
      s.close();
      console.log(JSON.stringify(lockdownStatus()));`, { args: [] }).catch((e) => e);
    // run once per environment
    const run = (env) => new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ['--input-type=module', '-e', `
        import { createApp, lockdownStatus } from ${SRC('index.js')};
        const base = { secret: 'x'.repeat(48), allowedHosts: ['a.test'], logger: { info() {}, warn() {} } };
        const s = await createApp({ ...base, env: ${JSON.stringify(env)}, lockdown: { strict: true, allowModules: ['vm'] } }).listen(0);
        s.close();
        console.log(JSON.stringify(lockdownStatus()));`], { stdio: ['ignore', 'pipe', 'inherit'] });
      let text = '';
      child.stdout.on('data', (c) => { text += c; });
      child.on('exit', (code) => (code === 0 ? resolve(JSON.parse(text)) : reject(new Error(`exit ${code}`))));
    });
    void out;
    assert.equal((await run('development')).mode, 'report');
    assert.equal(await run('test'), null);
    assert.equal((await run('production')).mode, 'enforce');
  });
});

describe('[lockdown] lootless-start audit regressions', () => {
  const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
  const runStart = (args, opts = {}) => new Promise((resolve) => {
    const child = spawn(process.execPath, [START, ...args], { stdio: ['ignore', 'pipe', 'pipe'], ...opts });
    let out = '';
    let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (code, signal) => resolve({ code, signal, out, err }));
  });

  test('a workspace: the root with node_modules is readable, not only the nearest package.json', async () => {
    const ws = mkdtempSync(path.join(tmpdir(), 'lootless-ws-'));
    try {
      const { mkdirSync } = await import('node:fs');
      writeFileSync(path.join(ws, 'package.json'), '{"private":true,"workspaces":["packages/*"]}');
      mkdirSync(path.join(ws, 'node_modules', 'dep'), { recursive: true });
      writeFileSync(path.join(ws, 'node_modules', 'dep', 'package.json'), '{"name":"dep"}');
      mkdirSync(path.join(ws, 'packages', 'app', 'dist'), { recursive: true });
      writeFileSync(path.join(ws, 'packages', 'app', 'package.json'), '{"name":"app"}');
      writeFileSync(path.join(ws, 'packages', 'app', 'dist', 'package.json'), '{"type":"module"}');
      writeFileSync(path.join(ws, 'packages', 'app', 'dist', 'main.js'), `import { readFileSync } from 'node:fs';\nconsole.log(JSON.parse(readFileSync(${JSON.stringify(path.join(ws, 'node_modules', 'dep', 'package.json'))}, 'utf8')).name);`);
      const r = await runStart([path.join(ws, 'packages', 'app', 'dist', 'main.js')]);
      assert.equal(r.out.trim(), 'dep', r.err);
      assert.match(r.err, /project root \(readable\): /);
    } finally {
      rmSync(ws, { recursive: true, force: true });
    }
  });

  // Node gives every vm context codeGeneration { strings: true }: under V8's flag, a new context's Function still ran,
  // and could be called from the main context
  const VM_PROBE = (lockdownCall) => `
    import vm from 'node:vm';
    import { createContext as namedCreate } from 'node:vm';
    import { lockdown } from ${JSON.stringify(new URL('../src/lockdown.js', import.meta.url).href)};
    ${lockdownCall}
    const r = (f) => { try { return String(f()); } catch (e) { return e.constructor.name === 'EvalError' ? 'refused' : e.constructor.name + ': ' + e.message; } };
    console.log(JSON.stringify({
      contextFunction: r(() => vm.runInContext('new Function("return 1")()', vm.createContext({}))),
      contextEval: r(() => vm.runInContext('eval("2")', vm.createContext({}))),
      leakedFunction: r(() => vm.runInContext('Function', vm.createContext({}))('return 3')()),
      askedFor: r(() => vm.createContext({}, { codeGeneration: { strings: true } })),
      runInNewContext: r(() => vm.runInNewContext('new Function("return 4")()')),
      runInNewContextFilename: r(() => vm.runInNewContext('new Function("return 5")()', {}, 'x.js')),
      scriptInNewContext: r(() => new vm.Script('new Function("return 6")()').runInNewContext()),
      namedImport: r(() => vm.runInContext('new Function("return 7")()', namedCreate({}))),
      vmItself: r(() => vm.runInNewContext('8')),
      wasmLeftAsAsked: r(() => typeof vm.createContext({}, { codeGeneration: { wasm: false } })),
    }));`;
  const VM_REFUSED = { contextFunction: 'refused', contextEval: 'refused', leakedFunction: 'refused', askedFor: 'refused', runInNewContext: 'refused', runInNewContextFilename: 'refused', scriptInNewContext: 'refused', namedImport: 'refused', vmItself: '8', wasmLeftAsAsked: 'object' };

  test('under lootless-start, a vm context does not turn strings into code again', async () => {
    const ws = mkdtempSync(path.join(tmpdir(), 'lootless-vm-'));
    try {
      writeFileSync(path.join(ws, 'package.json'), '{"type":"module"}');
      writeFileSync(path.join(ws, 'main.js'), VM_PROBE('lockdown({ log() {} });'));
      const r = await runStart([path.join(ws, 'main.js')]);
      // and vm itself compiles no string: lootless-start's vm guard (without a policy, there is no lock to allow one)
      assert.deepEqual(JSON.parse(r.out), { ...VM_REFUSED, vmItself: 'refused' }, r.err);
    } finally {
      rmSync(ws, { recursive: true, force: true });
    }
  });

  test("strict refuses it too; the default without V8's flag leaves vm contexts alone (eval works everywhere there)", async () => {
    assert.deepEqual(await runScript(VM_PROBE('lockdown({ strict: true, log() {} });')), VM_REFUSED);
    const plain = await runScript(VM_PROBE('lockdown({ log() {} });'));
    assert.equal(plain.contextFunction, '1');
    assert.equal(plain.askedFor, '[object Object]');
  });

  // found by the compatibility matrix (test/compat): node-gyp-build checks /etc/alpine-release to pick a prebuilt
  // binary, and a permission error is not 'missing', so bcrypt failed to load under --allow-addons on Linux
  test('with --allow-addons, native loaders can read the files that tell glibc from musl', { skip: process.platform !== 'linux' && 'Linux files' }, async () => {
    const ws = mkdtempSync(path.join(tmpdir(), 'lootless-addons-'));
    try {
      writeFileSync(path.join(ws, 'package.json'), '{"type":"module"}');
      writeFileSync(path.join(ws, 'main.js'), "import { existsSync } from 'node:fs';\nconsole.log(JSON.stringify(['/etc/alpine-release', '/etc/os-release', '/usr/bin/ldd'].map((f) => { try { existsSync(f); return 'ok'; } catch (e) { return e.code; } })));");
      const r = await runStart(['--allow-addons', path.join(ws, 'main.js')]);
      assert.deepEqual(JSON.parse(r.out), ['ok', 'ok', 'ok'], r.err);
      const without = await runStart([path.join(ws, 'main.js')]);
      assert.deepEqual(JSON.parse(without.out), ['ERR_ACCESS_DENIED', 'ERR_ACCESS_DENIED', 'ERR_ACCESS_DENIED'], 'only with --allow-addons');
    } finally {
      rmSync(ws, { recursive: true, force: true });
    }
  });

  test('permission options in NODE_OPTIONS do not widen the flags', async () => {
    const probe = fileURLToPath(new URL('./fixtures/start-probe.js', import.meta.url));
    const writable = mkdtempSync(path.join(tmpdir(), 'lootless-writable-'));
    try {
      const r = await runStart([probe, path.join(dir, 'nothing'), writable], { env: { ...process.env, NODE_OPTIONS: '--permission --allow-fs-read=* --allow-child-process --allow-fs-write=*' } });
      const out = JSON.parse(r.out);
      assert.equal(out.shell, 'ERR_ACCESS_DENIED', r.err);
      assert.equal(out.writeProject, 'ERR_ACCESS_DENIED');
      assert.match(r.err, /ignoring permission options in NODE_OPTIONS/);
    } finally {
      rmSync(writable, { recursive: true, force: true });
    }
  });

  test('a signal ends lootless-start like it ended the app (it exited 0)', { skip: process.platform === 'win32' && 'POSIX signals' }, async () => {
    const app = path.join(dir, 'wait.mjs');
    writeFileSync(app, 'setInterval(() => {}, 1000); console.log("up");');
    const child = spawn(process.execPath, [START, '--root', dir, app], { stdio: ['pipe', 'pipe', 'pipe'] });
    await new Promise((r) => child.stdout.once('data', r));
    child.kill('SIGTERM');
    const code = await new Promise((r) => child.on('exit', (c) => r(c)));
    assert.equal(code, 143);
  });
});

test('[lockdown] an addon installed in node_modules may load after startup; one elsewhere may not', async () => {
  const root = mkdtempSync(path.join(tmpdir(), 'lootless-addon-'));
  const { mkdirSync } = await import('node:fs');
  mkdirSync(path.join(root, 'node_modules', 'pkg'), { recursive: true });
  writeFileSync(path.join(root, 'node_modules', 'pkg', 'binding.node'), 'not really a binary');
  writeFileSync(path.join(root, 'planted.node'), 'not really a binary');
  try {
    const out = await runScript(`
      import { lockdown } from ${SRC('lockdown.js')};
      lockdown({ strict: true });
      const r = (f) => { try { f(); return 'loaded'; } catch (e) { return /lockdown/.test(e.message) ? 'refused' : 'attempted'; } };
      console.log(JSON.stringify({
        installed: r(() => process.dlopen({ exports: {} }, ${JSON.stringify(path.join(root, 'node_modules', 'pkg', 'binding.node'))})),
        planted: r(() => process.dlopen({ exports: {} }, ${JSON.stringify(path.join(root, 'planted.node'))})),
      }));`);
    // 'attempted': lockdown let it through and the loader rejected the fake binary
    assert.deepEqual(out, { installed: 'attempted', planted: 'refused' });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Regressions from an internal audit (2026-12-19) of the 0.8.0 candidate: what the default refuses that V8 does not.
test('[lockdown] the default refuses Module._compile on strings, re-imports with a query, and code from writable directories', async () => {
  const writable = mkdtempSync(path.join(tmpdir(), 'lootless-writable-'));
  writeFileSync(path.join(writable, 'planted.mjs'), 'export default "planted";');
  try {
    const out = await runScript(`
      import module from 'node:module';
      import { pathToFileURL } from 'node:url';
      import { lockdown } from ${SRC('lockdown.js')};
      lockdown();
      const r = async (f) => { try { const v = await f(); return v === undefined ? 'ran' : String(v); } catch (e) { return /lockdown/.test(e.message) ? 'refused' : e.message; } };
      console.log(JSON.stringify({
        compile: await r(() => { const m = new module.Module('x'); m._compile('module.exports = 1', '/nowhere.js'); return m.exports; }),
        query: await r(() => import(${SRC('ratelimit.js')} + '?again=1').then(() => 'loaded')),
        planted: await r(() => import(pathToFileURL(${JSON.stringify(path.join(writable, 'planted.mjs'))}).href).then((m) => m.default)),
      }));`, { env: { ...process.env, LOOTLESS_WRITABLE: writable } });
    assert.deepEqual(out, { compile: 'refused', query: 'refused', planted: 'refused' });
  } finally {
    rmSync(writable, { recursive: true, force: true });
  }
});

test('[lockdown] strict in development (report mode) still refuses code from data: URLs (it only reported it)', async () => {
  const out = await runScript(`
    import { lockdown } from ${SRC('lockdown.js')};
    lockdown({ mode: 'report', strict: true, log() {} });
    try { await import('data:text/javascript,export default 42'); console.log(JSON.stringify('ran')); } catch (e) { console.log(JSON.stringify(/lockdown/.test(e.message) ? 'refused' : e.message)); }`);
  assert.equal(out, 'refused');
});
