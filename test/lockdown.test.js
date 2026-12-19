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

async function launch(mode) {
  const child = spawn(process.execPath, [APP, mode], { stdio: ['ignore', 'pipe', 'pipe'] });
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

describe('[lockdown] the same app with lockdown (the production default) refuses every attack', () => {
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
  assert.doesNotThrow(() => createApp({ ...base, lockdown: { allowCodeGeneration: true, allowModules: ['vm'] } }));
});

test('[lockdown] exceptions: allowCodeGeneration and allowModules; a second call must agree', async () => {
  const script = `
    import { lockdown, lockdownStatus } from ${JSON.stringify(new URL('../src/index.js', import.meta.url).href)};
    lockdown({ allowCodeGeneration: true, allowModules: ['vm'] });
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
    status: { mode: 'enforce', allowCodeGeneration: true, allowModules: ['vm'] },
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
      eval: 'EvalError',
      newFunction: 'EvalError',
      proto: 'ERR_PROTO_ACCESS',
      permission: true,
    });
    assert.ok(!existsSync(fileURLToPath(new URL('./fixtures/webshell.js', import.meta.url))));
  } finally {
    rmSync(writable, { recursive: true, force: true });
  }
});
