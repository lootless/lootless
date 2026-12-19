// Refusals at run time say what to change and where to read more (src/hints.js): "fix:" and "see:" lines after the
// message. Each scenario runs in its own process, since lockdown and egress cannot be undone.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { SEE, packageFromPath, withHint } from '../src/hints.js';

const LOCKDOWN = JSON.stringify(new URL('../src/lockdown.js', import.meta.url).href);
const EGRESS = JSON.stringify(new URL('../src/egress.js', import.meta.url).href);

function run(script) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', script], { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (code) => (code === 0 ? resolve(JSON.parse(out)) : reject(new Error(`exit ${code}: ${err}`))));
  });
}

/** GitHub's anchor for a heading: lower case, punctuation dropped, spaces to hyphens. */
const anchor = (heading) => heading.trim().toLowerCase().replace(/[^\p{L}\p{N} _-]/gu, '').replace(/ /g, '-');

test('[hints] every README link a refusal gives is a heading of the README', () => {
  const headings = new Set(readFileSync(new URL('../README.md', import.meta.url), 'utf8').split('\n').filter((l) => /^#{2,4} /.test(l)).map((l) => anchor(l.replace(/^#+ /, ''))));
  for (const [name, url] of Object.entries(SEE)) {
    assert.match(url, /^https:\/\/github\.com\/lootless\/lootless#/);
    assert.ok(headings.has(url.split('#')[1]), `${name}: ${url} is not a README heading`);
  }
});

test('[hints] the format: message, then fix and see lines', () => {
  assert.equal(withHint('[lootless] x is refused', 'do y', SEE.egress), `[lootless] x is refused\n  fix: do y\n  see: ${SEE.egress}`);
  assert.equal(withHint('[lootless] x', undefined, undefined), '[lootless] x');
  assert.equal(packageFromPath('/app/node_modules/bcrypt/lib/binding/napi-v3/bcrypt_lib.node'), 'bcrypt');
  assert.equal(packageFromPath('C:\\app\\node_modules\\@node-rs\\argon2\\argon2.node'), '@node-rs/argon2');
  assert.equal(packageFromPath('/app/node_modules/a/node_modules/b/b.node'), 'b');
  assert.equal(packageFromPath('/tmp/evil.node'), null);
});

describe('[hints] lockdown refusals', () => {
  test('enforced: each refusal names its fix and README section', async () => {
    const r = await run(`
      import { lockdown } from ${LOCKDOWN};
      import { Worker } from 'node:worker_threads';
      lockdown({ mode: 'enforce', strict: true, log: () => {} });
      const out = {};
      const take = (name, f) => { try { f(); out[name] = 'ran'; } catch (e) { out[name] = { message: e.message, code: e.code, name: e.name }; } };
      take('function', () => Function('return 1'));
      take('eval', () => globalThis.eval('1'));
      take('worker', () => new Worker('1', { eval: true }));
      take('inspector', () => process.kill(process.pid, 'SIGUSR1'));
      try { await import('node:vm'); out.module = 'ran'; } catch (e) { out.module = { message: e.message, code: e.code }; }
      console.log(JSON.stringify(out));`);
    assert.equal(r.function.name, 'EvalError');
    assert.equal(r.function.code, 'ERR_LOOTLESS_LOCKDOWN');
    assert.match(r.function.message, /^\[lootless\] lockdown: code generation from strings is disabled \(Function\)\n {2}fix: compile templates and schemas before app\.listen\(\), or ahead of time with lootless-build/);
    // the whole-process switch needs strict: true, and says so (the old hint left it out, which was refused)
    assert.match(r.function.message, /\n {7}or lockdown: \{ strict: true, allowCodeGeneration: true \} in createApp/);
    assert.match(r.function.message, /\n {2}see: .*#code-generation-for-named-packages-lootlesscodegenlock$/);
    assert.match(r.eval.message, /\(eval\)\n {2}fix: compile templates/);
    assert.match(r.worker.message, /a worker from a string \(eval: true\) is refused\n {2}fix: put the worker's code in a file/);
    assert.match(r.inspector.message, /fix: start Node with --inspect while developing/);
    assert.match(r.module.message, /^\[lootless\] lockdown: loading vm after startup is refused\n {2}fix: import vm at the top of the app, before app\.listen\(\)\n {7}or lockdown: \{ strict: true, allowModules: \['vm'\] \} in createApp\n {2}see: .*#in-the-process-applisten$/);
  });

  test('report mode logs the same fix, so development shows it first', async () => {
    const r = await run(`
      import { lockdown } from ${LOCKDOWN};
      const logs = [];
      lockdown({ mode: 'report', strict: true, log: (l) => logs.push(l) });
      Function('return 1');
      console.log(JSON.stringify(logs));`);
    assert.equal(r.length, 1);
    assert.match(r[0], /^\[lootless\] lockdown \(report mode\): Function constructor called; this is refused in production\n {2}fix: compile templates/);
    assert.match(r[0], /\n {2}see: /);
  });
});

describe('[hints] egress refusals', () => {
  test('a host not on the list and a metadata address get different fixes', async () => {
    const r = await run(`
      import net from 'node:net';
      import { guardEgress } from ${EGRESS};
      guardEgress({ allow: ['api.example.com'], log: () => {} });
      const attempt = (host, port) => new Promise((resolve) => {
        const s = net.connect({ host, port });
        s.on('error', (e) => resolve({ message: e.message, code: e.code })).on('connect', () => { s.destroy(); resolve('connected'); });
      });
      console.log(JSON.stringify({ listed: await attempt('127.0.0.1', 9), metadata: await attempt('169.254.169.254', 80) }));`);
    assert.equal(r.listed.code, 'ERR_LOOTLESS_EGRESS');
    assert.match(r.listed.message, /refused \(not on egress\.allow\)\n {2}fix: if the app should reach it: egress: \{ allow: \[\.\.\., '127\.0\.0\.1:9'\] \} in createApp/);
    // the target may come from a request: the fix says this refusal can be the defense working
    assert.match(r.listed.message, /\n {7}if it came from a request .*SSRF defense working/);
    assert.match(r.metadata.message, /refused \(a metadata or link-local address\)\n {2}fix: if the app needs this address .*allowMetadata: true/);
    assert.match(r.metadata.message, /\n {2}see: .*#egress-where-the-app-may-connect$/);
  });
});
