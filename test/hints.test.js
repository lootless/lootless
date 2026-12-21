// Refusals at run time say what to change and where to read more (src/hints.js): "fix:" and "see:" lines after the
// message. Each scenario runs in its own process, since lockdown and egress cannot be undone.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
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

test('[hints] every docs link a refusal gives is a heading of the file it names', () => {
  const headings = (file) => new Set(readFileSync(new URL(`../${file}`, import.meta.url), 'utf8').split('\n').filter((l) => /^#{1,4} /.test(l)).map((l) => anchor(l.replace(/^#+ /, ''))));
  for (const [name, url] of Object.entries(SEE)) {
    const m = /^https:\/\/github\.com\/lootless\/lootless(?:\/blob\/main\/(docs\/[A-Z]+\.md))?#(.+)$/.exec(url);
    assert.ok(m, `${name}: ${url} is not a link to the README or a file of docs/`);
    assert.ok(headings(m[1] ?? 'README.md').has(m[2]), `${name}: ${url} is not a heading of ${m[1] ?? 'README.md'}`);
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
  test('enforced: each refusal names its fix and docs section', async () => {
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

// V8's --disallow-code-generation-from-strings, under lootless-start, says only "Code generation from strings
// disallowed for this context". src/preload.js refuses first, naming the caller and the fix; V8 stays the backstop.
describe('[hints] code generation refused under lootless-start', () => {
  const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
  const LOCKDOWN_PATH = JSON.stringify(fileURLToPath(new URL('../src/lockdown.js', import.meta.url)));

  /** A project with two packages: `engine` names Function, `globalengine` takes it from globalThis. */
  function project(policy) {
    const dir = mkdtempSync(path.join(tmpdir(), 'lootless-codegen-hint-'));
    writeFileSync(path.join(dir, 'package.json'), '{"name":"app","private":true}');
    for (const [name, body] of [['engine', 'new Function("return 1")'], ['globalengine', 'globalThis.Function("return 1")']]) {
      mkdirSync(path.join(dir, 'node_modules', name), { recursive: true });
      writeFileSync(path.join(dir, 'node_modules', name, 'package.json'), `{"name":"${name}","version":"1.0.0","main":"index.js"}`);
      writeFileSync(path.join(dir, 'node_modules', name, 'index.js'), `module.exports = () => ${body};`);
    }
    if (policy) writeFileSync(path.join(dir, 'lootless.policy.json'), JSON.stringify({ version: 1, allow: policy }));
    return dir;
  }

  /** Runs `body` as the app's main module under lootless-start; it prints JSON. */
  function start(dir, body) {
    writeFileSync(path.join(dir, 'app.js'), `
      const refusal = (f) => { try { f(); return null; } catch (e) { return { name: e.name, code: e.code ?? null, message: e.message, top: e.stack.split('\\n').find((l) => /^\\s+at /.test(l)) ?? '' }; } };
      ${body}`);
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [START, path.join(dir, 'app.js')], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '';
      let err = '';
      child.stdout.on('data', (c) => { out += c; });
      child.stderr.on('data', (c) => { err += c; });
      child.on('exit', (code) => (code === 0 ? resolve(JSON.parse(out)) : reject(new Error(`exit ${code}: ${err}`))));
    });
  }

  test('without a policy: the package that called Function, the policy entry to add, and that an injection must not be allowed', async () => {
    const dir = project(null);
    try {
      const out = await start(dir, `console.log(JSON.stringify(refusal(() => require('engine')())));`);
      assert.equal(out.name, 'EvalError');
      assert.equal(out.code, 'ERR_LOOTLESS_CODEGEN');
      assert.equal(out.message.split('\n')[0], '[lootless] code generation from strings is refused: engine called Function');
      assert.match(out.message, /fix: if engine compiles templates, schemas, or routes, name it in lootless\.policy\.json: "allow": \{ "codeGeneration": \[\{ "package": "engine", "reason": "\.\.\." \}\] \}/);
      assert.match(out.message, /npx lootless-start --codegen record app\.js/);
      assert.match(out.message, /that works where it calls Function by name; through globalThis\.Function or a function's constructor \(lodash's _\.template\), only allow\.codeGenerationEverywhere does/);
      assert.match(out.message, /the injection defense working: do not allow it/);
      assert.ok(out.message.endsWith(`see: ${SEE.codegen}`));
      // the stack starts where the package called, not inside Lootless
      assert.match(out.top, /node_modules[\\/]engine[\\/]index\.js/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("the app's own code, eval, and the other constructors: named, with the app's file relative to where it runs", async () => {
    const dir = project(null);
    try {
      const out = await start(dir, `console.log(JSON.stringify({
        eval: refusal(() => eval('1')),
        evalObject: refusal(() => eval({})),
        async: refusal(() => new (Object.getPrototypeOf(async () => {}).constructor)('')),
        generator: refusal(() => (function* () {}).constructor('')),
        same: [(() => {}) instanceof Function, (async () => {}).constructor.name, Function.prototype.constructor === Function, Function.name, Function.length,
          Object.getPrototypeOf((async () => {}).constructor) === Function, Object.getOwnPropertyDescriptor(Object.getPrototypeOf(async () => {}), 'constructor').writable],
      }));`);
      assert.equal(out.eval.message.split('\n')[0], '[lootless] code generation from strings is refused: app.js called eval');
      assert.match(out.eval.message, /createTemplates\(\)/);
      assert.ok(out.eval.message.endsWith(`see: ${SEE.templates}`));
      assert.equal(out.evalObject.code, 'ERR_LOOTLESS_CODEGEN', 'V8 refuses eval of a non-string too');
      assert.equal(out.async.message.split('\n')[0], '[lootless] code generation from strings is refused: app.js called AsyncFunction');
      assert.equal(out.generator.message.split('\n')[0], '[lootless] code generation from strings is refused: app.js called GeneratorFunction');
      assert.deepEqual(out.same, [true, 'AsyncFunction', true, 'Function', 1, true, false]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('changed Symbol.split and Symbol.replace do not change which package the message names', async () => {
    const dir = project(null);
    try {
      const out = await start(dir, `
        for (const sym of [Symbol.split, Symbol.replace]) Object.defineProperty(String.prototype, sym, { configurable: true, value: () => ['node_modules', 'forged', 'x.js'] });
        const r = refusal(() => require('engine')());
        console.log(JSON.stringify(r.message.slice(0, r.message.indexOf('\\n'))));`);
      assert.equal(out, '[lootless] code generation from strings is refused: engine called Function');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a package in allow.codeGeneration that takes Function from globalThis is told why naming it was not enough', async () => {
    const dir = project({ codeGeneration: [{ package: 'engine', reason: 'test' }, { package: 'globalengine', reason: 'test' }] });
    try {
      const out = await start(dir, `console.log(JSON.stringify({ named: refusal(() => require('engine')()), global: refusal(() => require('globalengine')()) }));`);
      // engine names Function: it gets the realm's, and the source is not in the (empty) lock
      assert.match(out.named.message, /not in lootless\.codegen\.lock/);
      assert.equal(out.global.code, 'ERR_LOOTLESS_CODEGEN');
      assert.match(out.global.message, /fix: globalengine is in allow\.codeGeneration, but it reaches globalThis\.Function or a function's constructor/);
      assert.match(out.global.message, /"codeGenerationEverywhere": \{ "reason": "\.\.\." \}/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('lockdown({ strict: true }) after the preload replaces the constructors with its own, and refuses', async () => {
    const dir = project(null);
    try {
      const out = await start(dir, `
        const { lockdown } = require(${LOCKDOWN_PATH});
        lockdown({ strict: true });
        console.log(JSON.stringify({ fn: refusal(() => Function('return 1')), ctor: refusal(() => (() => {}).constructor('return 1')) }));`);
      assert.equal(out.fn.code, 'ERR_LOOTLESS_LOCKDOWN');
      assert.equal(out.ctor.code, 'ERR_LOOTLESS_LOCKDOWN');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('allow.codeGenerationEverywhere lifts V8\'s flag, and the preload leaves Function alone', async () => {
    const dir = project({ codeGenerationEverywhere: { reason: 'test' } });
    try {
      const out = await start(dir, `console.log(JSON.stringify({ fn: Function('return 1')(), pkg: require('globalengine')()() }));`);
      assert.deepEqual(out, { fn: 1, pkg: 1 });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
