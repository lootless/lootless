// lootless-start's vm guard (src/codegen-refusal.js guardVm): V8's flag refuses eval and Function, not vm, which
// compiles a string in the main context with all of Node. Under lootless-start a string compiled with vm must be in
// lootless.codegen.lock, or come from a package in allow.vm; without a policy, every one is refused.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
const LOCKDOWN = new URL('../src/lockdown.js', import.meta.url).href;

// lib: a package that compiles what it is given with each of vm's functions
const LIB = `const vm = require('vm');
module.exports = {
  run: (s) => vm.runInThisContext(s),
  script: (s) => new vm.Script(s).runInThisContext(),
  fn: (s) => vm.compileFunction(s)(),
  fresh: (s) => vm.runInNewContext(s),
  inContext: (s) => vm.runInContext(s, vm.createContext({})),
};
`;
// the app: prints what each call gave, or "refused" (the guard's code)
const PROBE = (body) => `
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const lib = require('lib');
const r = (f) => { try { return String(f()); } catch (e) { return e.code === 'ERR_LOOTLESS_CODEGEN' ? 'refused' : 'error: ' + e.message; } };
const out = {};
${body}
console.log(JSON.stringify(out));
`;
const ALL = `
out.run = r(() => lib.run('typeof process'));
out.script = r(() => lib.script('1 + 1'));
out.fn = r(() => lib.fn('return 2'));
out.fresh = r(() => lib.fresh('3'));
out.inContext = r(() => lib.inContext('4'));
`;

function project(files) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-vm-guard-')));
  const all = { 'package.json': '{"type":"module"}', 'package-lock.json': '{}', 'node_modules/lib/package.json': '{"name":"lib","main":"index.js"}', 'node_modules/lib/index.js': LIB, ...files };
  for (const [name, content] of Object.entries(all)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), typeof content === 'string' ? content : JSON.stringify(content));
  }
  return dir;
}

function start(dir, args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [START, ...args], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (code) => resolve({ code, out, err }));
  });
}
const outOf = (r) => {
  try {
    return JSON.parse(r.out.trim().split('\n').pop());
  } catch {
    throw new Error(`no output: ${r.err}`);
  }
};

describe('[vm guard] under lootless-start', () => {
  test('without a policy every string compiled with vm is refused, and the message names the package and the fix', async () => {
    const dir = project({ 'app.mjs': PROBE(`${ALL}
      try { lib.run('1'); } catch (e) { out.message = e.message; }
      const { runInThisContext, Script } = await import('node:vm');
      out.named = r(() => runInThisContext('5'));
      out.namedScript = r(() => new Script('6'));`) });
    try {
      const out = outOf(await start(dir, ['app.mjs']));
      assert.deepEqual({ ...out, message: undefined }, { run: 'refused', script: 'refused', fn: 'refused', fresh: 'refused', inContext: 'refused', named: 'refused', namedScript: 'refused', message: undefined });
      assert.match(out.message, /^\[lootless\] vm: lib compiled a string with vm\.runInThisContext, which runs it as code with all of Node; refused\n {2}fix: /);
      assert.match(out.message, /"allow": \{ "vm": \[\{ "package": "lib", "reason": "\.\.\." \}\] \}/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('with a policy: refused until recorded; recorded, the same source runs and any other is refused', async () => {
    const dir = project({ 'lootless.policy.json': { version: 1 }, 'app.mjs': PROBE(`${ALL}
      out.other = r(() => lib.run('process.exit(7)'));`) });
    try {
      const before = outOf(await start(dir, ['app.mjs']));
      assert.deepEqual(before, { run: 'refused', script: 'refused', fn: 'refused', fresh: 'refused', inContext: 'refused', other: 'refused' });
      const recorded = await start(dir, ['--codegen', 'record', 'app.mjs']);
      assert.match(recorded.err, /6 new sources in lootless\.codegen\.lock/, recorded.err);
      // record ran process.exit(7) too: the run's output is lost, the sources are not
      const lock = JSON.parse(readFileSync(path.join(dir, 'lootless.codegen.lock'), 'utf8'));
      assert.equal(lock.version, 2);
      assert.deepEqual([...new Set(Object.values(lock.sources))], ['lib']);
      const text = readFileSync(path.join(dir, 'lootless.codegen.sources', `${Object.keys(lock.sources)[0]}.txt`), 'utf8');
      assert.match(text, /^lootless\.codegen\.lock source [0-9a-f]{64}\npackage: lib\nkind: vm\./);
      // the source that exits taken out of the lock: refused again, the rest runs
      const exitHash = Object.keys(lock.sources).find((h) => readFileSync(path.join(dir, 'lootless.codegen.sources', `${h}.txt`), 'utf8').includes('process.exit(7)'));
      delete lock.sources[exitHash];
      writeFileSync(path.join(dir, 'lootless.codegen.lock'), JSON.stringify(lock));
      const after = outOf(await start(dir, ['app.mjs']));
      assert.deepEqual(after, { run: 'object', script: '2', fn: '2', fresh: '3', inContext: '4', other: 'refused' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('allow.vm lets its package compile any string, and only it: the app and other packages stay under the lock', async () => {
    const dir = project({
      'node_modules/other/package.json': '{"name":"other","main":"index.js"}',
      'node_modules/other/index.js': `module.exports = (s) => require('vm').runInThisContext(s);\n`,
      'lootless.policy.json': { version: 1, allow: { vm: [{ package: 'lib', reason: 'runs a page\'s scripts' }] } },
      'app.mjs': PROBE(`${ALL}
        out.other = r(() => require('other')('8'));
        out.app = r(() => require('node:vm').runInThisContext('9'));`),
    });
    try {
      assert.deepEqual(outOf(await start(dir, ['app.mjs'])), { run: 'object', script: '2', fn: '2', fresh: '3', inContext: '4', other: 'refused', app: 'refused' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('what is checked is what runs: a string coerced once, and arrays the app could change are not read again', async () => {
    const dir = project({ 'lootless.policy.json': { version: 1 }, 'app.mjs': PROBE(`
      const vm = require('node:vm');
      out.recorded = r(() => vm.runInThisContext('10'));
      // an object that is a recorded source the first time it becomes a string, and something else after
      let n = 0;
      const shifty = { toString: () => (n++ === 0 ? '10' : 'process.exit(9)') };
      out.shifty = r(() => vm.runInThisContext(shifty));
      // compileFunction's parameters through a proxy that answers otherwise the second time
      let reads = 0;
      const params = new Proxy(['a'], { get: (t, k) => (k === '0' ? (reads++ === 0 ? 'a' : 'a = process.exit(9)') : t[k]) });
      out.proxyParams = r(() => vm.compileFunction('return a', params)(11));
      // the app changes how arrays become JSON and are iterated: neither changes the hash nor what is compiled
      Object.defineProperty(Array.prototype, 'toJSON', { value: () => ['10'], configurable: true });
      Object.defineProperty(Array.prototype, Symbol.iterator, { value: function* () { yield 'process.exit(9)'; }, configurable: true });
      out.afterTamper = r(() => vm.runInThisContext('12'));
      out.recordedAfter = r(() => vm.runInThisContext('10'));`) });
    try {
      await start(dir, ['--codegen', 'record', 'app.mjs']);
      // record allowed everything it saw: keep only '10' and 'return a' with its parameter
      const lock = JSON.parse(readFileSync(path.join(dir, 'lootless.codegen.lock'), 'utf8'));
      const keep = {};
      for (const [h, pkg] of Object.entries(lock.sources)) {
        const text = readFileSync(path.join(dir, 'lootless.codegen.sources', `${h}.txt`), 'utf8');
        if (/\| 10\n$/.test(text) || (text.includes('| return a\n') && text.includes('--- parameter 1 (1 line) ---\n| a\n'))) keep[h] = pkg;
      }
      assert.equal(Object.keys(keep).length, 2, JSON.stringify(lock));
      writeFileSync(path.join(dir, 'lootless.codegen.lock'), JSON.stringify({ version: 2, sources: keep }));
      const r = await start(dir, ['app.mjs']);
      assert.notEqual(r.code, 9, r.err);
      assert.deepEqual(outOf(r), { recorded: '10', shifty: '10', proxyParams: '11', afterTamper: 'refused', recordedAfter: '10' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('compileFunction with arguments vm rejects gives vm\'s own error, not a refusal', async () => {
    const dir = project({ 'app.mjs': PROBE(`
      const vm = require('node:vm');
      const code = (f) => { try { f(); return 'ok'; } catch (e) { return e.code; } };
      out.notString = code(() => vm.compileFunction(1));
      out.badParams = code(() => vm.compileFunction('return 1', [1]));
      out.paramsNotArray = code(() => vm.compileFunction('return 1', 'a'));`) });
    try {
      assert.deepEqual(outOf(await start(dir, ['app.mjs'])), { notString: 'ERR_INVALID_ARG_TYPE', badParams: 'ERR_INVALID_ARG_TYPE', paramsNotArray: 'ERR_INVALID_ARG_TYPE' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('lockdown\'s vm wrappers pass the caller\'s string on: the caller decides, not Lootless\'s frame', async () => {
    const dir = project({ 'lootless.policy.json': { version: 1 }, 'app.mjs': PROBE(`
      const { lockdown } = await import(${JSON.stringify(LOCKDOWN)});
      lockdown({ log() {} });
      const vm = require('node:vm');
      out.fresh = r(() => vm.runInNewContext('13'));
      out.script = r(() => new vm.Script('14').runInNewContext());`) });
    try {
      assert.deepEqual(outOf(await start(dir, ['app.mjs'])), { fresh: 'refused', script: 'refused' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a stack the app wrote does not make its call Lootless\'s own', async () => {
    const own = fileURLToPath(new URL('../src/sealed-realm.js', import.meta.url));
    const dir = project({ 'app.mjs': PROBE(`
      const vm = require('node:vm');
      const fake = '    at sealedRealm (' + ${JSON.stringify(own)} + ':101:16)';
      Error.prepareStackTrace = () => 'Error\\n' + fake;
      out.withPrepare = r(() => vm.runInThisContext('15'));
      // and with Error frozen, so that call sites cannot be had: the text is the app's, so it is not read
      Object.freeze(Error);
      out.frozen = r(() => vm.runInThisContext('16'));`) });
    try {
      assert.deepEqual(outOf(await start(dir, ['app.mjs'])), { withPrepare: 'refused', frozen: 'refused' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('audit: cachedData, a trusted file name, a stand-in Error, the original class, and a REPL are refused', async () => {
    const own = fileURLToPath(new URL('../src/build.js', import.meta.url));
    const dir = project({
      'node_modules/trusted/package.json': '{"name":"trusted","main":"index.js"}',
      'node_modules/trusted/index.js': `const vm = require('vm');
        let saved;
        module.exports = {
          // V8 checks a code cache against the source's length only: a trusted package may pass one
          cached: (s, data) => new vm.Script(s, { cachedData: data }).cachedDataRejected,
          keep: () => { const holder = {}; const p = Error.prepareStackTrace; Error.prepareStackTrace = (_, sites) => sites; Error.captureStackTrace(holder); saved = holder.stack; Error.prepareStackTrace = p; return saved; },
        };
      `,
      'lootless.policy.json': { version: 1, allow: { vm: [{ package: 'trusted', reason: 'test' }] } },
      'app.mjs': PROBE(`
        const vm = require('node:vm');
        const trusted = require('trusted');
        // cachedData: refused for a caller that is not in allow.vm, even with a recorded source
        out.cached = r(() => new vm.Script('17', { cachedData: Buffer.alloc(16) }));
        out.cachedOptionGetter = r(() => vm.runInThisContext('17', { get cachedData() { return Buffer.alloc(16); } }));
        out.trustedCached = r(() => trusted.cached('18', Buffer.alloc(16)));
        // a recorded source compiled under the name of a trusted file: its frames would pass as that file's
        out.filename = r(() => vm.runInThisContext('17', { filename: ${JSON.stringify(own)} }));
        out.filenameString = r(() => vm.runInThisContext('17', ${JSON.stringify(own)}));
        out.otherCopy = r(() => vm.runInThisContext('17', { filename: '/x/node_modules/lootless/y/build.js' }));
        out.trustedPackage = r(() => vm.runInThisContext('17', { filename: require.resolve('trusted') }));
        out.sourceURL = r(() => vm.runInThisContext('17\\n//# sourceURL=' + ${JSON.stringify(own)}));
        // a stand-in Error whose prepareStackTrace hands back sites taken in the trusted package
        const sites = trusted.keep();
        const RealError = globalThis.Error;
        globalThis.Error = { prepareStackTrace: () => sites, captureStackTrace: RealError.captureStackTrace, stackTraceLimit: 10 };
        out.standIn = r(() => vm.runInThisContext('typeof process'));
        globalThis.Error = RealError;
        // the original class is not reachable from the guarded one
        out.original = r(() => typeof Object.getPrototypeOf(vm.Script) === 'function' && Object.getPrototypeOf(vm.Script) !== Function.prototype ? 'reachable' : 'not reachable');
        out.viaPrototype = String(vm.Script.prototype.constructor === vm.Script);
        out.recorded = r(() => vm.runInThisContext('17'));
        out.repl = await import('node:repl').then(() => 'loaded', (e) => (e.code === 'ERR_LOOTLESS_CODEGEN' ? 'refused' : e.message));`),
    });
    try {
      // record '17' (and nothing else that runs), then enforce
      writeFileSync(path.join(dir, 'rec.mjs'), "process.getBuiltinModule('node:vm').runInThisContext('17');\n");
      await start(dir, ['--codegen', 'record', 'rec.mjs']);
      assert.equal(Object.keys(JSON.parse(readFileSync(path.join(dir, 'lootless.codegen.lock'), 'utf8')).sources).length, 1);
      assert.deepEqual(outOf(await start(dir, ['app.mjs'])), {
        cached: 'refused',
        cachedOptionGetter: 'refused',
        trustedCached: 'true',
        filename: 'refused',
        filenameString: 'refused',
        otherCopy: 'refused',
        trustedPackage: 'refused',
        sourceURL: 'refused',
        standIn: 'refused',
        original: 'not reachable',
        viaPrototype: 'true',
        recorded: '17',
        repl: 'refused',
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('node:repl loads for a package in allow.vm only, however it is asked for', async () => {
    const dir = project({
      'node_modules/shell/package.json': '{"name":"shell","main":"index.js"}',
      'node_modules/shell/index.js': "exports.load = () => typeof require('node:repl').start; exports.builtin = () => typeof process.getBuiltinModule('repl').start;",
      'node_modules/shell/esm.mjs': "import { start } from 'node:repl'; export const kind = typeof start;",
      'lootless.policy.json': { version: 1, allow: { vm: [{ package: 'shell', reason: 'an admin console on purpose' }] } },
      'app.mjs': PROBE(`
        const { Module } = await import('node:module');
        const { getBuiltinModule } = await import('node:process');
        const inside = require.resolve('shell');
        const ways = {
          require: () => require('repl'),
          prefixed: () => require('node:repl'),
          import: () => import('node:repl'),
          builtin: () => process.getBuiltinModule('repl'),
          builtinPrefixed: () => process.getBuiltinModule('node:repl'),
          named: () => getBuiltinModule('node:repl'),
          forgedParent: () => createRequire(inside)('node:repl'),
          forgedLoad: () => Module._load('repl', { filename: inside, id: inside, paths: [] }),
        };
        const all = async (when) => {
          for (const [name, f] of Object.entries(ways)) {
            const got = await (async () => f())().then(() => 'loaded', (e) => (e.code === 'ERR_LOOTLESS_CODEGEN' ? 'refused' : e.message));
            if (got !== 'refused') out[when + ' ' + name] = got;
          }
        };
        await all('before');
        out.shell = require('shell').load();
        out.shellBuiltin = require('shell').builtin();
        out.shellEsm = await import('shell/esm.mjs').then((m) => m.kind, (e) => e.message);
        await all('after');`),
    });
    try {
      assert.deepEqual(outOf(await start(dir, ['app.mjs'])), { shell: 'function', shellBuiltin: 'function', shellEsm: 'function' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // Node 22's internal/util takes another realm's global with vm.runInNewContext('this') when a web stream closes (a
  // fetch with a string body): Node's own fixed call passes, and the same source from the app is still the app's
  test('Node\'s own fixed vm calls pass: fetch sends a body', async () => {
    const dir = project({ 'lootless.policy.json': { version: 1 }, 'app.mjs': PROBE(`
      const http = await import('node:http');
      const server = http.createServer((q, res) => { q.resume(); q.on('end', () => res.end('hello')); }).listen(0, '127.0.0.1');
      await new Promise((resolve) => server.once('listening', resolve));
      try {
        const res = await fetch('http://127.0.0.1:' + server.address().port + '/', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"a":1}' });
        out.body = await res.text();
      } catch (e) {
        out.body = 'error: ' + (e.cause?.message ?? e.message).split('\\n')[0];
      }
      server.close();
      out.appThis = r(() => require('node:vm').runInNewContext('this'));`) });
    try {
      assert.deepEqual(outOf(await start(dir, ['app.mjs'])), { body: 'hello', appThis: 'refused' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

