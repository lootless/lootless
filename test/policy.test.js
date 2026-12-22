// lootless.policy.json: validation, discovery, and what lootless-start, lockdown, and lootless-check do with it.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { findPolicy, loadPolicy, globMatcher } from '../src/policy.js';

const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
const CHECK = fileURLToPath(new URL('../bin/lootless-check.js', import.meta.url));
const LOCKDOWN = new URL('../src/lockdown.js', import.meta.url).href;

/** A project folder: package.json, a lockfile (so it is the root), and the given files. */
function project(files = {}) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-policy-')));
  writeFileSync(path.join(dir, 'package.json'), '{"type":"module"}');
  writeFileSync(path.join(dir, 'package-lock.json'), '{}');
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    if (content === null) mkdirSync(path.join(dir, name), { recursive: true });
    else writeFileSync(path.join(dir, name), typeof content === 'string' ? content : JSON.stringify(content));
  }
  return dir;
}

function runStart(args, opts = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [START, ...args], { stdio: ['ignore', 'pipe', 'pipe'], ...opts });
    let out = '';
    let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (code) => resolve({ code, out, err }));
  });
}

describe('[policy] the file', () => {
  test('a valid policy loads, with paths resolved from its folder', () => {
    const dir = project({ data: null, 'lootless.policy.json': { version: 1, allow: { write: [{ path: './data', reason: 'uploads' }], addons: [{ package: '@scope/native', reason: 'hashing' }], worker: { reason: 'reports' } }, check: { ignore: [{ rule: 'eval', path: './src/legacy/**', reason: 'reviewed' }] } } });
    try {
      const p = loadPolicy(path.join(dir, 'lootless.policy.json'));
      assert.deepEqual(p.write, [{ path: path.join(dir, 'data'), reason: 'uploads' }]);
      assert.deepEqual(p.addons, [{ package: '@scope/native', reason: 'hashing' }]);
      assert.deepEqual(p.worker, { reason: 'reports' });
      assert.equal(p.childProcess, null);
      assert.deepEqual(p.ignore, [{ rule: 'eval', path: 'src/legacy/**', reason: 'reviewed' }]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('anything unknown, missing, or unexplained is refused, naming the field', () => {
    const dir = project({ data: null, 'node_modules/x': null });
    const file = path.join(dir, 'lootless.policy.json');
    const refused = (policy, pattern) => {
      writeFileSync(file, typeof policy === 'string' ? policy : JSON.stringify(policy));
      assert.throws(() => loadPolicy(file), pattern, JSON.stringify(policy));
    };
    try {
      refused('{ version: 1 }', /not valid JSON/);
      refused({ allow: {} }, /version: must be 1/);
      refused({ version: 1, alow: {} }, /unknown key "alow"/);
      refused({ version: 1, allow: { codegen: { reason: 'x'.repeat(9) } } }, /allow: unknown key "codegen"/);
      refused({ version: 1, allow: { worker: {} } }, /allow\.worker: needs a "reason"/);
      refused({ version: 1, allow: { worker: { reason: '  ' } } }, /needs a "reason"/);
      refused({ version: 1, allow: { write: [{ path: './data' }] } }, /allow\.write\[0\]: needs a "reason"/);
      refused({ version: 1, allow: { write: [{ path: './nothing', reason: 'uploads' }] } }, /does not exist/);
      refused({ version: 1, allow: { write: { path: './data', reason: 'uploads' } } }, /must be an array/);
      refused({ version: 1, allow: { addons: [{ package: '../evil', reason: 'hashing' }] } }, /needs a "package" name/);
      refused({ version: 1, check: { ignore: [{ rule: 'eval', path: '../other/**', reason: 'reviewed' }] } }, /glob relative to the policy file/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a write path may not hold code: the project root, node_modules, or a folder above them', () => {
    const dir = project({ data: null, 'node_modules/pkg': null });
    const file = path.join(dir, 'lootless.policy.json');
    try {
      for (const p of ['.', './node_modules', './node_modules/pkg', '..']) {
        writeFileSync(file, JSON.stringify({ version: 1, allow: { write: [{ path: p, reason: 'testing' }] } }));
        assert.throws(() => loadPolicy(file), /holds the app's code/, p);
      }
      writeFileSync(file, JSON.stringify({ version: 1, allow: { write: [{ path: './data', reason: 'testing' }] } }));
      assert.doesNotThrow(() => loadPolicy(file));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('found from an entry file or a folder below the project root, and not above it', () => {
    const dir = project({ 'src/app/main.js': '', 'lootless.policy.json': { version: 1 } });
    try {
      assert.equal(findPolicy(path.join(dir, 'src', 'app', 'main.js')), path.join(dir, 'lootless.policy.json'));
      assert.equal(findPolicy(path.join(dir, 'src')), path.join(dir, 'lootless.policy.json'));
      const inner = project({ 'main.js': '' });
      assert.equal(findPolicy(path.join(inner, 'main.js')), null);
      rmSync(inner, { recursive: true, force: true });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('globs match paths relative to the policy folder', () => {
    const m = (g, p) => globMatcher(g)(p);
    assert.ok(m('src/**', 'src/a/b.js'));
    assert.ok(m('src/**/x.js', 'src/x.js'));
    assert.ok(m('src/**/x.js', 'src/a/b/x.js'));
    assert.ok(m('src/*.js', 'src/a.js'));
    assert.ok(!m('src/*.js', 'src/a/b.js'));
    assert.ok(!m('src/**', 'srcx/a.js'));
    assert.ok(m('a.b.js', 'a.b.js'));
    assert.ok(!m('a.b.js', 'aXb.js'));
  });
});

describe('[policy] lootless-start', () => {
  test('the policy opens what it declares, and nothing else', async () => {
    const dir = project({ data: null, 'main.js': `
      import { writeFileSync, readFileSync } from 'node:fs';
      import { spawnSync } from 'node:child_process';
      const r = (f) => { try { f(); return 'ok'; } catch (e) { return e.code; } };
      const data = ${JSON.stringify('PLACEHOLDER')};
      console.log(JSON.stringify({
        writeData: r(() => writeFileSync(data + '/x.txt', 'x')),
        readData: r(() => readFileSync(data + '/x.txt')),
        writeRoot: r(() => writeFileSync(${JSON.stringify('ROOT')} + '/x.js', 'x')),
        spawn: r(() => { const s = spawnSync(process.execPath, ['-e', '1']); if (s.error) throw s.error; }),
      }));` });
    try {
      const main = path.join(dir, 'main.js');
      const { readFileSync } = await import('node:fs');
      writeFileSync(main, readFileSync(main, 'utf8').replace('"PLACEHOLDER"', JSON.stringify(path.join(dir, 'data'))).replace('"ROOT"', JSON.stringify(dir)));
      writeFileSync(path.join(dir, 'lootless.policy.json'), JSON.stringify({ version: 1, allow: { write: [{ path: './data', reason: 'uploads' }] } }));
      const r = await runStart([main]);
      assert.deepEqual(JSON.parse(r.out), { writeData: 'ok', readData: 'ok', writeRoot: 'ERR_ACCESS_DENIED', spawn: 'ERR_ACCESS_DENIED' }, r.err);
      assert.match(r.err, /policy: .*lootless\.policy\.json/);
      writeFileSync(path.join(dir, 'lootless.policy.json'), JSON.stringify({ version: 1, allow: { write: [{ path: './data', reason: 'uploads' }], childProcess: { reason: 'converts images' } } }));
      assert.equal(JSON.parse((await runStart([main])).out).spawn, 'ok');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('with a policy, --allow-* options are refused (exceptions are declared in the policy, where they are reviewed)', async () => {
    const dir = project({ data: null, 'main.js': 'console.log("ran")', 'lootless.policy.json': { version: 1 } });
    try {
      for (const args of [['--allow-child-process'], ['--allow-write', path.join(dir, 'data')], ['--allow-code-generation']]) {
        const r = await runStart([...args, path.join(dir, 'main.js')]);
        assert.equal(r.code, 2, args.join(' '));
        assert.match(r.err, /declare what it needs there/);
        assert.equal(r.out, '');
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('an invalid policy stops the app before it starts', async () => {
    const dir = project({ 'main.js': 'console.log("ran")', 'lootless.policy.json': { version: 1, allow: { worker: {} } } });
    try {
      const r = await runStart([path.join(dir, 'main.js')]);
      assert.equal(r.code, 2);
      assert.match(r.err, /allow\.worker: needs a "reason"/);
      assert.equal(r.out, '');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

test('[policy] lockdown loads native addons only from the packages in allow.addons', () => {
  const dir = project({ 'node_modules/good/x.node': 'not a binary', 'node_modules/@s/good/x.node': 'not a binary', 'node_modules/bad/x.node': 'not a binary', 'lootless.policy.json': { version: 1, allow: { addons: [{ package: 'good', reason: 'hashing' }, { package: '@s/good', reason: 'hashing' }] } } });
  try {
    const script = `
      import { lockdown } from ${JSON.stringify(LOCKDOWN)};
      lockdown({ log() {} });
      const r = (f) => { try { f(); return 'loaded'; } catch (e) { return /lockdown/.test(e.message) ? 'refused' : 'tried'; } };
      const at = (p) => ${JSON.stringify(dir)} + '/node_modules/' + p + '/x.node';
      console.log(JSON.stringify({ good: r(() => process.dlopen({ exports: {} }, at('good'))), scoped: r(() => process.dlopen({ exports: {} }, at('@s/good'))), bad: r(() => process.dlopen({ exports: {} }, at('bad'))) }));`;
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', env: { ...process.env, LOOTLESS_POLICY: path.join(dir, 'lootless.policy.json') } });
    // 'tried': lockdown let it through and the loader rejected the fake binary
    assert.deepEqual(JSON.parse(r.stdout), { good: 'tried', scoped: 'tried', bad: 'refused' }, r.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('[policy] lootless-check skips findings under check.ignore, for that rule only, and counts them', () => {
  const dir = project({ 'src/legacy/a.js': 'eval(x); require(name);', 'src/b.js': 'eval(x)', 'lootless.policy.json': { version: 1, check: { ignore: [{ rule: 'eval', path: 'src/legacy/**', reason: 'reviewed in #12' }] } } });
  try {
    const r = spawnSync(process.execPath, [CHECK, '--json', path.join(dir, 'src')], { encoding: 'utf8' });
    const out = JSON.parse(r.stdout);
    assert.deepEqual(out.findings.map((f) => [path.relative(dir, f.file).split(path.sep).join('/'), f.rule]).sort(), [['src/b.js', 'eval'], ['src/legacy/a.js', 'dynamic-load']]);
    assert.equal(out.ignoredByPolicy, 1);
    assert.equal(r.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe('[policy] code generation for named packages only (allow.codeGeneration)', () => {
  // gen (CommonJS, strict, with a hashbang) and genm (ESM) may generate code; other may not
  const files = {
    'node_modules/gen/package.json': { name: 'gen', main: 'index.js' },
    'node_modules/gen/index.js': "#!/usr/bin/env node\n'use strict';\nconst strict = (function () { return this === undefined; })();\nmodule.exports = { run: (s) => Function(s)(), strict, line: () => new Error('x').stack.split('\\n')[1] };\n",
    'node_modules/genm/package.json': { name: 'genm', type: 'module', exports: './index.js' },
    'node_modules/genm/index.js': 'export const run = (s) => Function(s)();\n',
    'node_modules/other/package.json': { name: 'other', main: 'index.js' },
    'node_modules/other/index.js': 'module.exports = { run: (s) => Function(s)() };\n',
    // modules that declare their own Function, a directive without a semicolon, and ESM syntax in a .js without "type"
    'node_modules/gen/own.js': 'var Function = 1;\nfunction g() {}\nmodule.exports = typeof Function;\n',
    'node_modules/gen/nosemi.js': '"use strict"\nmodule.exports = (function () { return this === undefined; })();\n',
    'node_modules/gen/esm.js': 'export default Function("return 9")();\n',
    // a package that vendors a folder named like an allowed one is not that package
    'node_modules/innocent/package.json': { name: 'innocent', main: 'vendor/node_modules/gen/index.js' },
    'node_modules/innocent/vendor/node_modules/gen/index.js': 'module.exports = { run: (s) => Function(s)() };\n',
    'lootless.policy.json': { version: 1, allow: { codeGeneration: [{ package: 'gen', reason: 'compiles templates' }, { package: 'genm', reason: 'compiles templates' }] } },
  };
  const MAIN = `
    import { createRequire } from 'node:module';
    const require = createRequire(import.meta.url);
    const r = (f) => { try { return String(f()); } catch (e) { return e instanceof EvalError ? 'refused' : e.constructor.name + ': ' + e.message; } };
    const gen = require('gen');
    const genm = await import('genm');
    const other = require('other');
    const hooks = await import(${JSON.stringify(new URL('../src/preload.js', import.meta.url).href)});
    console.log(JSON.stringify({
      gen: r(() => gen.run('return 1 + 1')),
      genm: r(() => genm.run('return 2 + 1')),
      other: r(() => other.run('return 4')),
      main: r(() => new Function('return 5')()),
      gadget: r(() => ({}).constructor.constructor('return process')()),
      noProcess: r(() => gen.run('return typeof process + typeof require + typeof Buffer')),
      polluteRealm: r(() => gen.run('Object.prototype.polluted = 1; return ({}).polluted')),
      ownFunction: r(() => require('gen/own.js')),
      noSemicolonStrict: r(() => require('gen/nosemi.js')),
      esmSyntax: String((await import('gen/esm.js')).default),
      vendored: r(() => require('innocent').run('return 1')),
      take: r(() => hooks.take('guess')),
      stillStrict: String(gen.strict),
      line: /index\\.js:4:/.test(gen.line()) ? 'kept' : gen.line(),
    }));`;

  test('named packages (CommonJS and ESM) turn strings into code; other packages and the app do not', async () => {
    const dir = project({ ...files, 'main.js': MAIN });
    try {
      const r = await runStart(['--codegen', 'report', path.join(dir, 'main.js')]);
      const out = JSON.parse(r.out);
      assert.deepEqual(
        { gen: out.gen, genm: out.genm, other: out.other, main: out.main, gadget: out.gadget },
        { gen: '2', genm: '3', other: 'refused', main: 'refused', gadget: 'refused' },
        r.err,
      );
      // audit: modules declaring Function, a directive without a semicolon, ESM syntax in a .js without "type"
      assert.deepEqual({ ownFunction: out.ownFunction, noSemicolonStrict: out.noSemicolonStrict, esmSyntax: out.esmSyntax }, { ownFunction: 'number', noSemicolonStrict: 'true', esmSyntax: '9' });
      // audit: a folder named like an allowed package inside another package is not that package
      assert.equal(out.vendored, 'refused');
      assert.equal(out.stillStrict, 'true', "'use strict' stays the module's first statement");
      assert.equal(out.line, 'kept', 'line numbers do not move');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('code generated there sees no Node globals, cannot extend the realm, and cannot get the realm by asking', async () => {
    const dir = project({ ...files, 'main.js': MAIN });
    try {
      const out = JSON.parse((await runStart(['--codegen', 'report', path.join(dir, 'main.js')])).out);
      assert.equal(out.noProcess, 'undefinedundefinedundefined');
      assert.equal(out.polluteRealm, 'undefined', "the realm's prototypes are not extensible");
      assert.equal(out.take, 'refused', 'take() without a token from a rewritten module');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('imported without lootless-start preloading it, the module installs nothing', () => {
    const dir = project(files);
    try {
      const script = `
        const hooks = await import(${JSON.stringify(new URL('../src/preload.js', import.meta.url).href)});
        const { createRequire } = await import('node:module');
        const gen = createRequire(${JSON.stringify(path.join(dir, 'x.js'))})('gen');
        let r; try { r = gen.run('return 1'); } catch (e) { r = e.constructor.name; }
        console.log(r);`;
      const r = spawnSync(process.execPath, ['--disallow-code-generation-from-strings', '--input-type=module', '-e', script], { encoding: 'utf8', env: { ...process.env, LOOTLESS_POLICY: path.join(dir, 'lootless.policy.json') } });
      assert.equal(r.stdout.trim(), 'EvalError', r.stderr);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('codeGenerationEverywhere is the whole-process exception, named as such', async () => {
    const dir = project({ 'main.js': 'console.log(new Function("return 6")())', 'lootless.policy.json': { version: 1, allow: { codeGenerationEverywhere: { reason: 'lodash _.template at run time' } } } });
    try {
      const r = await runStart([path.join(dir, 'main.js')]);
      assert.equal(r.out.trim(), '6', r.err);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('[policy] audit regressions: the code-generation realm', () => {
  const files = {
    'node_modules/gen/package.json': { name: 'gen', main: 'index.js' },
    'node_modules/gen/index.js': 'module.exports = { run: (s, ...a) => Function(s)(...a), sloppy: (s, o) => Function("o", s)(o) };\n',
    'lootless.policy.json': { version: 1, allow: { codeGeneration: [{ package: 'gen', reason: 'compiles templates' }] } },
  };
  const runIn = async (main) => {
    const dir = project({ ...files, 'main.js': main });
    try {
      const r = await runStart(['--codegen', 'report', path.join(dir, 'main.js')], { env: { ...process.env, SECRET: 'hunter2' } });
      return JSON.parse(r.out || JSON.stringify({ err: r.err }));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  // V8 resolved import() in code made by the realm's Function against the calling script: the main loader
  test('generated code cannot import(), however it compiles its code', async () => {
    const out = await runIn(`
      import { createRequire } from 'node:module';
      const gen = createRequire(import.meta.url)('gen');
      const tries = {
        direct: 'return import("node:process")',
        evalIn: 'return eval("import(\\"node:process\\")")',
        nested: 'return Function("return import(\\"node:process\\")")()',
        constructorChain: 'return (() => {}).constructor("return import(\\"node:process\\")")()',
        asyncFunction: 'return (async () => {}).constructor("return await import(\\"node:process\\")")()',
        indirectEval: 'return (0, eval)("import(\\"node:vm\\")")',
      };
      const out = {};
      for (const [n, src] of Object.entries(tries)) {
        try { const m = await gen.run(src); out[n] = 'IMPORTED ' + typeof (m.default ?? m).env; } catch (e) { out[n] = 'refused'; }
      }
      // a realm constructor called by main-realm code (ejs compiles async templates with new AsyncFunction(...))
      for (const kind of ['async () => {}', 'function* () {}', 'async function* () {}', 'function () {}']) {
        try {
          const C = gen.run('return (' + kind + ').constructor');
          const f = new C('return import("node:process")');
          const v = f();
          const m = await (v && typeof v.next === 'function' ? v.next().then((x) => x.value ?? x) : v);
          out['fromMain ' + kind] = 'IMPORTED ' + typeof (m.default ?? m).env;
        } catch (e) { out['fromMain ' + kind] = 'refused'; }
      }
      console.log(JSON.stringify(out));`);
    assert.deepEqual(out, { direct: 'refused', evalIn: 'refused', nested: 'refused', constructorChain: 'refused', asyncFunction: 'refused', indirectEval: 'refused', 'fromMain async () => {}': 'refused', 'fromMain function* () {}': 'refused', 'fromMain async function* () {}': 'refused', 'fromMain function () {}': 'refused' });
  });

  // V8 calls the main Error.prepareStackTrace for errors of every realm; a sloppy frame's receiver is the main global
  test("Error.prepareStackTrace cannot read a frame's receiver; libraries reading call sites keep working", async () => {
    const out = await runIn(`
      import { createRequire } from 'node:module';
      const gen = createRequire(import.meta.url)('gen');
      function handler(o) { return gen.sloppy(\`
        let M; try { o.constructor.constructor('1'); } catch (e) { M = Object.getPrototypeOf(e.constructor); }
        M.prepareStackTrace = (e, cs) => cs;
        let cs; try { null.x; } catch (e) { cs = e.stack; }
        if (!Array.isArray(cs)) return 'no call sites';
        return cs.some((c) => { const t = c.getThis(); return t && t.process; }) || cs.some((c) => c.getFunction()) ? 'MAIN GLOBAL' : 'no receivers';\`, o); }
      // a library's use (callsites, depd): file names and lines, and restoring what it read
      const before = Error.prepareStackTrace;
      Error.prepareStackTrace = (_, sites) => sites;
      const sites = new Error().stack;
      Error.prepareStackTrace = before;
      const library = { file: /main\\.js$/.test(sites[0].getFileName()), line: sites[0].getLineNumber() > 0, restored: Error.prepareStackTrace === before, plain: typeof new Error('x').stack };
      console.log(JSON.stringify({ escape: handler({}), ...library }));`);
    assert.deepEqual(out, { escape: 'no receivers', file: true, line: true, restored: true, plain: 'string' });
  });
});

describe('[policy] audit regressions: the policy and what it opens', () => {
  test('write paths may not hold the entry file or a package; the policy is read from the project root only', () => {
    const dir = project({ 'src/server.js': '', 'packages/api/package.json': '{}', data: null, 'src/lootless.policy.json': { version: 1, allow: { childProcess: { reason: 'planted by a write' } } } });
    const file = path.join(dir, 'lootless.policy.json');
    try {
      for (const p of ['./src', './packages/api', './packages']) {
        writeFileSync(file, JSON.stringify({ version: 1, allow: { write: [{ path: p, reason: 'testing' }] } }));
        assert.throws(() => loadPolicy(file, { entry: path.join(dir, 'src', 'server.js') }), /holds the app's code|has a package\.json/, p);
      }
      writeFileSync(file, JSON.stringify({ version: 1 }));
      assert.equal(findPolicy(path.join(dir, 'src', 'server.js')), file, 'not src/lootless.policy.json');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('write paths are compared by canonical name (case on Windows)', { skip: process.platform !== 'win32' && 'case-insensitive paths' }, () => {
    const dir = project({ 'node_modules/x': null });
    const file = path.join(dir, 'lootless.policy.json');
    try {
      writeFileSync(file, JSON.stringify({ version: 1, allow: { write: [{ path: './NODE_MODULES', reason: 'testing' }] } }));
      assert.throws(() => loadPolicy(file), /holds the app's code/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('lockdown refuses code from a writable directory spelled in another case (Windows)', { skip: process.platform !== 'win32' && 'case-insensitive paths' }, () => {
    const dir = project({ 'data/up.mjs': 'export default "planted";' });
    try {
      const script = `
        import { lockdown } from ${JSON.stringify(LOCKDOWN)};
        lockdown({ log() {} });
        const out = [];
        for (const p of ['data', 'DATA', 'Data']) {
          try { await import(new URL('file:///' + ${JSON.stringify(dir.replace(/\\/g, '/'))} + '/' + p + '/up.mjs').href); out.push('ran'); } catch (e) { out.push(/writable/.test(e.message) ? 'refused' : e.message); }
        }
        console.log(JSON.stringify(out));`;
      const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', env: { ...process.env, LOOTLESS_WRITABLE: path.join(dir, 'data') } });
      assert.deepEqual(JSON.parse(r.stdout), ['refused', 'refused', 'refused'], r.stderr);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('native addons are limited from the first line, not only after lockdown', async () => {
    const dir = project({ 'node_modules/other/x.node': 'not a binary', 'main.cjs': `try { require('./node_modules/other/x.node'); console.log('tried'); } catch (e) { console.log(/allow\\.addons/.test(e.message) ? 'refused' : 'tried'); }`, 'lootless.policy.json': { version: 1, allow: { addons: [{ package: 'good', reason: 'hashing' }] } } });
    try {
      const r = await runStart([path.join(dir, 'main.cjs')]);
      assert.equal(r.out.trim(), 'refused', r.err);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('with a policy, --root is refused too (the policy fixes the project)', async () => {
    const dir = project({ 'main.js': 'console.log("ran")', 'lootless.policy.json': { version: 1 } });
    try {
      const r = await runStart(['--root', path.dirname(dir), path.join(dir, 'main.js')]);
      assert.equal(r.code, 2);
      assert.match(r.err, /--root: .*declare what it needs there/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('check.ignore globs are bounded (a glob is matched against every path)', () => {
    const dir = project();
    const file = path.join(dir, 'lootless.policy.json');
    try {
      writeFileSync(file, JSON.stringify({ version: 1, check: { ignore: [{ rule: 'eval', path: '*a*a*a*a*a*a*a*a*a*b', reason: 'testing' }] } }));
      assert.throws(() => loadPolicy(file), /at most 200 characters and 8 \*/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('[policy] lootless.codegen.lock: only code that was recorded is generated', () => {
  const files = {
    'node_modules/gen/package.json': { name: 'gen', main: 'index.js' },
    'node_modules/gen/index.js': 'module.exports = { run: (s) => Function(s)() };\n',
    'lootless.policy.json': { version: 1, allow: { codeGeneration: [{ package: 'gen', reason: 'compiles templates' }] } },
    // the source to generate comes from the command line; ROOT stands for the project folder
    'main.js': `
      import { createRequire } from 'node:module';
      const gen = createRequire(import.meta.url)('gen');
      const src = process.argv[2].replaceAll('ROOT', JSON.stringify(import.meta.dirname).slice(1, -1));
      try { console.log(String(gen.run(src))); } catch (e) { console.log(e.name === 'EvalError' ? 'refused: ' + e.message : 'error: ' + e.message); }`,
  };
  const lockOf = (dir) => JSON.parse(readFileSync(path.join(dir, 'lootless.codegen.lock'), 'utf8'));
  const run = (dir, src, ...options) => runStart([...options, path.join(dir, 'main.js'), src]);

  test('without a lock every source is refused, and lootless-start says how to record one', async () => {
    const dir = project(files);
    try {
      const r = await run(dir, 'return 1');
      assert.match(r.out, /^refused: .*not in lootless\.codegen\.lock \(sha256 [0-9a-f]{12}\)\n {2}fix: if the app generated it .*npx lootless-start --codegen record app\.js/, r.err);
      // a source built from input is named as an injection, not something to record
      assert.match(r.out, /\n {7}if it was built from input .*it is an injection: do not record it/);
      assert.match(r.out, /\n {2}see: https:\/\/github\.com\/lootless\/lootless\/blob\/main\/docs\/LOCKDOWN\.md#code-generation-for-named-packages-lootlesscodegenlock$/m);
      assert.match(r.err, /no lootless\.codegen\.lock/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('record adds what the app generates; enforced, that code runs and any other is refused', async () => {
    const dir = project(files);
    try {
      const recorded = await run(dir, 'return 1 + 1', '--codegen', 'record');
      assert.equal(recorded.out.trim(), '2', recorded.err);
      assert.match(recorded.err, /1 new source in lootless\.codegen\.lock/);
      const lock = lockOf(dir);
      assert.equal(lock.version, 2);
      assert.deepEqual(Object.values(lock.sources), ['gen'], 'the package that generated it, for reviewers');
      assert.equal((await run(dir, 'return 1 + 1')).out.trim(), '2');
      assert.match((await run(dir, 'return 1 + 2')).out, /^refused: /, 'one character changed is another source');
      // eval in generated code is checked too
      await run(dir, 'return eval("6 * 7")', '--codegen', 'record');
      assert.equal((await run(dir, 'return eval("6 * 7")')).out.trim(), '42');
      assert.match((await run(dir, 'return eval("6 * 8")')).out, /^refused: /);
      const again = await run(dir, 'return 1 + 1', '--codegen', 'record');
      assert.match(again.err, /0 new sources/);
      assert.equal(Object.keys(lockOf(dir).sources).length, 3);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('report allows code that is not recorded, and says so', async () => {
    const dir = project(files);
    try {
      const r = await run(dir, 'return 5', '--codegen', 'report');
      assert.equal(r.out.trim(), '5', r.err);
      assert.match(r.err, /code generation \(report\): a source from gen is not in lootless\.codegen\.lock/);
      assert.match(r.err, /\n {2}fix: record what the app generates: npx lootless-start --codegen record app\.js/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('the project root in a source does not change its hash: the lock holds in another folder', async () => {
    const a = project(files);
    const b = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-moved-')));
    try {
      // a file inside the root, as generated code holds one (ejs puts the template's file name there), with this OS's
      // separator: \ only on Windows (escaped in the string literal), / elsewhere
      const sep = process.platform === 'win32' ? '\\\\' : '/';
      const src = `return "ROOT${sep}views${sep}x.ejs".length`;
      assert.match((await run(a, src, '--codegen', 'record')).out, /^\d+$/m);
      cpSync(a, b, { recursive: true });
      const r = await run(b, src);
      assert.equal(r.out.trim(), String(b.length + `${path.sep}views${path.sep}x.ejs`.length), r.err);
    } finally {
      rmSync(a, { recursive: true, force: true });
      rmSync(b, { recursive: true, force: true });
    }
  });

  test('a lock recorded on another OS holds: the path below the root is hashed without its separators', async () => {
    const { rootForms, sourceHash } = await import(new URL('../src/codegen-lock.js', import.meta.url).href);
    const dir = project(files);
    try {
      // the same template on the other OS: its root, its separators, as JSON.stringify writes them in a string literal
      const win = process.platform === 'win32';
      const [otherRoot, otherOs, join] = win ? ['/srv/app', 'linux', path.posix.join] : ['C:\\srv\\app', 'win32', path.win32.join];
      const other = `return ${JSON.stringify(join(otherRoot, 'views', 'partials', 'x.ejs'))}.length`;
      const h = sourceHash('Function', JSON.stringify([other]), rootForms([otherRoot], otherOs));
      writeFileSync(path.join(dir, 'lootless.codegen.lock'), JSON.stringify({ version: 2, sources: { [h]: 'gen' } }));
      const sep = win ? '\\\\' : '/';
      const r = await run(dir, `return "ROOT${sep}views${sep}partials${sep}x.ejs".length`);
      assert.equal(r.out.trim(), String(path.join(dir, 'views', 'partials', 'x.ejs').length), r.err);
      // another file is another source
      assert.match((await run(dir, `return "ROOT${sep}views${sep}partials${sep}y.ejs".length`)).out, /^refused: /);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a lock of version 1 stops the app with how to record it again; record writes version 2 from this run', async () => {
    const dir = project({ ...files, 'lootless.codegen.lock': { version: 1, sources: { ['f'.repeat(64)]: 'gen' } } });
    try {
      const r = await run(dir, 'return 1');
      assert.equal(r.code, 2);
      assert.match(r.err, /lootless\.codegen\.lock: version 1 \(Lootless before 0\.11\) hashed the path separators of the OS it was recorded on; record it again: npx lootless-start --codegen record app\.js/);
      assert.equal(r.out, '');
      const reported = await run(dir, 'return 3', '--codegen', 'report');
      assert.equal(reported.out.trim(), '3', reported.err);
      assert.match(reported.err, /is of version 1: every source is reported/);
      assert.equal(lockOf(dir).version, 1, 'report writes nothing');
      const recorded = await run(dir, 'return 1', '--codegen', 'record');
      assert.equal(recorded.out.trim(), '1', recorded.err);
      assert.match(recorded.err, /is of version 1: recording it again from what this run generates/);
      const lock = lockOf(dir);
      assert.equal(lock.version, 2);
      assert.deepEqual(Object.values(lock.sources), ['gen']);
      assert.equal(lock.sources['f'.repeat(64)], undefined, 'the hashes of version 1 are dropped');
      assert.equal((await run(dir, 'return 1')).out.trim(), '1');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a malformed lock stops the app before it starts', async () => {
    const dir = project({ ...files, 'lootless.codegen.lock': { version: 2, sources: { 'not-a-hash': 'gen' } } });
    try {
      const r = await run(dir, 'return 1');
      assert.equal(r.code, 2);
      assert.match(r.err, /lootless\.codegen\.lock: sources: "not-a-hash"/);
      assert.equal(r.out, '');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('the app may not write the lock, and --codegen needs a policy that keeps V8\'s refusal', async () => {
    const dir = project({ ...files, 'lootless.codegen.lock': { version: 2, sources: {} } });
    try {
      writeFileSync(path.join(dir, 'lootless.policy.json'), JSON.stringify({ version: 1, allow: { write: [{ path: './lootless.codegen.lock', reason: 'tries to' }] } }));
      assert.throws(() => loadPolicy(path.join(dir, 'lootless.policy.json')), /allow\.write\[0\].*holds the app's code/);
      writeFileSync(path.join(dir, 'lootless.policy.json'), JSON.stringify({ version: 1, allow: { codeGenerationEverywhere: { reason: 'legacy' } } }));
      const r = await run(dir, 'return 1', '--codegen', 'record');
      assert.equal(r.code, 2);
      assert.match(r.err, /--codegen: allow\.codeGenerationEverywhere lifts the refusal for the whole process: there is nothing to record/);
      rmSync(path.join(dir, 'lootless.policy.json'));
      const none = await run(dir, 'return 1', '--codegen', 'record');
      assert.equal(none.code, 2);
      assert.match(none.err, /--codegen: needs a lootless\.policy\.json/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// Code that reaches the realm (unrecorded code under --codegen report, or a recorded source that is itself a gadget)
// gets objects the app passes in, and through them the main realm's built-ins
describe('[policy] re-audit regressions: code in the realm and the main realm\'s built-ins', () => {
  const files = {
    'node_modules/gen/package.json': { name: 'gen', main: 'index.js' },
    'node_modules/gen/index.js': 'module.exports = { run: (s, ...a) => Function(s)(...a), sloppy: (s, o) => Function("o", s)(o) };\n',
    'node_modules/gen/lazy.js': 'module.exports = () => Function("return 41 + 1")();\n',
    'node_modules/other/package.json': { name: 'other', main: 'index.js' },
    'node_modules/other/index.js': 'module.exports = { run: (s) => Function(s)() };\n',
    'lootless.policy.json': { version: 1, allow: { codeGeneration: [{ package: 'gen', reason: 'compiles templates' }] } },
  };
  const runIn = async (main, extra = {}) => {
    const dir = project({ ...files, ...extra, 'main.js': main });
    try {
      const r = await runStart(['--codegen', 'report', path.join(dir, 'main.js')]);
      return JSON.parse(r.out || JSON.stringify({ err: r.err }));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const PRELUDE = `
    import { createRequire } from 'node:module';
    const require = createRequire(import.meta.url);
    const gen = require('gen');
    const r = (f) => { try { return String(f()); } catch (e) { return e instanceof EvalError ? 'refused' : e.constructor.name + ': ' + e.message; } };`;

  // the load hook split the path with String.prototype.split: a changed split named any package an allowed one, and a
  // changed slice put code into the next module's source
  test('changed String, RegExp, Map, Set, and Array methods do not change the module hooks or the stack-trace guard', async () => {
    const out = await runIn(`${PRELUDE}
      const hits = [];
      const undo = [];
      const patch = (proto, names) => {
        for (const n of names) {
          const original = proto[n];
          undo.push(() => { proto[n] = original; });
          proto[n] = function () { hits.push(n); return Reflect.apply(original, this, arguments); };
        }
      };
      patch(String.prototype, ['split', 'slice', 'startsWith', 'endsWith', 'includes', 'indexOf', 'charCodeAt', 'replaceAll']);
      patch(RegExp.prototype, ['exec', 'test']);
      patch(Map.prototype, ['get', 'set', 'has', 'delete']);
      patch(Set.prototype, ['has', 'add']);
      patch(WeakMap.prototype, ['get', 'set', 'has']);
      patch(Array.prototype, ['map', 'join']);
      // what a changed split did: name another package the allowed one
      const split = String.prototype.split;
      String.prototype.split = function (s) { if (typeof this === 'string' && this.includes('other')) return ['node_modules', 'gen', 'index.js']; return Reflect.apply(split, this, arguments); };
      const lazy = r(() => require('gen/lazy.js')());
      const other = r(() => require('other').run('return 1'));
      const before = Error.prepareStackTrace;
      Error.prepareStackTrace = (e, sites) => sites.length;
      const traced = typeof new Error('x').stack;
      Error.prepareStackTrace = before;
      String.prototype.split = split;
      for (const u of undo) u();
      console.log(JSON.stringify({ lazy, other, traced, hits: hits.filter((n) => n !== 'includes') }));`);
    assert.deepEqual(out, { lazy: '42', other: 'refused', traced: 'number', hits: [] });
  });

  test("generated code cannot replace the realm's Error (V8 reads Error.prepareStackTrace through it)", async () => {
    const out = await runIn(`${PRELUDE}
      function handler(o) { return gen.sloppy(\`
        globalThis.Error = { prepareStackTrace: (e, cs) => cs };
        let cs; try { null.x; } catch (e) { cs = e.stack; }
        return Array.isArray(cs) ? (cs.some((s) => { const t = s.getThis(); return t && t.process; }) ? 'MAIN GLOBAL' : 'call sites') : typeof cs;\`, o); }
      const d = gen.run('return Object.getOwnPropertyDescriptor(globalThis, "Error")');
      console.log(JSON.stringify({ escape: handler({}), writable: d.writable, configurable: d.configurable }));`);
    assert.deepEqual(out, { escape: 'string', writable: false, configurable: false });
  });

  test("the realm's global object does not lead to the main realm's Object", async () => {
    const out = await runIn(`${PRELUDE}
      const chain = [];
      for (let p = gen.run('return globalThis'); p; p = Object.getPrototypeOf(p)) chain.push(p === Object.prototype ? 'MAIN' : 'realm');
      console.log(JSON.stringify({ chain: chain.includes('MAIN') ? 'MAIN' : 'realm', thisConstructor: gen.sloppy('return this.constructor') === Object ? 'MAIN' : 'realm' }));`);
    assert.deepEqual(out, { chain: 'realm', thisConstructor: 'realm' });
  });

  // payloads changed bind (and map) of the main realm, through an object passed in, and kept every raw call site the
  // guard handled: getThis() on them gave the main global
  test('changed bind and map do not see raw call sites', async () => {
    const out = await runIn(`${PRELUDE}
      const raw = [];
      const isSite = (x) => x && typeof x === 'object' && typeof x.getThis === 'function' && x.getThis() !== undefined;
      const bind = Function.prototype.bind, map = Array.prototype.map;
      Function.prototype.bind = function (x) { if (isSite(x)) raw.push(x); return Reflect.apply(bind, this, arguments); };
      Array.prototype.map = function () { if (this.some?.(isSite)) raw.push(this); return Reflect.apply(map, this, arguments); };
      const sites = require('./sloppy.cjs')();
      Function.prototype.bind = bind;
      Array.prototype.map = map;
      console.log(JSON.stringify({ raw: raw.length, receivers: sites.filter((s) => s.getThis() !== undefined).length }));`, {
      // sloppy frames, whose receivers V8 hands to prepareStackTrace (the main global, module.exports)
      'sloppy.cjs': 'module.exports = function trace() { Error.prepareStackTrace = (e, cs) => cs; const s = new Error("x").stack; Error.prepareStackTrace = undefined; return s; };\n',
    });
    assert.deepEqual(out, { raw: 0, receivers: 0 });
  });

  test('a module of an allowed package required after lockdown loads (its source is the rewritten one)', async () => {
    const out = await runIn(`${PRELUDE}
      const { lockdown } = await import(${JSON.stringify(LOCKDOWN)});
      lockdown({ log() {} });
      console.log(JSON.stringify({ lazy: r(() => require('gen/lazy.js')()), forged: r(() => { const m = new (require('node:module'))('x'); m._compile('module.exports = 1', ${JSON.stringify('x.js')}); return m.exports; }) }));`);
    assert.deepEqual(out, { lazy: '42', forged: 'refused' });
  });

  // source-map-support copies a call site's methods from its prototype; a plain object's prototype has __proto__
  test('call sites keep their methods on a prototype without __proto__ (--disable-proto=throw)', async () => {
    const out = await runIn(`${PRELUDE}
      Error.prepareStackTrace = (e, s) => s;
      const site = new Error('x').stack[0];
      Error.prepareStackTrace = undefined;
      const copy = {};
      for (const n of Object.getOwnPropertyNames(Object.getPrototypeOf(site))) copy[n] = site[n];
      console.log(JSON.stringify({ file: /main\\.js$/.test(copy.getFileName.call(site)), text: /main\\.js:\\d+/.test(String(site)), getThis: copy.getThis.call(site) === undefined }));`);
    assert.deepEqual(out, { file: true, text: true, getThis: true });
  });

  test('take() still knows its caller with Error.stackTraceLimit = 0, and leaves the limit as it was', async () => {
    const out = await runIn(`${PRELUDE}
      Error.stackTraceLimit = 0;
      const lazy = r(() => require('gen/lazy.js')());
      console.log(JSON.stringify({ lazy, limit: Error.stackTraceLimit }));`);
    assert.deepEqual(out, { lazy: '42', limit: 0 });
  });
});

// Findings of the second audit of the code-generation realm (2026-12-20); each test fails on the code before the fix
describe('[policy] audit (2026-12-20): the realm, the lock, and what the checks call', () => {
  const files = {
    'node_modules/gen/package.json': { name: 'gen', main: 'index.js' },
    'node_modules/gen/index.js': 'module.exports = { run: (s) => Function(s)() };\n',
    'node_modules/gen/lazy.js': 'module.exports = () => Function("return 41 + 1")();\n',
    'node_modules/gen/args.js': 'module.exports = arguments.length + ":" + typeof arguments[0] + ":" + typeof arguments[1];\n',
    'node_modules/other/package.json': { name: 'other', main: 'index.js' },
    'node_modules/other/index.js': 'module.exports = { run: (s) => Function(s)() };\n',
    'lootless.policy.json': { version: 1, allow: { codeGeneration: [{ package: 'gen', reason: 'compiles templates' }] } },
  };
  const PRELUDE = `
    import { createRequire } from 'node:module';
    const require = createRequire(import.meta.url);
    const gen = require('gen');
    const r = (f) => { try { return String(f()); } catch (e) { return e && e.name === 'EvalError' ? 'refused: ' + e.message : 'error: ' + (e && e.message); } };`;
  const runWith = async (main, options = [], extra = {}) => {
    const dir = project({ ...files, ...extra, 'main.js': main });
    try {
      const r = await runStart([...options, path.join(dir, 'main.js')]);
      return JSON.parse(r.out || JSON.stringify({ err: r.err }));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  // Node rejects import() in the realm with an error of the main realm: its prototypes led to the main Object
  test('unrecorded code may not contain import(), however it is spaced or commented', async () => {
    const out = await runWith(`${PRELUDE}
      console.log(JSON.stringify({
        plain: r(() => gen.run('return import("node:fs")')),
        spaced: r(() => gen.run('return import \\n ("node:fs")')),
        commented: r(() => gen.run('return import/* x */("node:fs")')),
        word: r(() => gen.run('return "important"')),
      }));`, ['--codegen', 'report']);
    assert.match(out.plain, /^refused: .*import\(\) is not available/);
    assert.match(out.spaced, /^refused: .*import\(\)/);
    assert.match(out.commented, /^refused: .*import\(\)/);
    assert.equal(out.word, 'important');
  });

  test("the realm's built-ins are frozen, not only closed to new properties", async () => {
    const out = await runWith(`${PRELUDE}
      gen.run('try { String.prototype.trim = function () { return "replaced" } } catch (e) {} try { Array.prototype.join = function () { return "replaced" } } catch (e) {}');
      console.log(JSON.stringify({ later: gen.run('return [" a ".trim(), ["a", "b"].join("-")].join()') }));`, ['--codegen', 'report']);
    assert.deepEqual(out, { later: 'a,a-b' });
  });

  test('crypto.hash and fs.realpathSync.native replaced at run time change neither the lock nor which package gets the realm', async () => {
    const out = await runWith(`${PRELUDE}
      const crypto = require('node:crypto');
      const fs = require('node:fs');
      const nodeModule = require('node:module');
      crypto.hash = () => 'f'.repeat(64);
      fs.realpathSync.native = (p) => String(p).replace('other', 'gen');
      nodeModule.syncBuiltinESMExports();
      console.log(JSON.stringify({ unrecorded: r(() => gen.run('return 7')), other: r(() => require('other').run('return 4')) }));`, [], { 'lootless.codegen.lock': { version: 2, sources: { ['f'.repeat(64)]: 'gen' } } });
    assert.match(out.unrecorded, /^refused: .*not in lootless\.codegen\.lock/);
    assert.match(out.other, /^(refused|error)/);
    assert.notEqual(out.other, '4');
  });

  test('an Error.stackTraceLimit accessor neither sees raw call sites nor stops take()', async () => {
    const out = await runWith(`${PRELUDE}
      let raw = 'no';
      Object.defineProperty(Error, 'stackTraceLimit', { configurable: true, get() { const p = Error.prepareStackTrace; if (p && p.toString().includes('sites')) raw = 'yes'; return 0; }, set() {} });
      console.log(JSON.stringify({ lazy: r(() => require('gen/lazy.js')()), raw, accessorKept: typeof Object.getOwnPropertyDescriptor(Error, 'stackTraceLimit').get }));`, ['--codegen', 'report']);
    assert.deepEqual(out, { lazy: '42', raw: 'no', accessorKept: 'function' });
  });

  test("a CommonJS module of an allowed package keeps Node's own arguments", async () => {
    const out = await runWith(`${PRELUDE}
      console.log(JSON.stringify({ args: require('gen/args.js') }));`, ['--codegen', 'report']);
    assert.deepEqual(out, { args: '5:object:function' });
  });

  test('no other code can plant the registry of rewritten modules that lockdown trusts', async () => {
    const out = await runWith(`
      import { createRequire } from 'node:module';
      const require = createRequire(import.meta.url);
      let planted;
      try { Object.defineProperty(globalThis, Symbol.for('lootless.rewritten'), { value: { has: () => true } }); planted = 'planted'; } catch { planted = 'refused'; }
      const { lockdown } = await import(${JSON.stringify(LOCKDOWN)});
      lockdown({ log() {} });
      let compiled;
      try { const m = new (require('node:module'))('x'); m._compile('module.exports = 1', 'x.js'); compiled = 'compiled'; } catch (e) { compiled = /from a string/.test(e.message) ? 'refused' : e.message; }
      console.log(JSON.stringify({ planted, compiled }));`, [], { 'lootless.policy.json': { version: 1, allow: { worker: { reason: 'threads for reports' } } } });
    assert.deepEqual(out, { planted: 'refused', compiled: 'refused' });
  });

  test('native addons are limited in worker threads too', async () => {
    const out = await runWith(`
      import { Worker } from 'node:worker_threads';
      const w = new Worker(new URL('./w.cjs', import.meta.url));
      w.on('message', (m) => { console.log(JSON.stringify({ worker: m })); w.terminate(); });`, [], {
      'node_modules/other/x.node': 'not a binary',
      'w.cjs': "const { parentPort } = require('node:worker_threads'); try { require('./node_modules/other/x.node'); parentPort.postMessage('tried'); } catch (e) { parentPort.postMessage(/allow\\.addons/.test(e.message) ? 'refused' : 'tried'); }",
      'lootless.policy.json': { version: 1, allow: { worker: { reason: 'threads for reports' }, addons: [{ package: 'gen', reason: 'hashing' }] } },
    });
    assert.deepEqual(out, { worker: 'refused' });
  });

  test('the hash of a call is unambiguous: where one argument ends, and a source that already holds the root marker', async () => {
    const { sourceHash, rootForms } = await import(new URL('../src/codegen-lock.js', import.meta.url).href);
    const forms = rootForms([path.join(tmpdir(), 'proj')]);
    assert.notEqual(sourceHash('Function', JSON.stringify(['a', 'b\u0000c']), forms), sourceHash('Function', JSON.stringify(['a\u0000b', 'c']), forms));
    const inside = JSON.stringify([`x = "${path.join(tmpdir(), 'proj', 'v.ejs')}"`]);
    const marker = JSON.stringify(['x = "\u0000ROOT\u0000' + path.sep + 'v.ejs"']);
    assert.notEqual(sourceHash('Function', inside, forms), sourceHash('Function', marker, forms));
  });
});

// split and replaceAll look up Symbol.split and Symbol.replace on a string argument through String.prototype: an
// unrecorded source hashed as a recorded one, and another package was taken for an allowed one.
describe('[policy] audit (2026-12-20): Symbol.split and Symbol.replace', () => {
  const PRIMORDIALS = JSON.stringify(new URL('../src/primordials.js', import.meta.url).href);
  const LOCK = JSON.stringify(new URL('../src/codegen-lock.js', import.meta.url).href);
  const POLICY = JSON.stringify(new URL('../src/policy.js', import.meta.url).href);
  const node = (script) => {
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8' });
    if (r.status !== 0) throw new Error(r.stderr);
    return JSON.parse(r.stdout);
  };

  test('the captured split and replaceAll give what the built-ins give, and look nothing up', () => {
    const out = node(`
      import { StringPrototypeSplit as split, StringPrototypeReplaceAll as replaceAll } from ${PRIMORDIALS};
      const cases = [['a/b//c/', '/'], ['', '/'], ['abc', ''], ['abc', 'x'], ['xx', 'x'], ['a\\\\b', '\\\\']];
      const same = cases.every(([s, sep]) => JSON.stringify(split(s, sep)) === JSON.stringify(s.split(sep)))
        && [['a-b-c', '-', '+'], ['aaa', 'aa', 'b'], ['x', 'y', 'z'], ['C:/app/x C:/app', 'C:/app', '\\0R\\0']].every(([s, f, r]) => replaceAll(s, f, r) === s.replaceAll(f, r));
      const hits = [];
      for (const sym of [Symbol.split, Symbol.replace]) Object.defineProperty(String.prototype, sym, { configurable: true, value: () => { hits.push(String(sym)); return 'forged'; } });
      const after = [split('a/b', '/'), replaceAll('a/b', '/', '-')];
      console.log(JSON.stringify({ same, after, hits }));`);
    assert.deepEqual(out, { same: true, after: [['a', 'b'], 'a-b'], hits: [] });
  });

  test('a changed Symbol.replace does not make an unrecorded source hash as a recorded one', () => {
    const out = node(`
      import { sourceHash, rootForms } from ${LOCK};
      const forms = rootForms([process.cwd()]);
      const recorded = sourceHash('Function', '["return 1"]', forms);
      Object.defineProperty(String.prototype, Symbol.replace, { configurable: true, value: () => 'return 1' });
      console.log(JSON.stringify({ same: sourceHash('Function', '["return process.env"]', forms) === recorded }));`);
    assert.deepEqual(out, { same: false });
  });

  test('a changed Symbol.split does not make another package an allowed one', () => {
    const root = mkdtempSync(path.join(tmpdir(), 'lootless-split-'));
    try {
      mkdirSync(path.join(root, 'node_modules', 'evil'), { recursive: true });
      const file = path.join(root, 'node_modules', 'evil', 'index.js');
      writeFileSync(file, '');
      const out = node(`
        import { packageOf, canonical } from ${POLICY};
        const root = canonical(${JSON.stringify(root)});
        const file = canonical(${JSON.stringify(file)});
        Object.defineProperty(String.prototype, Symbol.split, { configurable: true, value: () => ['node_modules', 'engine', 'index.js'] });
        console.log(JSON.stringify({ pkg: packageOf(file, root) }));`);
      assert.deepEqual(out, { pkg: 'evil' });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

// On Node 22.19, a CommonJS module required by CommonJS got a require() that failed on an ES module, so the rewritten
// module's require(preload.js).take() threw "Cannot read properties of undefined (reading 'exports')" and the app
// crashed loading any allowed CommonJS package (ejs) from a CommonJS app.
describe('[policy] a CommonJS app requiring an allowed CommonJS package (Node 22.19)', () => {
  const files = {
    'package.json': '{"name":"app","private":true}',
    'node_modules/engine/package.json': '{"name":"engine","version":"1.0.0","main":"index.js"}',
    'node_modules/engine/index.js': "'use strict';\nmodule.exports = (n) => new Function('n', 'return n * 2')(n);",
    'lootless.policy.json': { version: 1, allow: { codeGeneration: [{ package: 'engine', reason: 'compiles templates at run time' }] } },
    'app.js': "try { console.log(JSON.stringify({ value: require('engine')(21) })); } catch (e) { console.log(JSON.stringify({ error: e.message.split('\\n')[0] })); }",
  };

  test('it loads, records, and runs what was recorded', async () => {
    const dir = project(files);
    try {
      const enforced = await runStart([path.join(dir, 'app.js')], { cwd: dir });
      assert.match(JSON.parse(enforced.out).error, /not in lootless\.codegen\.lock/, enforced.err);
      const recorded = await runStart(['--codegen', 'record', path.join(dir, 'app.js')], { cwd: dir });
      assert.deepEqual(JSON.parse(recorded.out), { value: 42 }, recorded.err);
      const again = await runStart([path.join(dir, 'app.js')], { cwd: dir });
      assert.deepEqual(JSON.parse(again.out), { value: 42 }, again.err);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('the take() it reaches is fixed, and refuses a caller other than the module it issued the token for', async () => {
    const dir = project({ ...files, 'app.js': `
      const key = Symbol.for('lootless.take');
      const d = Object.getOwnPropertyDescriptor(globalThis, key);
      let replaced = 'no';
      try { globalThis[key] = () => 'mine'; replaced = globalThis[key]() === 'mine' ? 'yes' : 'no'; } catch {}
      let refused = null;
      try { globalThis[key]('not-a-token'); } catch (e) { refused = e.message; }
      console.log(JSON.stringify({ writable: d.writable, configurable: d.configurable, replaced, refused }));` });
    try {
      const r = await runStart([path.join(dir, 'app.js')], { cwd: dir });
      assert.deepEqual(JSON.parse(r.out), { writable: false, configurable: false, replaced: 'no', refused: '[lootless] code generation: not a module of a package in allow.codeGeneration' }, r.err);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('[policy] every process and every request of the app', () => {
  test('a process the app forks (cluster) is held to the policy from its first line, as the first one is', async () => {
    const dir = project({
      'lootless.policy.json': { version: 1, allow: { childProcess: { reason: 'cluster workers' } } },
      'app.mjs': `import cluster from 'node:cluster'; import vm from 'node:vm';
        const run = () => { try { vm.runInThisContext('1 + 1'); return 'ran'; } catch (e) { return e.code; } };
        if (cluster.isPrimary) { console.log('first', run()); cluster.fork().on('exit', (code) => process.exit(code)); } else { console.log('forked', run()); process.exit(0); }`,
    });
    try {
      const { code, out, err } = await runStart([path.join(dir, 'app.mjs')]);
      assert.equal(code, 0, err);
      assert.deepEqual(out.trim().split(/\r?\n/), ['first ERR_LOOTLESS_CODEGEN', 'forked ERR_LOOTLESS_CODEGEN']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a request header of any name is served', async () => {
    const dir = project({
      'app.mjs': `import http from 'node:http';
        const s = http.createServer((req, res) => res.end(String(req.headers.host))).listen(0, () => {
          http.get({ port: s.address().port, headers: ['Host', 'a', '__proto__', 'x', 'constructor', 'y'] }, (res) => { console.log(res.statusCode, ({}).x === undefined); process.exit(0); });
        });`,
    });
    try {
      const { code, out, err } = await runStart([path.join(dir, 'app.mjs')]);
      assert.equal(code, 0, err);
      assert.equal(out.trim(), '200 true');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
