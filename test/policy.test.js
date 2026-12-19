// lootless.policy.json: validation, discovery, and what lootless-start, lockdown, and lootless-check do with it.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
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
      const r = await runStart([path.join(dir, 'main.js')]);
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
      const out = JSON.parse((await runStart([path.join(dir, 'main.js')])).out);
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
      const r = await runStart([path.join(dir, 'main.js')], { env: { ...process.env, SECRET: 'hunter2' } });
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
