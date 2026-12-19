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
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), 'lootless-policy-')));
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
