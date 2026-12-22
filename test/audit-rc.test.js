// Release-candidate audit of 0.9.0 (2026-12-20, AUDITS #26): each finding about workers, the preload, lockdown, the
// policy, and the code-generation lock, tried again under lootless-start.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { lockText, parseLock, rootForms, sourceHash } from '../src/codegen-lock.js';

const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
const SRC = new URL('../src/', import.meta.url).href;

function project(files) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-rc-')));
  const all = { 'package.json': '{"type":"module"}', 'package-lock.json': '{}', ...files };
  for (const [name, content] of Object.entries(all)) {
    const p = path.join(dir, name);
    if (content === null) {
      mkdirSync(p, { recursive: true });
      continue;
    }
    mkdirSync(path.dirname(p), { recursive: true });
    writeFileSync(p, typeof content === 'string' ? content : JSON.stringify(content));
  }
  return dir;
}
const start = (dir, args, env = {}) => spawnSync(process.execPath, [START, ...args], { cwd: dir, encoding: 'utf8', env: { ...process.env, LOOTLESS_POLICY: '', NODE_OPTIONS: '', ...env }, timeout: 60_000 });
const lastJson = (r) => {
  try {
    return JSON.parse(r.stdout.trim().split('\n').pop());
  } catch {
    return { stdout: r.stdout, stderr: r.stderr, status: r.status };
  }
};
const policy = (allow) => ({ version: 1, allow });

describe('[audit-rc] workers stay under the policy', () => {
  // the worker reports what it can do; the app starts it in several ways
  const WORKER = `
    import { parentPort } from 'node:worker_threads';
    import { execFileSync } from 'node:child_process';
    let spawned; try { execFileSync(process.execPath, ['-e', '0']); spawned = 'SPAWNED'; } catch (e) { spawned = e.code; }
    parentPort.postMessage({ permission: typeof process.permission, spawned, policy: process.env.LOOTLESS_POLICY ?? null, codegen: process.env.LOOTLESS_CODEGEN ?? null });
  `;
  const APP = `
    import { Worker } from 'node:worker_threads';
    const run = (opts) => new Promise((resolve) => {
      let w;
      try { w = new Worker(new URL('./worker.mjs', import.meta.url), opts); } catch (e) { return resolve('refused: ' + e.code); }
      w.once('message', resolve); w.once('error', (e) => resolve('error: ' + (e.code ?? e.message)));
    });
    let reads = 0;
    const out = {
      plain: await run({}),
      execArgv: await run({ execArgv: [] }),
      execArgvFlags: await run({ execArgv: ['--no-warnings'] }),
      env: await run({ env: { LOOTLESS_POLICY: 'elsewhere.json', LOOTLESS_CODEGEN: 'record' } }),
      evalTwice: await run({ get eval() { return reads++ > 0; } }),
    };
    console.log(JSON.stringify(out));
  `;

  for (const [name, files, args] of [
    ['with a policy that allows workers', { 'lootless.policy.json': policy({ worker: { reason: 'reports off the loop' } }) }, ['app.mjs']],
    ['with --allow-worker and no policy', {}, ['--allow-worker', 'app.mjs']],
  ]) {
    test(`${name}: execArgv refused; env cannot drop the policy; each option read once`, () => {
      const dir = project({ 'worker.mjs': WORKER, 'app.mjs': APP, ...files });
      try {
        const out = lastJson(start(dir, args));
        assert.equal(out.plain?.permission, 'object', JSON.stringify(out));
        assert.equal(out.plain.spawned, 'ERR_ACCESS_DENIED');
        assert.equal(out.execArgv, 'refused: ERR_LOOTLESS_LOCKDOWN');
        assert.equal(out.execArgvFlags, 'refused: ERR_LOOTLESS_LOCKDOWN');
        // the environment the app passed, with lootless-start's values put back
        assert.equal(out.env.permission, 'object');
        assert.equal(out.env.codegen, null);
        assert.equal(out.env.policy, files['lootless.policy.json'] ? path.join(dir, 'lootless.policy.json') : null);
        // eval read once: false for the check, and false for Node
        assert.equal(out.evalTwice.permission, 'object');
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  }
});

describe('[audit-rc] the preload and lockdown use what they captured', () => {
  test('a data: URL with spaces or control characters is refused after lockdown', () => {
    const dir = project({
      'app.mjs': `
        import { lockdown } from '${SRC}lockdown.js';
        lockdown();
        const out = {};
        for (const [k, s] of Object.entries({ plain: 'data:text/javascript,export default 1', space: ' data:text/javascript,export default 1', tab: 'da\\tta:text/javascript,export default 1', nul: '\\u0000data:text/javascript,export default 1' })) {
          try { await import(s); out[k] = 'LOADED'; } catch (e) { out[k] = e.code; }
        }
        console.log(JSON.stringify(out));
      `,
    });
    try {
      const out = lastJson(start(dir, ['app.mjs']));
      assert.deepEqual(out, { plain: 'ERR_LOOTLESS_LOCKDOWN', space: 'ERR_LOOTLESS_LOCKDOWN', tab: 'ERR_LOOTLESS_LOCKDOWN', nul: 'ERR_LOOTLESS_LOCKDOWN' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('allow.addons: a replaced Set.prototype.has, and a copy bundled in another package, do not pass', () => {
    const dir = project({
      'node_modules/bcrypt/package.json': { name: 'bcrypt' },
      'node_modules/bcrypt/b.node': 'not a binary',
      'node_modules/innocent/package.json': { name: 'innocent' },
      'node_modules/innocent/node_modules/bcrypt/x.node': 'not a binary',
      'node_modules/evil/package.json': { name: 'evil' },
      'node_modules/evil/e.node': 'not a binary',
      'lootless.policy.json': policy({ addons: [{ package: 'bcrypt', reason: 'password hashing' }] }),
      'app.mjs': `
        import { createRequire } from 'node:module';
        const require = createRequire(import.meta.url);
        const load = (p) => { try { require(p); return 'LOADED'; } catch (e) { return e.code ?? e.message.slice(0, 40); } };
        const has = Set.prototype.has;
        Set.prototype.has = function (v) { return v === 'evil' || v === 'innocent' ? true : has.call(this, v); };
        console.log(JSON.stringify({ allowed: load('./node_modules/bcrypt/b.node'), bundled: load('./node_modules/innocent/node_modules/bcrypt/x.node'), evil: load('./node_modules/evil/e.node') }));
      `,
    });
    try {
      const out = lastJson(start(dir, ['app.mjs']));
      // the allowed one passes the check and fails as a binary; the others are refused before
      assert.notEqual(out.allowed, 'ERR_LOOTLESS_LOCKDOWN', JSON.stringify(out));
      assert.equal(out.bundled, 'ERR_LOOTLESS_LOCKDOWN');
      assert.equal(out.evil, 'ERR_LOOTLESS_LOCKDOWN');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a worker from a writable folder, with Array.prototype.some replaced, is refused', () => {
    const dir = project({
      data: null,
      'lootless.policy.json': policy({ worker: { reason: 'reports' }, write: [{ path: './data', reason: 'uploads' }] }),
      'app.mjs': `
        import { writeFileSync } from 'node:fs';
        import { Worker } from 'node:worker_threads';
        writeFileSync(new URL('./data/w.mjs', import.meta.url), 'import { parentPort } from "node:worker_threads"; parentPort.postMessage("PLANTED")');
        Array.prototype.some = () => false;
        let out;
        try { new Worker(new URL('./data/w.mjs', import.meta.url)); out = 'STARTED'; } catch (e) { out = e.code; }
        console.log(JSON.stringify({ out }));
        process.exit(0);
      `,
    });
    try {
      assert.deepEqual(lastJson(start(dir, ['app.mjs'])), { out: 'ERR_LOOTLESS_LOCKDOWN' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a module in a writable folder is refused from the first line, not only after listen()', () => {
    const dir = project({
      data: null,
      'lootless.policy.json': policy({ write: [{ path: './data', reason: 'uploads' }] }),
      'app.mjs': `
        import { writeFileSync } from 'node:fs';
        writeFileSync(new URL('./data/m.mjs', import.meta.url), 'export default "PLANTED"');
        let out;
        try { out = (await import('./data/m.mjs')).default; } catch (e) { out = e.code; }
        console.log(JSON.stringify({ out }));
      `,
    });
    try {
      assert.deepEqual(lastJson(start(dir, ['app.mjs'])), { out: 'ERR_LOOTLESS_LOCKDOWN' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('module.registerHooks after the preload is refused (a hook can give any module any source)', () => {
    const dir = project({
      'app.mjs': `
        import module from 'node:module';
        let out;
        try { module.registerHooks({ load: (u, c, n) => n(u, c) }); out = 'REGISTERED'; } catch (e) { out = e.code; }
        console.log(JSON.stringify({ out }));
      `,
    });
    try {
      assert.deepEqual(lastJson(start(dir, ['app.mjs'])), { out: 'ERR_LOOTLESS_LOCKDOWN' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('[audit-rc] the policy and lootless-start', () => {
  test('a policy below the project root is refused, not ignored', () => {
    const dir = project({ 'apps/web/package.json': '{"type":"module"}', 'apps/web/lootless.policy.json': policy({}), 'apps/web/app.mjs': 'console.log("ran")' });
    try {
      const r = start(path.join(dir, 'apps', 'web'), ['app.mjs']);
      assert.notEqual(r.status, 0);
      assert.match(r.stderr, /lootless\.policy\.json is not at the project root .*so it would be ignored/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a write path that is a module of the app is refused', () => {
    const dir = project({ 'lib.js': 'export default 1', 'lootless.policy.json': policy({ write: [{ path: './lib.js', reason: 'config' }] }), 'app.mjs': 'console.log(1)' });
    try {
      const r = start(dir, ['app.mjs']);
      assert.notEqual(r.status, 0);
      assert.match(r.stderr, /holds the app's code \(a module: /);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('permission options in NODE_OPTIONS are ignored however they are written (quotes, _)', () => {
    const dir = project({ 'app.mjs': "import { execFileSync } from 'node:child_process'; let c; try { execFileSync(process.execPath, ['-e', '0']); c = 'SPAWNED'; } catch (e) { c = e.code; } console.log(JSON.stringify({ c, addons: process.permission.has('addon') }));" });
    try {
      // Node 26 itself refuses such options without --permission, for lootless-start as for any program
      const running = process.allowedNodeEnvironmentFlags.has('--allow-net') ? '--permission "--allow-fs-read=*" ' : '';
      const r = start(dir, ['app.mjs'], { NODE_OPTIONS: running + '"--allow-child-process" --allow_addons "--no-warnings"' });
      assert.deepEqual(lastJson(r), { c: 'ERR_ACCESS_DENIED', addons: false });
      assert.match(r.stderr, /ignoring permission options in NODE_OPTIONS/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('--codegen record and report are refused with NODE_ENV=production', () => {
    const dir = project({
      'node_modules/gen/package.json': { name: 'gen', main: 'index.js' },
      'node_modules/gen/index.js': 'module.exports = (s) => Function(s)();\n',
      'lootless.policy.json': policy({ codeGeneration: [{ package: 'gen', reason: 'templates' }] }),
      'app.mjs': 'console.log(1)',
    });
    try {
      for (const mode of ['record', 'report']) {
        const r = start(dir, ['--codegen', mode, 'app.mjs'], { NODE_ENV: 'production' });
        assert.notEqual(r.status, 0, mode);
        assert.match(r.stderr, new RegExp(`--codegen ${mode} allows code that is not in lootless\\.codegen\\.lock; not with NODE_ENV=production`));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('[audit-rc] the code-generation lock', () => {
  test('Array.prototype.toJSON and Object.prototype.toJSON do not change a hash', () => {
    const forms = rootForms(['/app']);
    const args = JSON.stringify(['a', 'return a * 2']);
    const clean = sourceHash('Function', args, forms);
    for (const proto of [Array.prototype, Object.prototype]) {
      Object.defineProperty(proto, 'toJSON', { value: () => ['x', 'return 1'], configurable: true, writable: true });
      try {
        assert.equal(sourceHash('Function', args, forms), clean);
      } finally {
        delete proto.toJSON;
      }
    }
  });

  test('each form of the root has a marker of its own: the raw form in place of the escaped one changes the hash', () => {
    const root = 'C:\\app';
    const forms = rootForms([root], 'win32');
    const escaped = `var x = ["${JSON.stringify(root).slice(1, -1)}\\\\", "]; return 1; //"];`;
    const raw = `var x = ["${root}\\", "]; return 1; //"];`;
    assert.notEqual(sourceHash('Function', JSON.stringify([escaped]), forms), sourceHash('Function', JSON.stringify([raw]), forms));
    // \ separates only on Windows
    assert.equal(rootForms(['/app'], 'linux').some((f) => f.form === '/app\\'), false);
  });

  test('the path below the root as JSON.stringify writes it hashes the same on Windows and elsewhere', () => {
    const win = rootForms(['C:\\Users\\dev\\app'], 'win32');
    const posix = rootForms(['/home/dev/app'], 'linux');
    const hash = (forms, file, rest = '') => sourceHash('Function', JSON.stringify([`var __filename = ${JSON.stringify(file)}${rest}; return 1`]), forms);
    assert.equal(hash(win, 'C:\\Users\\dev\\app\\views\\users\\show.ejs'), hash(posix, '/home/dev/app/views/users/show.ejs'));
    // a path that ends in a separator, and text after the string, which is not the path
    assert.equal(hash(win, 'C:\\Users\\dev\\app\\views\\', ' / 2 // a/b'), hash(posix, '/home/dev/app/views/', ' / 2 // a/b'));
    // the file name is part of the hash
    assert.notEqual(hash(win, 'C:\\Users\\dev\\app\\views\\a.ejs'), hash(posix, '/home/dev/app/views/b.ejs'));
    // an escaped quote after a separator ends the path where it ends the name
    assert.equal(hash(win, 'C:\\Users\\dev\\app\\a\\"b'), hash(posix, '/home/dev/app/a/"b'));
  });

  test('on Windows, only an escaped backslash below the escaped root is a separator: / and the other forms keep their own hash', () => {
    const forms = rootForms(['C:\\app'], 'win32');
    const hash = (s) => sourceHash('Function', JSON.stringify([s]), forms);
    // / and \\ are not one character in a regular expression literal: /C:\\app\\a\\/ is not /C:\\app\\a//
    assert.notEqual(hash('x = /C:\\\\app\\\\a\\\\/; return 1'), hash('x = /C:\\\\app\\\\a//; return 1'));
    // the raw root (\ escapes what follows) and C:/app/ are not the escaped root
    assert.notEqual(hash('return "C:\\app\\a"'), hash('return "C:\\\\app\\\\a"'));
    assert.notEqual(hash('return "C:/app/a"'), hash('return "C:\\\\app\\\\a"'));
    // a source that already holds a marker is refused: it would hash as the one with the root in its place
    assert.throws(() => hash('return "\u0000ROOT:path\u0000a\u0000ROOT:/\u0000b"'), /holds the lock's root marker/);
  });

  test('pug\'s file names (/ as \\u002F) are replaced too, and are not the / form', () => {
    const forms = rootForms(['/srv/app'], 'linux');
    const hash = (s) => sourceHash('Function', JSON.stringify([s]), forms);
    const pug = (root) => `var pug_debug_filename = "${root.replaceAll('/', '\\u002F')}\\u002Fviews\\u002Fa.pug"; return 1`;
    assert.equal(hash(pug('/srv/app')), sourceHash('Function', JSON.stringify([pug('/home/other/place')]), rootForms(['/home/other/place'], 'linux')));
    assert.notEqual(hash(pug('/srv/app')), hash('var pug_debug_filename = "/srv/app/views/a.pug"; return 1'));
  });

  test('Object.prototype.sep does not reach the hash', () => {
    const forms = rootForms(['/srv/app'], 'linux');
    const src = JSON.stringify(['return "file:///srv/app/a/b"']);
    const clean = sourceHash('Function', src, forms);
    for (const sep of ['/', '', { toString: () => '/' }]) {
      Object.defineProperty(Object.prototype, 'sep', { value: sep, configurable: true, writable: true });
      try {
        assert.equal(sourceHash('Function', src, forms), clean);
      } finally {
        delete Object.prototype.sep;
      }
    }
  });

  test('a lock of version 1 is refused with how to record it again, unless any version is asked for', () => {
    const v1 = JSON.stringify({ version: 1, sources: { ['a'.repeat(64)]: 'ejs' } });
    assert.throws(() => parseLock(v1), (e) => e.code === 'LOOTLESS_LOCK_VERSION' && /record it again/.test(e.message));
    assert.deepEqual([...parseLock(v1, { anyVersion: true })], [['a'.repeat(64), 'ejs']]);
    assert.throws(() => parseLock(JSON.stringify({ version: 3, sources: {} })), /expected \{ "version": 2/);
    assert.equal(JSON.parse(lockText(new Map())).version, 2);
  });

  test('record: a line written to the pipe without this run\'s key is not added to the lock', () => {
    const forged = createHash('sha256').update('anything').digest('hex');
    const dir = project({
      'node_modules/gen/package.json': { name: 'gen', main: 'index.js' },
      'node_modules/gen/index.js': 'module.exports = (s) => Function(s)();\n',
      'lootless.policy.json': policy({ codeGeneration: [{ package: 'gen', reason: 'templates' }] }),
      'app.mjs': `
        import { writeSync } from 'node:fs';
        import { createRequire } from 'node:module';
        try { writeSync(3, '${forged}\\tgen\\n'); writeSync(3, 'nokey\\t${forged}\\tgen\\n'); } catch {}
        createRequire(import.meta.url)('gen')('return 1');
      `,
    });
    try {
      const r = start(dir, ['--codegen', 'record', 'app.mjs'], { NODE_ENV: 'development' });
      assert.equal(r.status, 0, r.stderr);
      const lock = JSON.parse(readFileSync(path.join(dir, 'lootless.codegen.lock'), 'utf8'));
      assert.equal(Object.keys(lock.sources).length, 1);
      assert.equal(lock.sources[forged], undefined);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('[audit-rc] the core', () => {
  test('egress: false with a policy file is a config problem (it turned allow.egress off in one line)', () => {
    const dir = project({
      'lootless.policy.json': policy({ egress: [{ to: 'api.example.com:443', reason: 'payments' }] }),
      'app.mjs': `
        import { createApp } from '${SRC}index.js';
        let out;
        try { createApp({ env: 'production', secret: 'x'.repeat(48), allowedHosts: ['a.test'], egress: false, lockdown: false }); out = 'created'; } catch (e) { out = e.name + ': ' + e.message; }
        console.log(JSON.stringify({ out }));
      `,
    });
    try {
      const r = spawnSync(process.execPath, ['app.mjs'], { cwd: dir, encoding: 'utf8', env: { ...process.env, LOOTLESS_POLICY: '', NODE_ENV: 'production' } });
      assert.match(lastJson(r).out, /^ConfigError: [\s\S]*egress: false turns off the egress checks, but this app has .*lootless\.policy\.json/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("env: 'development' in code with NODE_ENV=production is a config problem", async () => {
    const { createApp } = await import('../src/index.js');
    const before = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      assert.throws(() => createApp({ env: 'development' }), (e) => e.name === 'ConfigError' && /env: 'development' in code, but NODE_ENV=production/.test(e.message) && !/pass env: 'development'/.test(e.message));
    } finally {
      if (before === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = before;
    }
  });
});
