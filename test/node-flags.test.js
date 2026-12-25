// The options of Node each process gets come from one place, src/node-flags.js: the app's from its policy, a sandbox's
// and the key server's from what they are.
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { nodeFlags, policyNeeds, dropPermissionOptions } from '../src/node-flags.js';
import { sandboxFlags, KINDS } from '../src/isolation/child.js';
import { createIsolation } from '../src/isolation/index.js';
import { createVault, generateVaultKey, memoryKeyStore } from '../src/vault.js';
import { loadPolicy } from '../src/policy.js';
import { HANDLERS } from './attack-suite.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const NET = process.allowedNodeEnvironmentFlags.has('--allow-net');
const grants = (flags) => flags.filter((f) => f.startsWith('--allow-'));
const windows = process.platform === 'win32';

describe('[node flags] what a process needs, and nothing else', () => {
  test('nothing named: everything is refused', () => {
    const flags = nodeFlags({});
    assert.deepEqual(grants(flags), []);
    for (const f of ['--permission', '--disable-sigusr1', '--disallow-code-generation-from-strings', '--disable-proto=delete', '--no-experimental-sqlite']) assert.ok(flags.includes(f), f);
  });

  test('each need opens what it names', () => {
    const base = nodeFlags({});
    const changed = (needs) => {
      const now = nodeFlags(needs);
      return [...now.filter((f) => !base.includes(f)), ...base.filter((f) => !now.includes(f)).map((f) => `not ${f}`)];
    };
    assert.deepEqual(changed({ net: true }), NET ? ['--allow-net'] : []);
    assert.deepEqual(changed({ childProcess: true }), ['--allow-child-process']);
    assert.deepEqual(changed({ worker: true }), ['--allow-worker']);
    assert.deepEqual(changed({ addons: true }).filter((f) => !f.startsWith('--allow-fs-read')), ['--allow-addons']);
    assert.deepEqual(changed({ codeGeneration: true }), ['not --disallow-code-generation-from-strings']);
    assert.deepEqual(changed({ proto: true }), ['not --disable-proto=delete']);
    assert.deepEqual(changed({ sqlite: true }), ['not --no-experimental-sqlite']);
    assert.deepEqual(changed({ webStorage: true }), ['not --no-experimental-webstorage']);
    assert.deepEqual(changed({ write: ['/nowhere/data'] }), ['--allow-fs-read=/nowhere/data', '--allow-fs-write=/nowhere/data']);
  });

  test('node:ffi, where Node has it, is off whatever is needed', () => {
    const all = nodeFlags({ net: true, childProcess: true, worker: true, addons: true, codeGeneration: true, proto: true, sqlite: true, webStorage: true });
    assert.equal(all.includes('--no-experimental-ffi'), process.allowedNodeEnvironmentFlags.has('--experimental-ffi'));
    assert.equal(all.some((f) => f.startsWith('--allow-ffi')), false);
  });

  test('a path with * is refused: Node would take it for a wildcard', () => {
    assert.throws(() => nodeFlags({ read: ['/srv/a*'] }), /wildcard/);
    assert.throws(() => nodeFlags({ write: ['/srv/*/data'] }), /wildcard/);
  });

  test('NODE_OPTIONS keeps what is not about permissions', () => {
    const env = { NODE_OPTIONS: '--no-warnings "--allow_fs_read=*" --permission-audit --allow-net --import "./a b.js"' };
    assert.equal(dropPermissionOptions(env), true);
    assert.equal(env.NODE_OPTIONS, '--no-warnings --import "./a b.js"');
    assert.equal(dropPermissionOptions(env), false);
  });

  test('no other file writes permission options', () => {
    const found = [];
    for (const dir of ['src', 'src/isolation', 'bin']) {
      for (const f of readdirSync(path.join(ROOT, dir))) {
        if (!/\.c?js$/.test(f) || f === 'node-flags.js') continue;
        const code = readFileSync(path.join(ROOT, dir, f), 'utf8').split('\n').filter((l) => !/^\s*(\/\/|\*)/.test(l)).join('\n');
        if (/['"`]--(permission\b|allow-fs-|no-experimental-(sqlite|ffi|webstorage))/.test(code)) found.push(`${dir}/${f}`);
      }
    }
    assert.deepEqual(found, []);
  });
});

describe('[node flags] sandboxes', () => {
  test('a sandbox reads its code, and only the shard has threads', () => {
    for (const kind of KINDS) {
      const flags = sandboxFlags(kind, { read: ['/srv/handlers'], heapMb: 64 });
      const more = grants(flags).filter((f) => !f.startsWith('--allow-fs-read=') && f !== '--allow-net');
      assert.deepEqual(more, kind === 'shard' ? ['--allow-worker'] : [], kind);
      for (const f of ['--permission', '--disable-sigusr1', '--no-experimental-sqlite', '--no-experimental-webstorage']) assert.ok(flags.includes(f), `${kind}: ${f}`);
    }
  });

  const NETWORK = `
    const get = process.getBuiltinModule;
    const t = (f) => new Promise((done) => { try { f(done); } catch (e) { done(e.code ?? e.message); } setTimeout(() => done('timeout'), 1500).unref?.(); });
    return {
      tcp: await t((d) => get('node:net').connect(9, '127.0.0.1').on('error', (e) => d(e.code)).on('connect', () => d('open'))),
      listen: await t((d) => get('node:net').createServer().on('error', (e) => d(e.code)).listen(0, () => d('open'))),
      descriptor: await t((d) => { new (get('node:net').Socket)({ fd: 3 }); d('open'); }),
      udp: await t((d) => { const s = get('node:dgram').createSocket('udp4'); s.on('error', (e) => d(e.code)); s.send('x', 9, '127.0.0.1', (e) => d(e ? e.code : 'open')); }),
      dns: await t((d) => get('node:dns').lookup('localhost', (e) => d(e ? e.code : 'open'))),
      fetch: await t((d) => fetch('http://127.0.0.1:45999').then(() => d('open'), (e) => d(e.cause?.code ?? e.code ?? e.message))),
    };`;
  for (const tier of ['pool', 'cells']) {
    test(`${tier}: Node refuses the network, and the sandbox still talks to its parent`, { skip: !NET && 'this Node has no network permission' }, async () => {
      const iso = createIsolation({ env: 'test' });
      try {
        const pool = iso[tier]({ module: HANDLERS, ...(tier === 'pool' ? { size: 1 } : { shards: 1 }), log: () => {} });
        const seen = await pool.run({ user: { id: 1 }, session: '1', handler: 'rce', ops: [], request: { body: { code: NETWORK } } });
        for (const [what, result] of Object.entries(seen)) assert.equal(result, 'ERR_ACCESS_DENIED', what);
      } finally {
        await iso.close();
      }
    });
  }
});

describe('[node flags] the app, from its policy', () => {
  test('a policy with no exceptions opens the network only', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'nf-'));
    try {
      mkdirSync(path.join(dir, 'data'));
      const file = path.join(dir, 'lootless.policy.json');
      const needs = (allow) => {
        writeFileSync(file, JSON.stringify({ version: 1, allow }));
        return nodeFlags(policyNeeds(loadPolicy(file)));
      };
      assert.deepEqual(grants(needs({})), NET ? ['--allow-net'] : []);
      const some = grants(needs({ worker: { reason: 'reports off the event loop' }, write: [{ path: './data', reason: 'reports off the event loop' }] }));
      assert.ok(some.includes('--allow-worker') && !some.includes('--allow-child-process'));
      assert.ok(some.some((f) => f.startsWith('--allow-fs-write=') && f.endsWith('data')));
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 10 });
    }
  });
});

describe('[node flags] the key server', () => {
  const start = (dir, socketPath, config = path.join(dir, 'keyd.json'), options = []) => {
    writeFileSync(path.join(dir, 'keyd.json'), JSON.stringify({ socketPath, fields: { 'n.t': {} } }));
    const token = generateVaultKey();
    const child = spawn(process.execPath, [...options, '--import', new URL('./fixtures/keyd-probe.mjs', import.meta.url).href, path.join(ROOT, 'bin', 'lootless-keyd.js'), config], {
      cwd: dir,
      env: { ...process.env, NODE_OPTIONS: NET ? '' : '--allow-child-process', LOOTLESS_VAULT_KEYS: `k1:${generateVaultKey()}`, LOOTLESS_VAULT_TOKEN: token, PROBE_SOCKET: path.resolve(dir, socketPath), PROBE_SECRET: path.join(dir, '.env') },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    const probe = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no answer: ${out}`)), 30_000);
      for (const s of [child.stdout, child.stderr]) {
        s.on('data', (d) => {
          out += d;
          const m = /^PROBE (.*)$/m.exec(out);
          if (m) {
            clearTimeout(timer);
            resolve(JSON.parse(m[1]));
          }
        });
      }
    });
    return { child, probe, token, out: () => out };
  };

  test('runs held to its socket and its own code, and keeps working once it gave its file permissions back', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'nf-'));
    const socketPath = windows ? `\\\\.\\pipe\\nf-${process.pid}` : './keyd.sock';
    writeFileSync(path.join(dir, '.env'), 'SECRET=1');
    const { child, probe, token, out } = start(dir, socketPath, 'keyd.json');
    const vault = createVault({ remote: { socketPath: windows ? socketPath : path.join(dir, 'keyd.sock'), token }, store: memoryKeyStore() });
    try {
      const p = await probe;
      assert.ok(p.flags.includes('--permission') && p.flags.includes('--disallow-code-generation-from-strings'), out());
      assert.deepEqual([p.child, p.worker, p.addon, p.readSecret, p.writeBeside], [false, false, false, false, false]);
      // (Node 26 itself refuses such an option without --permission)
      if (!NET) assert.match(out(), /ignoring permission options in NODE_OPTIONS/);
      if (!windows) assert.equal(p.pid, child.pid, 'the same process: signals reach it, and no second one holds the keys');
      const [major, minor] = process.versions.node.split('.').map(Number);
      if (major > 24 || (major === 24 && minor >= 24)) assert.deepEqual([p.readSelf, p.writeSocket], [false, false], 'given back');
      assert.equal(await vault.for('a').open('n.t', 'r', await vault.for('a').seal('n.t', 'r', 'v')), 'v');
      child.kill('SIGTERM');
      const [code] = await new Promise((r) => child.once('exit', (...a) => r(a)));
      if (!windows) assert.equal(code, 0, 'a clean stop');
      // whoever serves the keys is gone too
      let gone = false;
      for (let i = 0; i < 100 && !gone; i++) {
        try {
          process.kill(p.pid, 0);
          await new Promise((r) => setTimeout(r, 50));
        } catch {
          gone = true;
        }
      }
      assert.ok(gone, 'no key server is left behind');
    } finally {
      vault.close();
      child.kill('SIGKILL');
      rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
    }
  });

  test("under the caller's own, wider permissions: its own replace them", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'nf-'));
    const socketPath = windows ? `\\\\.\\pipe\\nf-wide-${process.pid}` : path.join(dir, 'keyd.sock');
    writeFileSync(path.join(dir, '.env'), 'SECRET=1');
    const wide = ['--permission', '--allow-fs-read', '*', '--allow-fs-write=*', '--allow-child-process', '--allow-worker', ...(NET ? ['--allow-net'] : [])];
    const { child, probe, out } = start(dir, socketPath, undefined, wide);
    try {
      let p = await probe;
      // on Windows the first process stays, and answers too
      for (let i = 0; i < 100 && p.child; i++) {
        await new Promise((r) => setTimeout(r, 50));
        p = JSON.parse([...out().matchAll(/^PROBE (.*)$/gm)].at(-1)[1]);
      }
      assert.deepEqual([p.child, p.worker, p.readSecret, p.writeBeside], [false, false, false, false], out());
    } finally {
      child.kill('SIGKILL');
      await new Promise((r) => setTimeout(r, 300));
      rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });

  test('a socket left by a key server that was killed, in a folder named through a link', { skip: windows && 'a pipe is not a file' }, async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'nf-'));
    mkdirSync(path.join(dir, 'real'));
    symlinkSync(path.join(dir, 'real'), path.join(dir, 'run'));
    try {
      for (let i = 0; i < 2; i++) {
        const { child, probe, out } = start(dir, path.join(dir, 'run', 'keyd.sock'));
        await probe;
        assert.match(out(), /listening/);
        const exited = new Promise((r) => child.once('exit', r));
        child.kill('SIGKILL');
        await exited;
      }
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 10 });
    }
  });
});
