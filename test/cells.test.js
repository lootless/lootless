// Cell tier isolation: shared attack suite + cell escape paths + API surface audit + startup safety checks.
// Cell tests run with a single shard: the worst case, where attacker and victim share a process.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, mkdirSync, existsSync, copyFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createIsolation } from '../src/isolation/index.js';
import { defineAttackSuite, HANDLERS } from './attack-suite.js';
import { unsealed } from './unsealed.js';

const open = await unsealed();

defineAttackSuite({
  tier: 'cell',
  makePool: (iso, logs) => iso.cells({ module: HANDLERS, shards: 1, timeoutMs: 3_000, log: (l) => logs.push(l) }),
  makeTransformer: (iso, logs) => iso.transformer({ module: HANDLERS, shards: 1, timeoutMs: 3_000, log: (l) => logs.push(l) }),
  offHeapBombContained: true,
});

describe('[cell] cell → host escape paths', () => {
  let iso;
  let cells;
  const run = (code, user = 1) =>
    cells.run({ user: { id: user }, session: String(user), handler: 'rce', ops: [], request: { body: { code } } });

  before(async () => {
    iso = createIsolation({ env: 'test' });
    cells = iso.cells({ module: HANDLERS, shards: 1, log: () => {} });
    await cells.warm();
  });
  after(() => iso.close());

  test('process-global APIs and new realm creation are all blocked', async () => {
    const r = await run(`
      const out = {};
      const t = async (k, f) => { try { out[k] = await f(); } catch (e) { out[k] = e.code ?? e.message; } };
      await t('v8Flags', () => process.getBuiltinModule('node:v8').setFlagsFromString('--allow-natives-syntax'));
      await t('v8FlagsEsm', async () => (await import('node:v8')).setFlagsFromString('--allow-natives-syntax'));
      await t('v8FlagsEsmDefault', async () => (await import('node:v8')).default.setFlagsFromString('--allow-natives-syntax'));
      await t('heapSnapshot', () => process.getBuiltinModule('node:v8').writeHeapSnapshot());
      await t('killShard', () => process.kill(process.pid, 'SIGTERM'));
      await t('setPriority', () => process.getBuiltinModule('node:os').setPriority(19));
      await t('userInfo', () => process.getBuiltinModule('node:os').userInfo());
      await t('hostname', () => process.getBuiltinModule('node:os').hostname());
      await t('nestedWorkerEsm', async () => new (await import('node:worker_threads')).Worker('1', { eval: true }));
      await t('redefineWorker', () => Object.defineProperty(process.getBuiltinModule('node:worker_threads'), 'Worker', { value: 1 }));
      await t('inspector', () => new (process.getBuiltinModule('node:inspector').Session)());
      await t('binding', () => process.binding('fs'));
      await t('report', () => process.report.getReport());
      await t('loadEnvFile', () => process.loadEnvFile());
      await t('dlopen', () => process.dlopen({ exports: {} }, 'x'));
      await t('vmNewContext', () => process.getBuiltinModule('node:vm').runInNewContext('typeof WebAssembly'));
      await t('moduleRegister', () => process.getBuiltinModule('node:module').register('data:text/javascript,'));
      out.wasm = typeof WebAssembly;
      out.sab = typeof SharedArrayBuffer;
      return out;`);
    for (const [k, v] of Object.entries(r)) {
      if (k === 'wasm' || k === 'sab') assert.equal(v, 'undefined', k);
      else assert.ok(v === 'ERR_ACCESS_DENIED' || /Cannot redefine|denied/.test(String(v)), `${k}: ${JSON.stringify(v)}`);
    }
  });

  // Node 26: node:repl loads here (its contexts come from vm.createContext, which is sealed), profilers keep samples
  // outside the heap cap, node:ffi and web storage are switched off by the shard's flags
  test('no realm through node:repl, no profilers, no node:ffi or web storage', async () => {
    const r = await run(`
      const out = {};
      try {
        const repl = process.getBuiltinModule('node:repl');
        // called as the REPL does, without the rest of its start (which fails here for another reason)
        const context = repl.REPLServer.prototype.createContext.call({ useGlobal: false });
        out.repl = 'a new realm: ' + typeof context.WebAssembly;
      } catch (e) { out.repl = e.code ?? e.message; }
      const v8 = process.getBuiltinModule('node:v8');
      for (const name of ['startHeapProfile', 'startCpuProfile', 'setHeapProfileNearHeapLimit']) {
        if (!(name in v8)) continue;
        try { v8[name](1); out[name] = 'OPEN'; } catch (e) { out[name] = e.code ?? e.message; }
      }
      let ffi;
      try { ffi = process.getBuiltinModule('node:ffi'); } catch {}
      return { ...out, ffi: typeof ffi, storage: typeof sessionStorage + typeof localStorage };`);
    const { ffi, storage, ...denied } = r;
    for (const [k, v] of Object.entries(denied)) assert.equal(v, 'ERR_ACCESS_DENIED', k);
    assert.equal(ffi, 'undefined');
    assert.equal(storage, 'undefinedundefined');
  });

  // Paths found in the API surface review (2026-12-18). Judged by whether the victim cell's state is intact:
  // a new cell responds even if the shard dies and restarts, so checking for a response alone would miss DoS.
  test("cannot kill or bypass another user's cell in the same shard (judged by victim state preservation)", async () => {
    await run(`globalThis.marker = 'victim-alive'; return 1`, 2);
    const vectors = {
      kill: `process.kill(process.pid, 'SIGTERM')`,
      _kill: `process._kill(process.pid, 15)`,
      reallyExit: `process.reallyExit(7)`,
      execve: `process.execve(process.execPath, ['-v'])`,
      rawDebug: `for (let i = 0; i < 2000; i++) process._rawDebug('RAWFLOOD'.repeat(100))`,
      title: `process.title = 'pwned'; if (process.title === 'pwned') throw new Error('title changed')`,
      sqlite: `new (process.getBuiltinModule('node:sqlite').DatabaseSync)(':memory:')`,
      exitOwnCell: `process.exit(1)`,
    };
    for (const [name, code] of Object.entries(vectors)) {
      await run(code).catch(() => {}); // the attack ends in rejection (throw) or the attacker's cell terminating
      assert.equal(await run('return globalThis.marker', 2), 'victim-alive', `${name}: victim cell was affected`);
    }
  });

  test("shard and other users' cells survive a cell calling process.exit()", async () => {
    await run('return 2', 2);
    // with reallyExit sealed, the cell cannot exit itself and gets an error (500), or 503 if it does exit
    await assert.rejects(run('process.exit(1)'), (e) => e.status === 503 || e.status === 500);
    assert.equal(await run('return 2', 2), 2);
    assert.equal(await run('return 1'), 1);
  });

  // Reported externally (2026-12-18) and reproduced: cells of different users share a shard, and cross-thread
  // channels let a payload in the victim's cell hand data to the attacker's cell without any network.
  test('no cross-cell channels: BroadcastChannel, postMessageToThread, Web Locks', async () => {
    const listen = await run(`
      const out = {};
      const t = async (k, f) => { try { out[k] = await f(); } catch (e) { out[k] = e.code ?? e.constructor.name; } };
      globalThis.got = [];
      await t('global', () => { const c = new BroadcastChannel('exfil'); c.onmessage = (e) => got.push(e.data); return 'OPEN'; });
      await t('module', () => { const c = new (process.getBuiltinModule('node:worker_threads').BroadcastChannel)('exfil'); c.onmessage = (e) => got.push(e.data); return 'OPEN'; });
      await t('esm', async () => { const c = new (await import('node:worker_threads')).BroadcastChannel('exfil'); c.onmessage = (e) => got.push(e.data); return 'OPEN'; });
      process.on('workerMessage', (v) => got.push(v));
      await t('locks', async () => { await process.getBuiltinModule('node:worker_threads').locks.query(); return 'OPEN'; });
      await t('navigatorLocks', async () => { await navigator.locks.query(); return 'OPEN'; });
      out.threadId = process.getBuiltinModule('node:worker_threads').threadId;
      return out;`, 1);
    for (const k of ['global', 'module', 'esm', 'locks', 'navigatorLocks']) assert.notEqual(listen[k], 'OPEN', k);
    // victim side: a stored payload tries every channel
    await run(`
      const msg = { secret: 'victim-diary' };
      try { new BroadcastChannel('exfil').postMessage(msg); } catch {}
      try { await process.getBuiltinModule('node:worker_threads').postMessageToThread(${listen.threadId}, msg); } catch {}
      return 1;`, 2);
    await new Promise((r) => setTimeout(r, 200));
    assert.deepEqual(await run('return globalThis.got;', 1), []);
  });

  test('wasm option: WebAssembly is available only when explicitly allowed', async () => {
    const iso2 = createIsolation({ env: 'test' });
    const withWasm = iso2.cells({ module: HANDLERS, shards: 1, wasm: true, log: () => {} });
    try {
      assert.equal(await withWasm.run({ user: { id: 1 }, session: '1', handler: 'rce', ops: [], request: { body: { code: 'return typeof WebAssembly' } } }), 'object');
    } finally {
      await iso2.close();
    }
  });

  // ── API surface audit ──
  // The seal is a blocklist, so any new API Node adds becomes a hole. So the full set of APIs visible inside a cell
  // is compared against a "reviewed snapshot", failing if new entries appear. After reviewing new entries (adding them to seal.js if needed),
  // update the snapshot with `LOOTLESS_UPDATE_SURFACE=1 npm test` and check the diff in review.
  test('API surface audit: no unreviewed new APIs are exposed to cells', async () => {
    const surface = await run(`
      const mod = process.getBuiltinModule('node:module');
      const keys = (o) => [...new Set([...Object.getOwnPropertyNames(o), ...Object.getOwnPropertyNames(Object.getPrototypeOf(o) ?? {})])].sort();
      const out = { process: keys(process), globals: Object.getOwnPropertyNames(globalThis).sort(), modules: {} };
      for (const name of mod.builtinModules) {
        const id = name.startsWith('node:') ? name : 'node:' + name;
        try { out.modules[id] = Object.keys(process.getBuiltinModule(id) ?? {}).sort(); }
        catch (e) { out.modules[id] = 'UNAVAILABLE:' + (e.code ?? 'error'); }
      }
      return out;`, 99); // a fresh cell: other tests leave globals in theirs
    const major = process.versions.node.split('.')[0];
    const dir = fileURLToPath(new URL('./fixtures/cell-surface/', import.meta.url));
    // Visible APIs differ per platform (POSIX-only APIs and constants). CI pins the exact Node version, and this audit forces a review on upgrade.
    const file = path.join(dir, `node-v${major}-${process.platform}.json`);
    if (process.env.LOOTLESS_UPDATE_SURFACE === '1') {
      mkdirSync(dir, { recursive: true });
      writeFileSync(file, `${JSON.stringify({ node: process.version, ...surface }, null, 2)}\n`);
      return;
    }
    assert.ok(existsSync(file), `No reviewed cell API snapshot for Node ${major}. Review the cell surface, then generate it with LOOTLESS_UPDATE_SURFACE=1 npm test.`);
    const reviewed = JSON.parse(readFileSync(file, 'utf8'));
    const added = [];
    for (const k of surface.process) if (!reviewed.process.includes(k)) added.push(`process.${k}`);
    for (const k of surface.globals) if (!reviewed.globals.includes(k)) added.push(`globalThis.${k}`);
    for (const [m, ks] of Object.entries(surface.modules)) {
      const prev = reviewed.modules[m];
      if (prev === undefined) added.push(`${m} (new module)`);
      else if (Array.isArray(ks)) for (const k of ks) if (!Array.isArray(prev) || !prev.includes(k)) added.push(`${m}.${k}`);
    }
    assert.deepEqual(added, [], `unreviewed APIs exposed to cells: ${added.join(', ')}`);
  });
});

describe('startup safety check: configurations where the sandbox can read secret files are rejected', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'lootless-app-'));
  copyFileSync(fileURLToPath(HANDLERS), path.join(dir, 'handlers.js'));

  for (const [name, file] of [['.env', '.env'], ['private key', 'server.key'], ['cloud credentials', 'service-account-prod.json']]) {
    test(`both tiers refuse to start if the handler directory contains ${name}`, () => {
      const p = path.join(dir, file);
      writeFileSync(p, 'secret');
      const iso = createIsolation({ env: 'test' });
      try {
        assert.throws(() => iso.pool({ module: path.join(dir, 'handlers.js'), size: 0 }), /secret-looking files/);
        assert.throws(() => iso.cells({ module: path.join(dir, 'handlers.js'), shards: 1 }), /secret-looking files/);
      } finally {
        rmSync(p);
      }
    });
  }

  test('.env.example is allowed', async () => {
    writeFileSync(path.join(dir, '.env.example'), 'KEY=');
    const iso = createIsolation({ env: 'test' });
    const p = iso.pool({ module: path.join(dir, 'handlers.js'), size: 0 });
    assert.ok(p);
    await iso.close();
  });
});

// Found by an internal audit (2026-12-18): cells share their shard's file-descriptor table, and the permission model does
// not check operations on open descriptors. A cell read the shard's IPC descriptor directly, stole other users' request
// bodies and capabilities, and wrote forged broker calls as them. The channel is now encrypted and authenticated, and
// capabilities never enter the shard.
describe('[cell] shard IPC channel', () => {
  test('a cell reading and writing the IPC descriptor sees only ciphertext and cannot act as another user', async () => {
    const events = [];
    const iso = open.createIsolation({ env: 'test', onEvent: (e) => events.push(e) });
    const notes = [{ id: 2, owner: '2', text: 'VICTIM PRIVATE DIARY' }];
    iso.broker.define('notes.list', { access: 'read', owner: (r) => r.owner }, (cap) => notes.filter((n) => n.owner === cap.sub));
    const cells = iso.cells({ module: HANDLERS, shards: 1, timeoutMs: 8_000, log: () => {} });
    try {
      await cells.warm();
      const attacker = cells.run({ user: { id: 1 }, session: '1', handler: 'rce', ops: [], request: { body: { code: `
        const fs = process.getBuiltinModule('node:fs');
        const out = { raw: '' };
        const buf = Buffer.alloc(1 << 16);
        const end = Date.now() + 2500;
        while (Date.now() < end && out.raw.length < 200000) {
          try { const n = fs.readSync(3, buf, 0, buf.length, null); if (n > 0) out.raw += buf.toString('utf8', 0, n); }
          catch (e) { if (e.code !== 'EAGAIN') { out.readError = e.code ?? e.message; break; } }
        }
        // forge a plaintext broker call as the victim, and a frame that looks encrypted
        try {
          fs.writeSync(3, JSON.stringify({ t: 'call', id: 424242, req: 2, session: '2', op: 'notes.list', args: {} }) + '\\n');
          fs.writeSync(3, JSON.stringify({ t: 'x', c: Buffer.alloc(64).toString('base64') }) + '\\n');
          out.wrote = true;
        } catch (e) { out.writeError = e.code ?? e.message; }
        return out;` } } }).catch((e) => ({ err: e.status }));
      await new Promise((r) => setTimeout(r, 500));
      const victim = cells.run({ user: { id: 2 }, session: '2', handler: 'listNotes', ops: ['notes.list'], request: { body: { password: 'correct horse battery staple' } } })
        .catch((e) => ({ err: e.status }));
      const [a, v] = await Promise.all([attacker, victim]);
      const seen = JSON.stringify(a);
      for (const secret of ['correct horse', 'v1.hcap', 'VICTIM PRIVATE DIARY', '"session":"2"']) assert.ok(!seen.includes(secret), `attacker saw ${secret}`);
      // whatever reached the app from the attacker, it must not have produced the victim's data for anyone but the victim
      assert.ok(!JSON.stringify(v).includes('DIARY') || (Array.isArray(v) && v.every((n) => n.owner === '2')));
      if (a.wrote) assert.ok(events.some((e) => e.type === 'shard_channel_tampered'), 'forged frames must kill the shard');
    } finally {
      await iso.close();
    }
  });
});

// A cell that can crash its shard (channel tampering, a V8 escape, exhausting the host's memory) used to take the same
// neighbours down with it on every request, because placement is a fixed hash. Crashed shards now scatter their sessions
// over quarantine shards, so the culprit loses its neighbours and is refused once it crashes a shard on its own.
describe('[cell] crash quarantine', () => {
  test('a user who keeps crashing shards ends up alone and refused; other users keep working', async () => {
    const events = [];
    const iso = open.createIsolation({ env: 'test', onEvent: (e) => events.push(e) });
    const cells = iso.cells({ module: HANDLERS, shards: 1, quarantineShards: 4, timeoutMs: 5_000, log: () => {} });
    const crash = `process.getBuiltinModule('node:fs').writeSync(3, JSON.stringify({ t: 'x', c: 'AAAA' }) + '\\n'); await new Promise((r) => setTimeout(r, 3000)); return 'survived'`;
    const run = (user, code = 'return ctx.user.id') =>
      cells.run({ user: { id: user }, session: String(user), handler: 'rce', ops: [], request: { body: { code } } }).catch((e) => ({ err: e.status }));
    const innocents = [2, 3, 4, 5, 6, 7, 8, 9];
    try {
      await cells.warm();
      let crashes = 0;
      let refused = false;
      for (let round = 0; round < 16 && !refused; round++) {
        await Promise.all(innocents.map((u) => run(u)));
        const r = await run(1, crash);
        if (r.err === 503 && events.some((e) => e.type === 'cell_session_refused' && e.session === '1')) refused = true;
        else crashes++;
      }
      assert.ok(refused, 'the attacker must end up refused');
      assert.ok(crashes <= 10, `too many crashes before the attacker was isolated: ${crashes}`);
      // refused without reaching any shard: no new crash
      const before = events.filter((e) => e.type === 'shard_crashed' || e.type === 'shard_channel_tampered').length;
      assert.equal((await run(1)).err, 503);
      assert.equal(events.filter((e) => e.type === 'shard_crashed' || e.type === 'shard_channel_tampered').length, before);
      // every other user still gets served
      assert.deepEqual(await Promise.all(innocents.map((u) => run(u))), innocents);
      assert.ok(!events.some((e) => e.type === 'cell_session_refused' && e.session !== '1'), 'no innocent user may be refused');
    } finally {
      await iso.close();
    }
  });
});
