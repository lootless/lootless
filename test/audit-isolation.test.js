// The isolation tiers: whatever a sandbox sends or does ends that sandbox at most.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createIsolation } from '../src/isolation/index.js';
import { startSandboxHost } from '../src/isolation/remote.js';
import { unsealed } from './unsealed.js';

const HANDLERS = new URL('./fixtures/handlers.js', import.meta.url);
const WASM_HANDLERS = new URL('./fixtures/wasm-handlers.js', import.meta.url);
const FIXTURES = new URL('./fixtures/', import.meta.url);
const silent = { info() {}, warn() {}, error() {}, log() {} };
const socketName = (name) => (process.platform === 'win32' ? `\\\\.\\pipe\\lootless-audit-${process.pid}-${name}` : path.join(tmpdir(), `lootless-audit-${process.pid}-${name}.sock`));

function runner(pool) {
  return (user, code, handler = 'rce') => pool.run({ user: { id: user }, session: user, handler, ops: [], request: { body: { code } } }).then((value) => ({ value }), (e) => ({ status: e.status }));
}
async function withPool(make, fn, onEvent = () => {}, create = createIsolation) {
  const iso = create({ env: 'test', onEvent });
  try {
    const pool = make(iso);
    await fn(runner(pool), pool);
  } finally {
    await iso.close();
  }
}

// what a sandbox can put on its channel, by whichever way this version gives it
const SAY = `
  const say = (m) => { try { process.send(m); } catch {} };
  const raw = (b) => { try { process.getBuiltinModule('node:fs').writeSync(3, b); } catch {} };
`;
const MESSAGES = {
  "Node's own message": `say({ cmd: 'NODE_HANDLE_ACK' });`,
  'a frame that is not JSON': `raw(Buffer.concat([Buffer.from([0, 0, 0, 3]), Buffer.from('{{{')]));`,
  'a line that is not JSON': `raw(Buffer.from('{{{\\n'));`,
  'a frame of 4 GB': `raw(Buffer.from([255, 255, 255, 255])); raw(Buffer.alloc(100000));`,
  'null, a number, wrong types': `for (const m of [null, 1, 'x', [], { t: 'res' }, { t: 'res', id: {} }, { t: 'call' }, { t: 'call', op: { toString: 1 }, args: { a: 1 } }, { t: 'ready' }]) say(m);`,
};

describe('[audit] a message from a sandbox ends that sandbox at most', () => {
  for (const [name, code] of Object.entries(MESSAGES)) {
    test(`process tier: ${name}`, async () => {
      await withPool((iso) => iso.pool({ module: HANDLERS, size: 1, timeoutMs: 3_000, log: () => {} }), async (run) => {
        await run('mallory', `${SAY}${code} await new Promise((r) => setTimeout(r, 300)); return 'done';`);
        assert.deepEqual(await run('alice', 'return ctx.user.id'), { value: 'alice' });
      });
    });

    test(`process tier on a sandbox host: ${name}`, async () => {
      const socketPath = socketName(`h${Object.keys(MESSAGES).indexOf(name)}`);
      const host = await startSandboxHost({ socketPath, appDir: new URL(FIXTURES).pathname.replace(/^\/(\w:)/, '$1'), launcher: false, logger: silent });
      try {
        await withPool((iso) => iso.pool({ module: HANDLERS, size: 1, timeoutMs: 3_000, remote: socketPath, log: () => {} }), async (run) => {
          await run('mallory', `${SAY}${code} await new Promise((r) => setTimeout(r, 300)); return 'done';`);
          assert.deepEqual(await run('alice', 'return ctx.user.id'), { value: 'alice' });
        });
      } finally {
        host.close();
      }
    });
  }

  test('cell tier: a cell that throws something without a text ends alone', async () => {
    await withPool((iso) => iso.cells({ module: HANDLERS, shards: 1, log: () => {} }), async (run) => {
      assert.deepEqual(await run('alice', 'globalThis.mine = 1; return 1'), { value: 1 });
      await run('mallory', 'setTimeout(() => { throw { message: { toString: 1 }, code: { toString: 1 } }; }, 0); await new Promise((r) => setTimeout(r, 500)); return 1;');
      assert.deepEqual(await run('alice', 'return globalThis.mine'), { value: 1 }, "alice's cell is still the one she had");
    });
  });

  test('a value too long for the channel is an error of that request', async () => {
    await withPool((iso) => iso.pool({ module: HANDLERS, size: 1, log: () => {} }), async (run) => {
      assert.deepEqual(await run('alice', 'globalThis.mine = 1; return "x".repeat(17 * 2 ** 20)'), { status: 500 });
      assert.deepEqual(await run('alice', 'return globalThis.mine'), { value: 1 });
    });
    await withPool((iso) => iso.cells({ module: HANDLERS, shards: 1, log: () => {} }), async (run) => {
      assert.deepEqual(await run('alice', 'globalThis.mine = 1; return "x".repeat(15 * 2 ** 20)'), { status: 500 });
      assert.deepEqual(await run('alice', 'return globalThis.mine'), { value: 1 });
    });
  });
});

test('[audit] a sandbox host that was taken over does not end the app', async () => {
  const frame = (v) => {
    const b = Buffer.from(typeof v === 'string' ? v : JSON.stringify(v));
    const h = Buffer.alloc(4);
    h.writeUInt32BE(b.length);
    return Buffer.concat([h, b]);
  };
  const lines = ['null', '1', '"x"', '[]', { t: 'o', d: { toString: 1 } }, { t: 'e' }, { t: 'x', code: {}, signal: {}, error: { toString: 1 } }, { t: 'm', d: null }, { t: 'm', d: { t: 'ready', handlers: ['rce'] } }, '{'];
  let n = 0;
  const socketPath = socketName('evil');
  const server = net.createServer((s) => {
    s.on('error', () => {});
    let started = false;
    s.on('data', () => {
      const v = lines[n++ % lines.length];
      if (!started) s.write(frame({ t: 'm', d: { t: 'ready', handlers: ['rce'] } }));
      started = true;
      s.write(frame(v));
      for (let id = 1; id <= 40; id++) s.write(frame({ t: 'm', d: { t: 'res', id, ok: false, limit: { toString: 1 }, error: { toString: 1 }, logs: [{ toString: 1 }], status: {} } }));
    });
  });
  await new Promise((r) => server.listen(socketPath, r));
  try {
    for (const make of [(iso) => iso.pool({ module: HANDLERS, size: 1, timeoutMs: 300, remote: socketPath, log: () => {} }), (iso) => iso.wasm({ source: WASM_HANDLERS, runners: 1, timeoutMs: 300, remote: socketPath, log: () => {} })]) {
      await withPool(make, async (run) => {
        for (let i = 0; i < lines.length; i++) assert.ok((await run(`u${i}`, 'return 1')).status >= 500);
      });
    }
  } finally {
    server.close();
  }
});

describe('[audit] what the permission model leaves open', () => {
  test('process tier: node:sqlite cannot be used, on any path', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'lootless-sq-'));
    try {
      const file = path.join(dir, 'planted.db');
      await withPool((iso) => iso.pool({ module: HANDLERS, size: 1, log: () => {} }), async (run) => {
        const r = await run('mallory', `
          const out = [];
          for (const get of [() => process.getBuiltinModule('node:sqlite'), () => import('node:sqlite'), () => process.getBuiltinModule('node:module').createRequire('file:///x.js')('node:sqlite')]) {
            try { const { DatabaseSync } = await get(); new DatabaseSync(${JSON.stringify(file)}).exec('create table t (a)'); out.push('open'); } catch { out.push('refused'); }
          }
          return out;`);
        assert.deepEqual(r, { value: ['refused', 'refused', 'refused'] });
      });
      assert.equal(existsSync(file), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('process tier: no signal to the parent', async () => {
    await withPool((iso) => iso.pool({ module: HANDLERS, size: 1, log: () => {} }), async (run) => {
      const r = await run('mallory', `
        const out = [];
        for (const f of [() => process.kill(process.ppid, 0), () => process._kill(process.ppid, 0), () => process._debugProcess(process.ppid), () => process.binding('process_methods'), () => process.kill.call(null, process.ppid, 0)]) {
          try { f(); out.push('done'); } catch { out.push('refused'); }
        }
        return out;`);
      assert.deepEqual(r, { value: ['refused', 'refused', 'refused', 'refused', 'refused'] });
    });
  });

  test('cell tier: an imported wasm module does not give WebAssembly back', async () => {
    // (module (memory (export "m") 1))
    const wasm = Buffer.from([0, 97, 115, 109, 1, 0, 0, 0, 5, 3, 1, 0, 1, 7, 5, 1, 1, 109, 2, 0]).toString('base64');
    await withPool((iso) => iso.cells({ module: HANDLERS, shards: 1, log: () => {} }), async (run) => {
      const r = await run('mallory', `try { const m = await import('data:application/wasm;base64,${wasm}'); return typeof m.m.constructor; } catch (e) { return 'refused'; }`);
      assert.deepEqual(r, { value: 'refused' });
    });
  });
});

test('[audit] wasm tier: a native call that does not end stops one runner, which is replaced, and its session waits', async () => {
  const events = [];
  const LONG = 'const a = "a".repeat(2 ** 20); const s = a + a; return s.indexOf(a.slice(1) + "b");';
  await withPool((iso) => iso.wasm({ source: WASM_HANDLERS, runners: 2, log: () => {} }), async (run, pool) => {
    await pool.warm();
    const t = performance.now();
    const held = await Promise.all([run('mallory', LONG), run('mallory', LONG)]);
    assert.deepEqual(held, [{ status: 503 }, { status: 503 }]);
    assert.ok(performance.now() - t < 5_000);
    assert.deepEqual(await Promise.all(['alice', 'bob', 'carol'].map((u) => run(u, 'return ctx.user.id'))), ['alice', 'bob', 'carol'].map((value) => ({ value })));
    assert.deepEqual(await run('mallory', 'return 1'), { status: 503 });
    assert.deepEqual(events.filter((e) => e.type === 'wasm_runner_stalled').map((e) => e.session), ['mallory', 'mallory']);
  }, (e) => events.push(e));
});

test('[audit] wasm tier: a request that waits for the broker is not taken for one that holds its runner', async () => {
  const events = [];
  const iso = createIsolation({ env: 'test', onEvent: (e) => events.push(e) });
  try {
    iso.broker.define('slow', { access: 'read', shared: true }, () => new Promise((r) => setTimeout(r, 3_500, [1])));
    const pool = iso.wasm({ source: WASM_HANDLERS, runners: 1, log: () => {} });
    const value = await pool.run({ user: { id: 'a' }, session: 'a', handler: 'rce', ops: ['slow'], request: { body: { code: "return ctx.broker.call('slow')" } } });
    assert.deepEqual(value, [1]);
    assert.deepEqual(events.filter((e) => e.type === 'wasm_runner_stalled'), []);
  } finally {
    await iso.close();
  }
});

// what the filter does is seen where it runs: test/os/launcher.sh, whose probe tries each call by itself
test('[audit] every call the launcher denies is tried by its probe', () => {
  const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');
  const names = (text, macro) => [...text.matchAll(new RegExp(`^ *(?:${macro})\\(__NR_(\\w+), *(\\w+)`, 'gm'))].map((m) => `${m[1]} ${m[2]}`).sort();
  const denied = names(read('../deploy/sandbox/nosocket.c'), 'DENY|DENY_COMMAND');
  assert.deepEqual(names(read('./os/launcher-probe.c'), 'TRY|TRY_COMMAND'), denied);
  assert.ok(denied.length >= 39);
  for (const nr of ['kill', 'tgkill']) assert.match(read('../deploy/sandbox/nosocket.c'), new RegExp(`SELF_ONLY\\(__NR_${nr}, self\\)`));
});

describe('[audit] isolation, second round', () => {
  const fs = "const fs = process.getBuiltinModule('node:fs');";

  test('cell tier: the start of a frame does not hold up the shard', async () => {
    const events = [];
    await withPool((iso) => iso.cells({ module: HANDLERS, shards: 1, timeoutMs: 1_000, log: () => {} }), async (run) => {
      assert.deepEqual(await run('alice', 'return 1'), { value: 1 });
      await run('mallory', `${fs} fs.writeSync(3, Buffer.from([0, 0xff, 0xff, 0xff])); return 1`);
      let r;
      const from = Date.now();
      do r = await run('alice', 'return 1'); while (r.status && Date.now() - from < 8_000);
      assert.deepEqual(r, { value: 1 });
      assert.ok(events.includes('shard_crashed'));
    }, (e) => events.push(e.type), (await unsealed()).createIsolation);
  });

  test('cell tier: no way to a new realm, and no message that ends the shard', async () => {
    await withPool((iso) => iso.cells({ module: HANDLERS, shards: 1, log: () => {} }), async (run) => {
      assert.deepEqual(await run('alice', 'globalThis.mine = 1; return 1'), { value: 1 });
      const realm = await run('mallory', "const vm = process.getBuiltinModule('node:vm'); return typeof vm.createScript('globalThis').runInNewContext().WebAssembly");
      assert.deepEqual(realm, { status: 500 });
      await run('mallory', "const { parentPort, MessageChannel } = process.getBuiltinModule('node:worker_threads'); const { port1 } = new MessageChannel(); parentPort.postMessage({ t: 'call', id: port1, req: -1, json: 'null' }, [port1]); await new Promise((r) => setTimeout(r, 300)); return 1");
      assert.deepEqual(await run('alice', 'return globalThis.mine'), { value: 1 });
    });
  });

  test('process tier: V8 flags, priorities, and process handles are sealed', async () => {
    await withPool((iso) => iso.pool({ module: HANDLERS, size: 1, log: () => {} }), async (run) => {
      const refused = (code) => run('mallory', `try { ${code}; return 'done' } catch (e) { return e.code }`);
      assert.deepEqual(await refused("process.getBuiltinModule('node:v8').setFlagsFromString('--no-opt')"), { value: 'ERR_ACCESS_DENIED' });
      assert.deepEqual(await refused("process.getBuiltinModule('node:os').setPriority(0, 0)"), { value: 'ERR_ACCESS_DENIED' });
      assert.deepEqual(await refused("new (process.getBuiltinModule('node:child_process').ChildProcess)()"), { value: 'ERR_ACCESS_DENIED' });
      assert.equal(typeof (await run('mallory', "return process.getBuiltinModule('node:os').hostname()")).value, 'string');
    });
  });

  test('process tier: a frame sent byte by byte takes no more memory than its length', async () => {
    const { PassThrough } = await import('node:stream');
    const { onFrames } = await import('../src/isolation/frames.js');
    const socket = new PassThrough();
    const got = [];
    onFrames(socket, (m) => got.push(m));
    const text = Buffer.from(JSON.stringify('x'.repeat(300_000)));
    const head = Buffer.alloc(4);
    head.writeUInt32BE(text.length);
    const { setFlagsFromString } = await import('node:v8');
    const { runInNewContext } = await import('node:vm');
    setFlagsFromString('--expose-gc');
    const collect = runInNewContext('gc');
    collect();
    const before = process.memoryUsage();
    socket.emit('data', head);
    for (let i = 0; i < text.length - 1; i++) socket.emit('data', text.subarray(i, i + 1));
    collect();
    const after = process.memoryUsage();
    const kept = after.heapUsed + after.arrayBuffers - before.heapUsed - before.arrayBuffers;
    assert.ok(kept < 5 * 2 ** 20, `${kept} bytes kept`);
    socket.emit('data', Buffer.concat([text.subarray(-1), head, text, head.subarray(0, 2)]));
    socket.emit('data', Buffer.concat([head.subarray(2), text]));
    assert.deepEqual(got.map((m) => m.length), [300_000, 300_000, 300_000]);
  });

  test('process tier: messages nobody asked for end the sandbox', async () => {
    await withPool((iso) => iso.pool({ module: HANDLERS, size: 1, log: () => {} }), async (run) => {
      await run('mallory', 'globalThis.mine = 1; const s = process.send; setTimeout(() => { for (let i = 0; i < 1000; i++) s(null); }, 50); return 1');
      let r;
      for (let i = 0; i < 40 && r?.value !== 'new'; i++) {
        await new Promise((resolve) => setTimeout(resolve, 100));
        r = await run('mallory', "return globalThis.mine ? 'same' : 'new'");
      }
      assert.deepEqual(r, { value: 'new' });
    });
  });

  test('wasm tier: who holds the runner is known while a large result is on its way, and nobody else is refused', async () => {
    const LONG = 'const a = "a".repeat(2 ** 20); const s = a + a; return s.indexOf(a.slice(1) + "b");';
    const events = [];
    await withPool((iso) => iso.wasm({ source: WASM_HANDLERS, runners: 1, log: () => {} }), async (run) => {
      await run('x', 'return 1');
      const alice = run('alice', 'return "x".repeat(4 * 2 ** 20)');
      await new Promise((resolve) => setTimeout(resolve, 5));
      const mallory = run('mallory', LONG);
      assert.equal((await alice).value?.length, 4 * 2 ** 20);
      assert.equal((await mallory).status, 503);
      assert.deepEqual(events, ['wasm_runner_stalled:mallory']);
      assert.deepEqual(await run('alice', 'return 1'), { value: 1 });
      assert.deepEqual(await run('mallory', 'return 1'), { status: 503 });
    }, (e) => events.push(`${e.type}:${e.session}`));
  });

  test('wasm tier: results that are done are not lost with the runner, when the request that holds it came with theirs', async () => {
    await withPool((iso) => iso.wasm({ source: WASM_HANDLERS, runners: 1, log: () => {} }), async (run) => {
      await run('x', 'return 1');
      const others = ['alice', 'bob'].map((user) => run(user, 'return "x".repeat(2 ** 20)'));
      const mallory = run('mallory', 'const a = "a".repeat(2 ** 20); const s = a + a; return s.indexOf(a.slice(1) + "b");');
      assert.deepEqual((await Promise.all(others)).map((r) => r.value?.length), [2 ** 20, 2 ** 20]);
      assert.equal((await mallory).status, 503);
    });
  });

  test('a sandbox that cannot be started for want of descriptors is an exit, not an exception', async () => {
    const cp = (await import('node:child_process')).default;
    const { EventEmitter } = await import('node:events');
    const { syncBuiltinESMExports } = await import('node:module');
    const { startSandbox } = await import('../src/isolation/child.js');
    const { spawn } = cp;
    // as spawn returns it at EMFILE: no pid, no stdio, an 'error' on the next tick
    cp.spawn = () => {
      const child = new EventEmitter();
      process.nextTick(() => child.emit('error', Object.assign(new Error('spawn EMFILE'), { code: 'EMFILE' })));
      return child;
    };
    syncBuiltinESMExports();
    try {
      const child = startSandbox('sandbox', 'x.js', { heapMb: 64, env: {} });
      child.on('error', () => {});
      child.stdout.on('data', () => {});
      assert.deepEqual(await new Promise((resolve) => child.on('exit', (...a) => resolve(a))), [null, null]);
      assert.equal(child.kill(), false);
    } finally {
      cp.spawn = spawn;
      syncBuiltinESMExports();
    }
  });

  test('cell tier: a cell that reads the pipe of its shard takes the shard with it, and is found out', { skip: process.platform === 'win32' && 'a read there fails or waits' }, async () => {
    const events = [];
    await withPool((iso) => iso.cells({ module: HANDLERS, shards: 1, timeoutMs: 500, log: () => {} }), async (run) => {
      await run('mallory', `${fs} const b = Buffer.alloc(1 << 20); setTimeout(() => { for (;;) try { fs.readSync(3, b); } catch {} }, 50); return 1`);
      await new Promise((resolve) => setTimeout(resolve, 150));
      // The cell and the shard race for each message: until the cell wins one, alice is served as usual. Then the shard
      // is deaf (shard_stalled), or goes by itself over what is missing: its sessions are quarantined either way.
      let r;
      const from = Date.now();
      do r = await run('alice', 'return 1'); while ((r.status || !events.includes('shard_crashed')) && Date.now() - from < 20_000);
      assert.ok(events.includes('shard_crashed'));
      assert.deepEqual(r, { value: 1 });
    }, (e) => events.push(e.type), (await unsealed()).createIsolation);
  });

  test('a long frame that keeps coming is waited for, one that stops is not', async () => {
    const { PassThrough } = await import('node:stream');
    const { onFrames } = await import('../src/isolation/frames.js');
    const go = async (pieces, every, size) => {
      const socket = new PassThrough();
      socket.on('error', () => {});
      const got = [];
      onFrames(socket, (m) => got.push(m.length), { within: 200, total: 5_000 });
      const text = Buffer.from(JSON.stringify('x'.repeat(pieces * size)));
      const head = Buffer.alloc(4);
      head.writeUInt32BE(text.length);
      socket.write(head);
      for (let at = 0; at < text.length && !socket.destroyed; at += size) {
        socket.write(text.subarray(at, at + size));
        await new Promise((resolve) => setTimeout(resolve, every));
      }
      return { got: got.length, ended: socket.destroyed };
    };
    assert.deepEqual(await go(20, 50, 70_000), { got: 1, ended: false });
    assert.deepEqual(await go(40, 50, 10), { got: 0, ended: true });
  });

  test('output without end costs the app no more than a little, in the process tier and for a cell', async () => {
    const open = await unsealed();
    const flood = `${fs} const f = Buffer.alloc(1 << 20, 120); setTimeout(() => { for (;;) try { fs.writeSync(1, f); } catch {} }, 20); return 1`;
    for (const make of [(iso) => iso.pool({ module: HANDLERS, size: 1, log: () => {} }), (iso) => iso.cells({ module: HANDLERS, shards: 1, log: () => {} })]) {
      await withPool(make, async (run) => {
        await run('mallory', flood);
        await new Promise((resolve) => setTimeout(resolve, 300));
        const before = process.cpuUsage();
        await new Promise((resolve) => setTimeout(resolve, 1_500));
        const { user, system } = process.cpuUsage(before);
        assert.ok(user + system < 500_000, `${user + system} us in 1.5 s`);
        assert.deepEqual(await run('alice', 'return 1'), { value: 1 });
      }, undefined, open.createIsolation);
    }
  });

  test('wasm tier: long calls are not run for a session once it overran, and add up below that', async () => {
    const LONG = (n) => `const a = "a".repeat(${n}); const s = a + a; return s.indexOf(a.slice(1) + "b");`;
    const events = [];
    await withPool((iso) => iso.wasm({ source: WASM_HANDLERS, runners: 1, cpuMs: 20, log: () => {} }), async (run) => {
      await run('x', 'return 1');
      // each call far below the 3 seconds after which the runner is stopped instead, on a slow machine too
      const all = Array.from({ length: 80 }, () => run('mallory', LONG(2 ** 13)));
      await Promise.all(all);
      assert.ok(events.includes('wasm_limit:mallory'));
      assert.deepEqual(await run('mallory', 'return 1'), { status: 503 });
      assert.deepEqual(await run('alice', 'return 1'), { value: 1 });
    }, (e) => events.push(`${e.type}:${e.session}`));
  });
});
