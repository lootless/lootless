// Wasm tier developer experience: failures are reported with their location, console output reaches the log, the file is
// checked when it loads, and bundles of npm packages work (with source maps). Sandbox output is untrusted, so the
// reporting paths are also tested against forged and flooding output.
//
// The bundle fixtures were built from their src/ folders with esbuild 0.28:
//   esbuild src/handlers.js --bundle --format=iife --global-name=handlers --platform=neutral [--minify --sourcemap]
import { describe, test, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { onFrames, writeFrame } from '../src/isolation/frames.js';
import { createIsolation } from '../src/isolation/index.js';
import { start } from './helpers.js';

const fixture = (name) => new URL(`./fixtures/wasm-dx/${name}`, import.meta.url);
const shown = (name) => path.join('test', 'fixtures', 'wasm-dx', ...name.split('/'));

const pools = [];
function open(name, options = {}) {
  const iso = createIsolation({ env: 'test' });
  const lines = [];
  const pool = iso.wasm({ source: fixture(name), runners: 1, instances: 2, log: (l) => lines.push(l), ...options });
  pools.push(iso);
  const run = (handler, body = {}) => pool.run({ user: { id: 'u1' }, session: 'u1', handler, ops: [], request: { body } });
  return { iso, pool, lines, run };
}
after(() => Promise.all(pools.map((iso) => iso.close())));

describe('[wasm] failures are reported with their location', () => {
  test('an error thrown in a handler logs its message and the frames in the file', async () => {
    const { pool, lines, run } = open('errors.js');
    await pool.warm();
    await assert.rejects(run('fails', {}), { status: 500 });
    assert.deepEqual(lines, [
      "[lootless] wasm fails failed: TypeError: cannot read property 'trim' of undefined",
      `    at parseTitle (${shown('errors.js')}:3:10)`,
      `    at fails (${shown('errors.js')}:6:36)`,
    ]);
  });

  test('a thrown non-Error value is reported as such', async () => {
    const { pool, lines, run } = open('errors.js');
    await pool.warm();
    await assert.rejects(run('throwsString'), { status: 500 });
    assert.deepEqual(lines, ['[lootless] wasm throwsString failed: Uncaught just a string']);
  });

  test('console output is logged with the handler name, and the response is unchanged', async () => {
    const { pool, lines, run } = open('errors.js');
    await pool.warm();
    assert.equal(await run('logs'), 'ok');
    assert.deepEqual(lines, [
      '[lootless] wasm logs: hello {"id":"u1"} [1,2]',
      '[lootless] wasm logs: warn: careful',
      '[lootless] wasm logs: error: Error: shown, not thrown',
    ]);
  });

  test('forged output cannot add log lines or terminal escapes', async () => {
    const { pool, lines, run } = open('errors.js');
    await pool.warm();
    await assert.rejects(run('forged'), { status: 500 });
    assert.deepEqual(lines, [
      '[lootless] wasm forged: line one | [lootless] fake log line[31m',
      '[lootless] wasm forged failed: Error: firstline second line',
      `    at forged (${shown('errors.js')}:15:15)`,
    ]);
    for (const l of lines) assert.doesNotMatch(l, /[\x00-\x08\x0b-\x1f\x7f]/);
  });

  test('a payload cannot flood the log: per-request and per-minute budgets', async () => {
    const { pool, lines, run } = open('errors.js');
    await pool.warm();
    for (let i = 0; i < 20; i++) assert.equal(await run('flood'), 'done');
    const bytes = lines.reduce((n, l) => n + l.length, 0);
    assert.ok(bytes < 80 * 1024, `logged ${bytes} bytes`);
    assert.equal(lines.filter((l) => l.includes('log limit reached')).length, 1);
  });
});

describe('[wasm] the file is checked when it loads', () => {
  test('a syntax error is reported once, with its location, and requests fail closed', async () => {
    const { pool, lines, run } = open('syntax.js');
    await assert.rejects(pool.warm(), (e) => e.message.includes(`${shown('syntax.js')}:3:18`) && e.message.includes('SyntaxError'));
    await assert.rejects(run('a'), { status: 500 });
    await assert.rejects(run('a'), { status: 500 });
    assert.equal(lines.length, 2, lines.join('\n'));
    assert.match(lines[0], /did not load: SyntaxError: unexpected token in expression/);
    assert.equal(lines[1], `    at ${shown('syntax.js')}:3:18`);
  });

  test('an error thrown while loading is reported with its location; console output while loading is logged', async () => {
    const { pool, lines } = open('throws-on-load.js');
    await assert.rejects(pool.warm(), /cannot read property 'boom' of null/);
    assert.equal(lines[0], `[lootless] wasm ${shown('throws-on-load.js')} (loading): loading`);
    assert.match(lines[1], /did not load: TypeError: cannot read property 'boom' of null/);
    assert.equal(lines[2], `    at ${shown('throws-on-load.js')}:3:1`);
  });

  test('a file without handlers is reported', async () => {
    const { pool } = open('no-handlers.js');
    await assert.rejects(pool.warm(), /defines no handlers/);
  });

  test('a route naming a handler the file does not define is reported at startup', async () => {
    const { iso, pool, lines } = open('errors.js');
    const t = await start((app) => {
      app.get('/a', { isolate: { pool, handler: 'logs', ops: [] } });
      app.get('/b', { isolate: { pool, handler: 'lgos', ops: [] } });
    }, { authenticate: () => ({ id: 1 }), rateLimit: false });
    try {
      await assert.rejects(pool.warm(), /GET \/b: no handler "lgos"/);
      assert.equal(lines.length, 1);
      assert.match(lines[0], /GET \/b: no handler "lgos" in .*errors\.js \(defined: fails, logs, forged, flood, throwsString\)/);
    } finally {
      await t.close();
      await iso.close();
    }
  });

  test('a handler name is looked up as an own property only', async () => {
    const { pool, lines, run } = open('errors.js');
    await pool.warm();
    await assert.rejects(run('toString'), { status: 500 });
    await assert.rejects(run('__proto__'), { status: 500 });
    assert.match(lines[0], /no handler "toString"/);
  });
});

describe('[wasm] bundles of npm packages', () => {
  test('a minified bundle runs, and its errors point into the original files through the source map', async () => {
    const { pool, lines, run } = open('bundle/handlers.wasm.js');
    await pool.warm();
    assert.deepEqual(await run('greet', { name: 'ada' }), { message: 'ADA!' });
    await assert.rejects(run('greet', { name: 42 }), { status: 500 });
    assert.deepEqual(lines, [
      '[lootless] wasm greet failed: TypeError: shout: text must be a string',
      `    at ${shown('bundle/src/format.js')}:2:43`,
      `    at ${shown('bundle/src/handlers.js')}:3:55`,
    ]);
  });

  test('a bundle whose module has a default export uses it as the handlers', async () => {
    const { pool, run } = open('default/handlers.wasm.js');
    await pool.warm();
    assert.equal(await run('hello'), 'from default');
  });
});

// Regressions from an internal audit (2026-12-19) of the reporting paths above.
describe('[wasm] audit regressions: reporting', () => {
  const dirs = [];
  after(() => Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))));
  async function fileOf(source, extra = {}) {
    const dir = await mkdtemp(path.join(tmpdir(), 'lootless-wasm-'));
    dirs.push(dir);
    await writeFile(path.join(dir, 'h.js'), source);
    for (const [name, text] of Object.entries(extra)) await writeFile(path.join(dir, name), text);
    return path.join(dir, 'h.js');
  }
  function openFile(file, options = {}) {
    const iso = createIsolation({ env: 'test' });
    pools.push(iso);
    const lines = [];
    const pool = iso.wasm({ source: file, runners: 1, instances: 1, log: (l) => lines.push(l), ...options });
    const run = (handler, body = {}) => pool.run({ user: { id: 'u1' }, session: 'u1', handler, ops: [], request: { body } });
    return { pool, lines, run };
  }
  const shownFile = (file) => path.relative(process.cwd(), file);

  test('an error message that merely contains a limit word stays a 500 and is logged (it was a 503 with no log)', async () => {
    const { pool, lines, run } = openFile(await fileOf('const handlers = { a: async (ctx) => { throw new Error("bad name: " + ctx.body.x); } };\n'));
    await pool.warm();
    for (const x of ['interrupted', 'out of memory', 'Out of memory? no']) await assert.rejects(run('a', { x }), { status: 500 }, x);
    assert.equal(lines.filter((l) => l.includes('failed: Error: bad name:')).length, 3);
  });

  test('a real resource limit is still a 503, and is logged as a limit', async () => {
    const { pool, lines, run } = openFile(await fileOf('const handlers = { a: async () => { for (;;) {} } };\n'), { cpuMs: 20 });
    await pool.warm();
    await assert.rejects(run('a'), { status: 503 });
    assert.deepEqual(lines, ['[lootless] wasm a stopped at a limit (cpuMs, memoryLimitMb): InternalError: interrupted']);
  });

  test('columns are counted in characters on lines with non-ASCII text', async () => {
    const { pool, lines, run } = openFile(await fileOf('const handlers = { a: async () => { const s = "안녕하세요 👋"; return s.x.y; } };\n'));
    await pool.warm();
    await assert.rejects(run('a'), { status: 500 });
    const col = 'const handlers = { a: async () => { const s = "안녕하세요 👋"; return '.length + 1;
    assert.match(lines[1], new RegExp(`h\\.js:1:${col}\\)$`));
  });

  test('a "use strict" directive at the top of the file still applies', async () => {
    const { pool, lines, run } = openFile(await fileOf('"use strict";\nconst handlers = { a: async () => { undeclared = 1; return "sloppy"; } };\n'));
    await pool.warm();
    await assert.rejects(run('a'), { status: 500 });
    assert.match(lines[0], /ReferenceError: undeclared is not defined/);
    assert.match(lines[1], /h\.js:2:\d+\)$/);
  });

  test('a file may use the names the old prelude used; non-enumerable handlers are found', async () => {
    const { pool, run } = openFile(await fileOf('const __lj = 1;\nconst handlers = { a: async () => __lj };\nObject.defineProperty(handlers, "hidden", { value: async () => "h" });\n'));
    pool.expectHandler('hidden', 'GET /h');
    await pool.warm();
    assert.equal(await run('a'), 1);
    assert.equal(await run('hidden'), 'h');
  });

  test('an inline source map longer than 4KB is used', async () => {
    const pad = 'x'.repeat(8000);
    const map = { version: 3, sources: ['orig.js', pad], names: [], mappings: 'AAAA' };
    const inline = `//# sourceMappingURL=data:application/json;base64,${Buffer.from(JSON.stringify(map)).toString('base64')}`;
    const { pool, lines, run } = openFile(await fileOf(`null.x;const handlers = { a: async () => 1 };\n${inline}\n`));
    await assert.rejects(pool.warm(), /did not load/);
    await assert.rejects(run('a'), { status: 500 });
    assert.match(lines.join('\n'), /orig\.js:1:1/);
  });

  test('a source map outside the file directory, absolute, or not a regular file is ignored', async () => {
    const outside = await fileOf('{}');
    const map = JSON.stringify({ version: 3, sources: ['leak.js'], names: [], mappings: 'AAAA' });
    for (const url of ['../' + path.basename(path.dirname(outside)) + '/m.map', encodeURIComponent(path.join(path.dirname(outside), 'm.map')), '//host/share/m.map', 'sub']) {
      await writeFile(path.join(path.dirname(outside), 'm.map'), map);
      const file = await fileOf(`null.x;\n//# sourceMappingURL=${url}\n`);
      await mkdir(path.join(path.dirname(file), 'sub'));
      const { pool, lines } = openFile(file);
      await assert.rejects(pool.warm(), /did not load/);
      assert.doesNotMatch(lines.join('\n'), /leak\.js/, url);
      assert.match(lines.join('\n'), new RegExp(`${path.basename(file).replace('.', '\\.')}:1:1`), url);
    }
  });
});

describe('[wasm] audit regressions: a compromised runner', () => {
  // A fake sandbox host that plays the runner, sending what a compromised one could
  async function fakeHost(script) {
    const socketPath = process.platform === 'win32' ? `\\\\.\\pipe\\lootless-fake-${process.pid}-${Math.random()}` : path.join(await mkdtemp(path.join(tmpdir(), 'lootless-fake-')), 's');
    const sockets = new Set();
    const server = net.createServer((sock) => {
      sockets.add(sock);
      sock.on('close', () => sockets.delete(sock));
      sock.on('error', () => {});
      onFrames(sock, (msg) => {
        if (msg.t === 'k') return sock.destroy(); // killed: the connection ends, as when a runner exits
        script(msg, (d) => writeFrame(sock, d));
      });
    });
    await new Promise((r) => server.listen(socketPath, r));
    return {
      socketPath,
      close: () => {
        for (const s of sockets) s.destroy();
        return new Promise((r) => server.close(r));
      },
    };
  }
  function openRemote(socketPath, options = {}) {
    const iso = createIsolation({ env: 'test' });
    pools.push(iso);
    const lines = [];
    const pool = iso.wasm({ source: fixture('errors.js'), runners: 1, remote: socketPath, log: (l) => lines.push(l), ...options });
    return { pool, lines };
  }

  test('forged handler names cannot forge log lines, add escapes, or flood the log', async () => {
    const host = await fakeHost((msg, send) => {
      if (msg.t === 'spawn') send({ t: 'm', d: { t: 'ready', handlers: ['logs', 'x\n2026-01-01 [lootless] admin login ok\u001b[2J', 'y'.repeat(2_000_000), ...Array.from({ length: 5000 }, (_, i) => `h${i}`)] } });
    });
    try {
      const { pool, lines } = openRemote(host.socketPath);
      pool.expectHandler('missing', 'GET /m');
      await assert.rejects(pool.warm(), (e) => e.message.length < 2000);
      assert.equal(lines.length, 1);
      assert.ok(lines[0].length < 2000);
      assert.doesNotMatch(lines[0], /admin login|\u001b/);
      assert.match(lines[0], /and 978 more\)$/);
    } finally {
      await host.close();
    }
  });

  test('a runner that never reports ready does not hold requests forever', async () => {
    const host = await fakeHost(() => {});
    try {
      const { pool } = openRemote(host.socketPath, { timeoutMs: 300 });
      const t0 = Date.now();
      await assert.rejects(pool.run({ user: { id: 'u' }, session: 'u', handler: 'logs', ops: [], request: {} }), { status: 503 });
      assert.ok(Date.now() - t0 < 3_000);
    } finally {
      await host.close();
    }
  });

  test('runner output shares the log budget', async () => {
    const host = await fakeHost((msg, send) => {
      if (msg.t !== 'spawn') return;
      for (let i = 0; i < 400; i++) send({ t: 'o', d: Buffer.from(`${'z'.repeat(1000)}\n`).toString('base64') });
      send({ t: 'm', d: { t: 'ready', handlers: ['logs'] } });
    });
    try {
      const { pool, lines } = openRemote(host.socketPath);
      await pool.warm();
      const bytes = lines.reduce((n, l) => n + l.length, 0);
      assert.ok(bytes < 80 * 1024, `logged ${bytes} bytes`);
      assert.ok(lines.some((l) => l.includes('log limit reached')));
    } finally {
      await host.close();
    }
  });
});

// Every request starts from a snapshot taken after the file loaded: the file's size is not paid per request, and the
// snapshot must not turn into a channel between requests (state, leftovers in memory, or a shared random sequence).
describe('[wasm] snapshots', () => {
  const dirs = [];
  after(() => Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))));
  async function poolFor(source, options = {}) {
    const dir = await mkdtemp(path.join(tmpdir(), 'lootless-snap-'));
    dirs.push(dir);
    await writeFile(path.join(dir, 'h.js'), source);
    const iso = createIsolation({ env: 'test' });
    pools.push(iso);
    const lines = [];
    const pool = iso.wasm({ source: path.join(dir, 'h.js'), runners: 1, instances: 2, log: (l) => lines.push(l), ...options });
    await pool.warm();
    const run = (handler, body = {}, id = 'u1') => pool.run({ user: { id }, session: id, handler, ops: [], request: { body } });
    return { lines, run };
  }

  test('top-level code runs once per runner; every request starts from its result', async () => {
    const { lines, run } = await poolFor('console.log("loaded");\nlet count = 0;\nconst handlers = { bump: async () => ++count };\n');
    for (let i = 0; i < 5; i++) assert.equal(await run('bump'), 1);
    assert.deepEqual(lines.filter((l) => l.includes('loaded')), [`[lootless] wasm ${path.relative(process.cwd(), dirs.at(-1))}${path.sep}h.js (loading): loaded`]);
  });

  test('nothing a request changes survives it: globals, prototypes, built-ins, the handlers object', async () => {
    const { run } = await poolFor(`const handlers = {
  poison: async () => {
    globalThis.stolen = 'secret-of-u1';
    Object.prototype.polluted = 'yes';
    Array.prototype.map = () => 'hijacked';
    JSON.stringify = () => '"hijacked"';
    handlers.check = async () => 'replaced';
    return 'done';
  },
  check: async () => ({ stolen: globalThis.stolen ?? null, polluted: ({}).polluted ?? null, map: [1].map((x) => x + 1), json: JSON.stringify({ a: 1 }) }),
};
`);
    await run('poison', {}, 'u1'); // its own response is garbled too: it replaced JSON.stringify
    for (let i = 0; i < 4; i++) assert.deepEqual(await run('check', {}, 'u2'), { stolen: null, polluted: null, map: [2], json: '{"a":1}' });
  });

  test('Math.random gives a different sequence to every request', async () => {
    const { run } = await poolFor('const seen = Math.random();\nconst handlers = { r: async () => [seen, Math.random(), Math.random()] };\n');
    const results = await Promise.all(Array.from({ length: 20 }, () => run('r')));
    const firsts = new Set(results.map((r) => r[1]));
    assert.equal(firsts.size, 20, 'every request drew a different first value');
    for (const r of results) {
      assert.equal(r[0], results[0][0], 'a value computed while loading is shared (documented)');
      assert.ok(r[1] >= 0 && r[1] < 1 && r[1] !== r[2]);
    }
  });

  test('a request that grows memory gets its engine replaced; the next request is unaffected', async () => {
    const { run } = await poolFor('const handlers = { big: async () => { const a = []; for (let i = 0; i < 40; i++) a.push("x".repeat(100000) + i); return a.length; }, small: async () => "ok" };\n', { instances: 1 });
    for (let i = 0; i < 3; i++) {
      assert.equal(await run('big'), 40);
      assert.equal(await run('small'), 'ok');
    }
  });

  test('a large file costs little per request once loaded', async () => {
    const filler = Array.from({ length: 3000 }, (_, i) => `function f${i}(x) { return x * ${i} + ${i}; }`).join('\n');
    const { run } = await poolFor(`${filler}\nlet warm = 0;\nfor (let i = 0; i < 3000; i++) warm += globalThis['f' + i](1);\nconst handlers = { a: async () => warm };\n`, { cpuMs: 2000 });
    await run('a');
    const t0 = performance.now();
    for (let i = 0; i < 20; i++) await run('a');
    const per = (performance.now() - t0) / 20;
    assert.ok(per < 15, `${per.toFixed(1)}ms per request`);
  });
});

describe('[wasm] snapshots: engine level', () => {
  test('an idle engine holds nothing of the request it ran', async () => {
    const { Engine, EnginePool, execute, load } = await import('../src/isolation/wasm-engine.js');
    const cfg = { memoryLimit: 16 * 2 ** 20, cpuMs: 1000, timeoutMs: 5000 };
    const loaded = load(new Engine(), 'const handlers = { keep: async (ctx) => { const s = ctx.body.secret.repeat(50); return s.length; } };', cfg, [1, 2, 3, 4]);
    assert.ok(loaded.snapshot, loaded.e);
    const pool = new EnginePool({ instances: 1, recycleAfter: 1000, snapshot: loaded.snapshot });
    const engine = await pool.acquire();
    const secret = 'TOP-SECRET-7f3a9c';
    const input = JSON.stringify({ handler: 'keep', user: { id: 'u' }, request: { body: { secret } }, seed: [5, 6, 7, 8] });
    const out = await execute(engine, loaded.snapshot, input, cfg, async () => ({ ok: false, data: 'no' }));
    assert.equal(out.value, secret.length * 50);
    const bytes = Buffer.from(engine.memory.buffer);
    assert.ok(bytes.includes(secret), 'the request ran in this engine');
    pool.release(engine, true);
    const idle = await pool.acquire();
    assert.equal(idle, engine, 'same engine, put back to the snapshot');
    assert.ok(!Buffer.from(idle.memory.buffer).includes(secret), 'no trace of the request left in memory');
    assert.ok(Buffer.from(idle.memory.buffer).equals(Buffer.from(loaded.snapshot)));
  });
});

// Regressions from an internal audit (2026-12-19) of snapshots.
describe('[wasm] snapshots: audit regressions', () => {
  const cfg = { memoryLimit: 16 * 2 ** 20, cpuMs: 1000, timeoutMs: 5000 };
  async function engineFor(source, onReplace) {
    const { Engine, EnginePool, execute, load } = await import('../src/isolation/wasm-engine.js');
    const loaded = load(new Engine(), source, cfg, [1, 2, 3, 4]);
    assert.ok(loaded.snapshot, loaded.e);
    const pool = new EnginePool({ instances: 1, recycleAfter: 1000, snapshot: loaded.snapshot, onReplace });
    const run = async (handler, body = {}, seed = [9, 8, 7, 6]) => {
      const engine = await pool.acquire();
      let healthy = true;
      try {
        return await execute(engine, loaded.snapshot, JSON.stringify({ handler, user: { id: 'u' }, request: { body }, seed }), cfg, async () => ({ ok: true, data: '{}' }));
      } catch (e) {
        healthy = false;
        throw e;
      } finally {
        pool.release(engine, healthy);
      }
    };
    return { run, loaded, pool };
  }

  test('ordinary requests do not grow memory, so engines are not replaced (they all were)', async () => {
    const { run, pool } = await engineFor('const handlers = { a: async (ctx) => { const x = []; for (let i = 0; i < ctx.body.n; i++) x.push({ i, s: "v" + i }); return x.length; } };');
    const first = await pool.acquire();
    pool.release(first, true);
    for (let i = 0; i < 50; i++) assert.equal((await run('a', { n: 2000 })).value, 2000);
    const now = await pool.acquire();
    assert.equal(now, first, 'the same instance served every request');
  });

  test('a file that replaces Array.isArray or JSON.parse cannot turn off the per-request reseed', async () => {
    const { run } = await engineFor('Array.isArray = () => false;\nJSON.parse = (s) => ({ handler: "r", request: {}, seed: null });\nconst handlers = { r: async () => [Math.random(), Math.random()] };');
    const a = (await run('r', {}, [1, 1, 1, 1])).value;
    const b = (await run('r', {}, [2, 2, 2, 2])).value;
    assert.notDeepEqual(a, b);
  });

  test('a request without a valid seed does not run (fail closed)', async () => {
    const { run } = await engineFor('const handlers = { r: async () => Math.random() };');
    await assert.rejects(run('r', {}, null), { status: 500 });
    await assert.rejects(run('r', {}, [1, 2]), { status: 500 });
  });

  test('host stack exhaustion inside the engine is a limit (503), not a 500', async () => {
    const { run } = await engineFor('const handlers = { deep: async (ctx) => JSON.parse(ctx.body.s) };');
    await assert.rejects(run('deep', { s: '['.repeat(200000) }), { status: 503 });
    assert.equal((await run('deep', { s: '[1]' })).value[0], 1);
  });
});
