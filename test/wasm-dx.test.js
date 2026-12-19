// Wasm tier developer experience: failures are reported with their location, console output reaches the log, the file is
// checked when it loads, and bundles of npm packages work (with source maps). Sandbox output is untrusted, so the
// reporting paths are also tested against forged and flooding output.
//
// The bundle fixtures were built from their src/ folders with esbuild 0.28:
//   esbuild src/handlers.js --bundle --format=iife --global-name=handlers --platform=neutral [--minify --sourcemap]
import { describe, test, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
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
