// Transformers on the wasm tier: other users' data is interpreted with no capability, and every call starts from the
// loaded file's snapshot, so a payload in one document cannot affect the rendering of the next.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createIsolation } from '../src/isolation/index.js';

let iso;
let md;
before(async () => {
  iso = createIsolation({ env: 'test' });
  iso.broker.define('notes.list', { access: 'read', shared: true }, () => ['secret note']);
  md = iso.transformer({ source: new URL('./fixtures/transform/render.wasm.js', import.meta.url), runners: 1, instances: 2, cpuMs: 50, log() {} });
  await md.warm();
});
after(() => iso.close());

test('source selects the wasm tier and renders', async () => {
  assert.equal(md.pool.tier, 'wasm');
  assert.equal(await md.run('renderMarkdown', 'hello **world**\n\n<script>x</script>'), '<p>hello <strong>world</strong></p><p>&lt;script&gt;x&lt;/script&gt;</p>');
});

test('nothing a call keeps survives it: module state, globals, prototypes', async () => {
  for (const doc of ['first', 'second', 'third']) assert.deepEqual(await md.run('remember', doc), { seen: null, stash: null });
  assert.equal(await md.run('pollute', 'evil'), 'polluted');
  for (let i = 0; i < 4; i++) assert.deepEqual(await md.run('check'), { injected: null, stash: null });
});

test('a transformer holds no capability: broker calls are refused', async () => {
  const r = await md.run('callBroker');
  assert.ok(r.refused, JSON.stringify(r));
  assert.equal(r.result, undefined);
});

test('a document that exhausts the CPU budget fails alone; the next call works', async () => {
  await assert.rejects(md.run('spin', 'bomb'), { status: 503 });
  assert.equal(await md.run('spin', 'fine'), 'ok');
});

test('parallel calls never mix their inputs', async () => {
  const inputs = Array.from({ length: 24 }, (_, i) => `doc-${i}-${'x'.repeat(i * 10)}`);
  assert.deepEqual(await Promise.all(inputs.map((d) => md.run('echo', d))), inputs);
});

test('tier and options are checked', () => {
  assert.throws(() => iso.transformer({ tier: 'wasm', module: './x.js' }), /unknown wasm pool option "module"/);
  assert.throws(() => iso.transformer({ tier: 'gpu', source: './x.js' }), /tier must be/);
});

// Regressions from an internal audit (2026-12-19) of wasm transformers.
test('audit: inputs must be JSON and bounded (a huge input ran the runner out of memory, failing other calls)', async () => {
  const small = iso.transformer({ source: new URL('./fixtures/transform/render.wasm.js', import.meta.url), runners: 1, maxInputBytes: 1000, log() {} });
  await assert.rejects(small.run('echo', 'x'.repeat(2000)), { status: 413 });
  assert.equal(await small.run('echo', 'x'.repeat(500)), 'x'.repeat(500));
  await assert.rejects(small.run('echo', 10n), /must be JSON/);
  const cyclic = {};
  cyclic.self = cyclic;
  await assert.rejects(small.run('echo', cyclic), /must be JSON/);
  await assert.rejects(small.run('echo', () => 1), /must be JSON/);
});

test('audit: results lose own __proto__ keys; output: "string" refuses anything else', async () => {
  const out = await md.run('protoOut');
  assert.equal(Object.assign({}, out).isAdmin, undefined);
  assert.equal(out.html, '<p>ok</p>');
  const strict = iso.transformer({ source: new URL('./fixtures/transform/render.wasm.js', import.meta.url), runners: 1, output: 'string', log() {} });
  await assert.rejects(strict.run('protoOut'), { status: 500 });
  assert.equal(await strict.run('echo', 'text'), 'text');
});

test('audit: a burst of CPU-bound documents does not keep the runner busy after callers gave up', { timeout: 30_000 }, async () => {
  const t = iso.transformer({ source: new URL('./fixtures/transform/render.wasm.js', import.meta.url), runners: 1, instances: 2, cpuMs: 50, timeoutMs: 400, log() {} });
  await t.warm();
  await Promise.allSettled(Array.from({ length: 60 }, () => t.run('spin', 'bomb')));
  const t0 = Date.now();
  assert.equal(await t.run('spin', 'fine'), 'ok');
  assert.ok(Date.now() - t0 < 300, `${Date.now() - t0}ms for the next call`);
});

test('audit: console floods cannot hide failure lines; labels tag the lines', async () => {
  const lines = [];
  const t = iso.transformer({ source: new URL('./fixtures/transform/render.wasm.js', import.meta.url), runners: 1, log: (l) => lines.push(l) });
  for (let i = 0; i < 12; i++) await t.run('flood');
  await assert.rejects(t.run('fail', null, { label: 'comment 42' }));
  assert.ok(lines.some((l) => l.includes('log limit reached')), 'the console budget ran out');
  assert.ok(lines.some((l) => l === '[lootless] wasm fail (comment 42) failed: Error: IMPORTANT failure'), lines.slice(-3).join('\n'));
});

test('audit: no token is issued and denied broker calls make no broker events', async () => {
  const events = [];
  const iso2 = createIsolation({ env: 'test', onEvent: (e) => events.push(e) });
  iso2.broker.define('notes.list', { access: 'read', shared: true }, () => []);
  try {
    const t = iso2.transformer({ source: new URL('./fixtures/transform/render.wasm.js', import.meta.url), runners: 1, log() {} });
    assert.ok((await t.run('callBroker')).refused);
    assert.deepEqual(events.filter((e) => e.type === 'broker_denied'), []);
  } finally {
    await iso2.close();
  }
});

test('audit: handler names given up front are checked when the file loads', async () => {
  const t = iso.transformer({ source: new URL('./fixtures/transform/render.wasm.js', import.meta.url), runners: 1, handlers: ['renderMarkdown', 'renderMarkdwon'], log() {} });
  await assert.rejects(t.warm(), /no handler "renderMarkdwon"/);
});
