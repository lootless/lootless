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
