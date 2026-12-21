// Code users write (scripts, plugins), run as "Running what users write" in docs/ISOLATION.md says: inside the wasm sandbox,
// never in the app's process. These tests keep its examples true.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { s } from '../src/index.js';
import { createIsolation } from '../src/isolation/index.js';

const SOURCE = new URL('./fixtures/user-code/scripts.wasm.js', import.meta.url);
let iso;
let scripts;
let plugins;
const notes = [{ owner: 'alice', title: 'a1' }, { owner: 'alice', title: 'a2' }, { owner: 'bob', title: 'b1' }];
const sources = {
  count: 'return api.notes().then((n) => n.map((x) => x.title).join(",") + " " + input);',
  reach: 'return [typeof process, typeof require, typeof fetch, typeof WebAssembly].join(" ");',
};

before(async () => {
  iso = createIsolation({ env: 'test' });
  iso.broker.define('notes.list', { access: 'read', owner: (n) => n.owner }, (cap) => notes.filter((n) => n.owner === cap.sub));
  iso.broker.define('plugins.source', { access: 'read', shared: true, args: { name: s.string({ max: 64 }) } }, (cap, { name }) => ({ source: sources[name] }));
  scripts = iso.transformer({ source: SOURCE, output: 'string', handlers: ['runScript'], runners: 1, cpuMs: 50, log() {} });
  plugins = iso.wasm({ source: SOURCE, runners: 1, cpuMs: 50, log() {} });
  await Promise.all([scripts.warm(), plugins.warm()]);
});
after(() => iso.close());

test('a user script computes from its input, and finds nothing of Node', async () => {
  assert.equal(await scripts.run('runScript', { script: 'return input * 21;', input: 2 }), '42');
  assert.equal(await scripts.run('runScript', { script: 'return [typeof process, typeof require, typeof fetch, typeof setTimeout, typeof WebAssembly].join(" ");' }), '"undefined undefined undefined undefined undefined"');
});

test('what a script leaves behind does not reach the next one; a loop fails alone', async () => {
  assert.equal(await scripts.run('runScript', { script: 'globalThis.planted = 1; Object.prototype.polluted = 1; return 1;' }), '1');
  assert.equal(await scripts.run('runScript', { script: 'return [typeof globalThis.planted, typeof ({}).polluted].join(" ");' }), '"undefined undefined"');
  await assert.rejects(scripts.run('runScript', { script: 'for (;;) {}' }), { status: 503 });
  assert.equal(await scripts.run('runScript', { script: 'return "after";' }), '"after"');
});

test('a plugin acts through the ops it is granted, as the user of the request', async () => {
  const run = (plugin, user) => plugins.run({ user: { id: user }, session: `s-${user}-${plugin}`, handler: 'runPlugin', ops: ['plugins.source', 'notes.list'], request: { body: { plugin, input: 'ok' } } });
  assert.equal(await run('count', 'alice'), 'a1,a2 ok');
  assert.equal(await run('count', 'bob'), 'b1 ok');
  assert.equal(await run('reach', 'alice'), 'undefined undefined undefined undefined');
});
