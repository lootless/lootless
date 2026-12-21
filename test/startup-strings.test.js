// Code from strings before app.listen(): lockdown refused Module.prototype._compile on a string and code from data:
// and http: URLs only from listen() on; under lootless-start the preload refuses them from the app's first line
// (src/codegen-refusal.js guardModuleCompile, src/module-hooks.js refuseCodeUrls), with a policy or without.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));

function project(files) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-startup-')));
  const all = { 'package.json': '{"type":"module"}', 'package-lock.json': '{}', ...files };
  for (const [name, content] of Object.entries(all)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), typeof content === 'string' ? content : JSON.stringify(content));
  }
  return dir;
}
function start(dir, args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [START, ...args], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (code) => resolve({ code, out, err }));
  });
}

const APP = `
import { createRequire, Module } from 'node:module';
import path from 'node:path';
import fs from 'node:fs';
const require = createRequire(import.meta.url);
const r = async (f) => { try { return String(await f()); } catch (e) { return e.code === 'ERR_LOOTLESS_LOCKDOWN' ? 'refused' : 'error: ' + e.message; } };
const lib = path.resolve('node_modules/lib/index.js');
const out = {
  // what the loader does: a package required, a CommonJS module imported (Node's ESM translators)
  required: await r(() => require('lib').name),
  imported: await r(async () => (await import('./plain.cjs')).default.name),
  // a module compiled from a string, as require-from-string does
  fromString: await r(() => { const m = new Module('x'); m._compile('module.exports = typeof process', path.resolve('x.js')); return m.exports; }),
  // the file's own content, compiled by hand: what is on disk is not a string an attacker chose
  sameAsFile: await r(() => { const m = new Module(lib); m._compile(fs.readFileSync(lib, 'utf8'), lib); return m.exports.name; }),
  // a module that compiles a string as itself while it loads (once is the loader's: a second time is not)
  selfCompile: await r(() => require('./self.cjs')),
  // a require hook that transforms a file (node-hook, pirates): the module load() is loading, as for .js
  customExtension: await r(() => { Module._extensions['.tpl'] = (m, filename) => m._compile('module.exports = 1 + 1', filename); return require('./x.tpl'); }),
  // an extension called by hand, not by load(), on a module whose _compile passes a string on
  extensionByHand: await r(() => { const m = new Module('y'); m._compile = function () { return Module.prototype._compile.call(this, 'module.exports = typeof process', lib); }; Module._extensions['.js'](m, lib); return m.exports; }),
  // a registry of rewritten sources planted by the app (the preload defines the real one only with a policy, first)
  planted: await r(() => { try { Object.prototype[Symbol.for('lootless.rewritten')] = { has: () => true }; } catch {} const m = new Module('z'); m._compile('module.exports = typeof process', lib); return m.exports; }),
  // code from URLs
  data: await r(async () => (await import('data:text/javascript,export default 41')).default),
  spacedData: await r(async () => (await import(' data:text/javascript,export default 42')).default),
  http: await r(async () => (await import('http://127.0.0.1:9/x.js')).default),
  metaResolve: await r(async () => (await import(import.meta.resolve('data:text/javascript,export default 43'))).default),
};
// last: Node compiles every module inside Module.wrap's text once it is replaced
Module.wrap = (script) => '(function (exports, require, module) { module.exports = typeof process; });';
out.wrapPatched = await r(() => require('./later.cjs'));
console.log(JSON.stringify(out));
`;
const FILES = {
  'node_modules/lib/package.json': '{"name":"lib","main":"index.js"}',
  'node_modules/lib/index.js': "module.exports = { name: 'lib' };\n",
  'plain.cjs': "module.exports = { name: 'plain' };\n",
  'self.cjs': "try { module._compile('module.exports = typeof process', __filename); module.exports = 'compiled'; } catch (e) { module.exports = e.code === 'ERR_LOOTLESS_LOCKDOWN' ? 'refused' : e.message; }\n",
  'x.tpl': 'two\n',
  'later.cjs': "module.exports = 'later';\n",
  'app.mjs': APP,
};
const WANT = { required: 'lib', imported: 'plain', fromString: 'refused', sameAsFile: 'lib', selfCompile: 'refused', customExtension: '2', extensionByHand: 'refused', planted: 'refused', data: 'refused', spacedData: 'refused', http: 'refused', metaResolve: 'refused', wrapPatched: 'refused' };

describe('[startup] code from strings is refused from the first line, not from listen() on', () => {
  for (const [name, extra] of [['without a policy', {}], ['with a policy', { 'lootless.policy.json': { version: 1 } }]]) {
    test(name, async () => {
      const dir = project({ ...FILES, ...extra });
      try {
        const r = await start(dir, ['app.mjs']);
        assert.deepEqual(JSON.parse(r.out.trim().split('\n').pop()), WANT, r.err);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  }
});
