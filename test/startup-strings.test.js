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
  // an extension of the app's that compiles what it transformed
  customExtension: await r(() => { Module._extensions['.tpl'] = (m, filename) => m._compile('module.exports = 1 + 1', filename); return require('./x.tpl'); }),
  // code from URLs
  data: await r(async () => (await import('data:text/javascript,export default 41')).default),
  spacedData: await r(async () => (await import(' data:text/javascript,export default 42')).default),
  http: await r(async () => (await import('http://127.0.0.1:9/x.js')).default),
};
console.log(JSON.stringify(out));
`;
const FILES = {
  'node_modules/lib/package.json': '{"name":"lib","main":"index.js"}',
  'node_modules/lib/index.js': "module.exports = { name: 'lib' };\n",
  'plain.cjs': "module.exports = { name: 'plain' };\n",
  'self.cjs': "try { module._compile('module.exports = typeof process', __filename); module.exports = 'compiled'; } catch (e) { module.exports = e.code === 'ERR_LOOTLESS_LOCKDOWN' ? 'refused' : e.message; }\n",
  'x.tpl': 'two\n',
  'app.mjs': APP,
};
const WANT = { required: 'lib', imported: 'plain', fromString: 'refused', sameAsFile: 'lib', selfCompile: 'refused', customExtension: 'refused', data: 'refused', spacedData: 'refused', http: 'refused' };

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
