// Lootless is written as ES modules, and CommonJS apps load it with require() (Node's require of ES modules, which
// needs no top-level await in any of them): every entry point, and an app built that way.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const entries = Object.keys(JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).exports)
  .filter((k) => !k.includes('*') && !k.endsWith('.json'))
  .map((k) => (k === '.' ? 'lootless' : `lootless/${k.slice(2)}`));

const cjs = (code) => execFileSync(process.execPath, ['--input-type=commonjs', '-e', code], { cwd: root, encoding: 'utf8', timeout: 30_000, env: { ...process.env, NODE_OPTIONS: '' } });

test('every entry point loads with require() from CommonJS, with the same exports as import', async () => {
  for (const name of entries) {
    const viaImport = Object.keys(await import(name)).sort();
    const viaRequire = JSON.parse(cjs(`process.stdout.write(JSON.stringify(Object.keys(require(${JSON.stringify(name)})).filter((k) => k !== '__esModule' && k !== 'module.exports').sort()))`));
    assert.deepEqual(viaRequire, viaImport, name);
  }
});

test('a CommonJS app serves a request through createApp', () => {
  const out = cjs(`
    const { createApp } = require('lootless');
    const app = createApp({ env: 'development' });
    app.get('/hi', { public: true }, (ctx) => ({ hi: 'there' }));
    app.listen(0).then(async (server) => {
      const res = await fetch('http://127.0.0.1:' + server.address().port + '/hi');
      process.stdout.write(res.status + ' ' + (await res.text()));
      server.closeAllConnections();
      server.close();
    });`);
  assert.equal(out, '200 {"hi":"there"}');
});
