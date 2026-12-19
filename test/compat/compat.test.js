// Compatibility matrix: common libraries under each protection layer, compared with compat.expected.json. A change
// either way (a library newly refused, or newly working) fails until the expected file and the README table agree.
//   npm ci && npm test      (in test/compat; CI runs it on Linux)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { copyFileSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { createShield } from '../../src/shield.js';

const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const expected = JSON.parse(readFileSync(here('./compat.expected.json'), 'utf8'));
const START = here('../../bin/lootless-start.js');

const clearPolicy = () => {
  rmSync(here('./lootless.policy.json'), { force: true });
  rmSync(here('./lootless.codegen.lock'), { force: true });
};
/** policy.compat.json as the project's policy; with record, a lock holding what the probe generates. */
async function withPolicy(record) {
  clearPolicy();
  copyFileSync(here('./policy.compat.json'), here('./lootless.policy.json'));
  if (record) await run([START, '--codegen', 'record', 'probe.mjs', 'default']);
}

function run(args, env = process.env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { cwd: here('.'), stdio: ['ignore', 'pipe', 'pipe'], env });
    let out = '';
    let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (code) => {
      try {
        resolve(JSON.parse(out.trim().split('\n').pop()));
      } catch {
        reject(new Error(`exit ${code}: ${err.slice(-2000)}`));
      }
    });
  });
}

for (const [layer, args] of Object.entries({
  none: ['probe.mjs', 'none'],
  default: ['probe.mjs', 'default'],
  strict: ['probe.mjs', 'strict'],
  start: [START, '--allow-addons', 'probe.mjs', 'default'],
  policy: [START, 'probe.mjs', 'default'],
})) {
  const name = { start: 'lootless-start with the default lockdown', policy: 'lootless-start with a policy naming the packages that generate code' }[layer] ?? `lockdown: ${layer}`;
  test(`libraries under ${name} match the expected matrix`, { timeout: 120_000 }, async () => {
    // policy.compat.json becomes this project's policy for this run only (the other layers run without one), and
    // what the probe generates is recorded first, as an app's tests would record it, then enforced
    if (layer === 'policy') await withPolicy(true);
    try {
      assert.deepEqual(await run(args), expected[layer]);
    } finally {
      clearPolicy();
    }
  });
}

test('with a policy, only lodash _.template still needs code generation everywhere (it takes Function from globalThis)', () => {
  assert.deepEqual(Object.entries(expected.policy).filter(([, v]) => v !== 'ok'), [['lodash: template', 'refused']]);
});

test('a template injection in an allowed engine (ejs) is a source never recorded: refused before it becomes code', { timeout: 120_000 }, async () => {
  await withPolicy(true);
  try {
    const out = await run([START, 'ssti.mjs']);
    assert.deepEqual(Object.entries(out).filter(([, v]) => v !== 'refused'), []);
  } finally {
    clearPolicy();
  }
});

test('injected code that reaches the realm (--codegen report) still finds neither process, nor the module loader, nor the main Function', { timeout: 60_000 }, async () => {
  await withPolicy(false);
  try {
    assert.deepEqual(await run([START, '--codegen', 'report', 'ssti.mjs']), {
      globalProcess: 'undefined',
      requireInRealm: 'undefined',
      viaThis: 'refused',
      viaEscape: 'refused',
      viaInclude: 'refused',
      realmFunction: 'undefined',
      importProcess: 'refused',
      importVm: 'refused',
      stackTrace: 'no receivers',
    });
  } finally {
    clearPolicy();
  }
});

test('the default lockdown conflicts with none of the libraries', () => {
  assert.ok(Object.values(expected.default).every((v) => v === 'ok'), JSON.stringify(expected.default));
});

test('Shield (strict lockdown in its process) in front of an Express app in the same process', { timeout: 30_000 }, async () => {
  const upstream = express();
  upstream.use(express.json());
  upstream.post('/echo', (req, res) => res.json({ got: req.body }));
  const up = upstream.listen(0, '127.0.0.1');
  await new Promise((r) => up.once('listening', r));
  const shield = createShield({ upstream: `http://127.0.0.1:${up.address().port}`, env: 'production', allowedHosts: ['app.test'], onEvent() {} });
  const front = await shield.listen(0);
  try {
    const body = JSON.stringify({ a: 1 });
    const res = await new Promise((resolve, reject) => {
      const req = http.request({ port: front.address().port, path: '/echo', method: 'POST', headers: { host: 'app.test', 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), origin: 'http://app.test', 'sec-fetch-site': 'same-origin' } }, (r) => {
        let t = '';
        r.on('data', (c) => (t += c));
        r.on('end', () => resolve({ status: r.statusCode, body: t }));
      });
      req.on('error', reject);
      req.end(body);
    });
    assert.equal(res.status, 200, res.body);
    assert.deepEqual(JSON.parse(res.body), { got: { a: 1 } });
  } finally {
    front.close();
    up.close();
  }
});

test("TypeScript: tsx works under lockdown; under lootless-start, Node's own type stripping does", { timeout: 60_000 }, async () => {
  const want = { body: { greeting: 'hello from typescript' }, later: 42 };
  assert.deepEqual(await run(['--import', 'tsx', 'ts-app.ts']), want);
  assert.deepEqual(await run([START, 'ts-app.ts']), want);
});
