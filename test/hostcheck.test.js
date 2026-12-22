// Host checks (src/hostcheck.js): settings that turn a bug in Node itself into a full compromise are reported when a
// production app starts listening.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { hostChecks } from '../src/index.js';
import { start } from './helpers.js';

// the version of the Node that runs the tests has its own (test/node-version.test.js)
const advisories = { mode: 'off' };
const checks = (opts) => hostChecks({ advisories, ...opts }).map((f) => f.check).sort();

test('root, an enabled inspector, and no permission model are reported', () => {
  const quiet = { entry: null, inspector: false, platform: 'linux' };
  assert.deepEqual(checks({ ...quiet, getuid: () => 0, execArgv: ['--inspect=0.0.0.0:9229'], nodeOptions: '', permission: undefined }), ['inspector', 'permission_model', 'root']);
  assert.deepEqual(checks({ ...quiet, getuid: () => 1000, execArgv: [], nodeOptions: '--inspect-brk', permission: {} }), ['inspector']);
  assert.deepEqual(checks({ ...quiet, getuid: () => 1000, execArgv: [], nodeOptions: '"--inspect=0.0.0.0:9229"', permission: {} }), ['inspector'], 'quoted NODE_OPTIONS');
  assert.deepEqual(checks({ ...quiet, getuid: () => 1000, execArgv: [], nodeOptions: '', permission: {}, inspector: true }), ['inspector'], 'started at run time');
  assert.deepEqual(checks({ ...quiet, getuid: () => 1000, execArgv: ['--inspect-port=0'], nodeOptions: '', permission: {} }), ['sigusr1'], '--inspect-port alone does not enable it');
  assert.deepEqual(checks({ ...quiet, getuid: () => 1000, execArgv: ['--disable-sigusr1'], nodeOptions: '', permission: {} }), []);
});

test('code the app can write is reported: the entry package and its node_modules', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'lootless-host-'));
  try {
    writeFileSync(path.join(dir, 'package.json'), '{}');
    writeFileSync(path.join(dir, 'server.js'), '');
    const found = hostChecks({ entry: path.join(dir, 'server.js'), getuid: null, execArgv: ['--disable-sigusr1'], nodeOptions: '', permission: {}, inspector: false, advisories });
    assert.deepEqual(found.map((f) => f.check), ['writable_code']);
    assert.match(found[0].message, new RegExp(dir.replace(/[\\]/g, '\\\\')));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a workspace: the hoisted node_modules at the root and a writable entry file are code too', async () => {
  const { mkdirSync, chmodSync } = await import('node:fs');
  const ws = mkdtempSync(path.join(tmpdir(), 'lootless-ws-'));
  try {
    writeFileSync(path.join(ws, 'package.json'), '{}');
    writeFileSync(path.join(ws, 'package-lock.json'), '{}');
    mkdirSync(path.join(ws, 'node_modules'));
    mkdirSync(path.join(ws, 'packages', 'app', 'dist'), { recursive: true });
    writeFileSync(path.join(ws, 'packages', 'app', 'dist', 'package.json'), '{"type":"module"}');
    writeFileSync(path.join(ws, 'packages', 'app', 'dist', 'server.js'), '');
    const found = hostChecks({ entry: path.join(ws, 'packages', 'app', 'dist', 'server.js'), getuid: null, execArgv: ['--disable-sigusr1'], nodeOptions: '', permission: {}, inspector: false, advisories });
    assert.equal(found.length, 1);
    for (const p of [ws, path.join(ws, 'node_modules'), path.join(ws, 'packages', 'app', 'dist', 'server.js')]) assert.ok(found[0].message.includes(p), p);
    void chmodSync;
  } finally {
    rmSync(ws, { recursive: true, force: true });
  }
});

test('under lootless-start the code is read-only and the permission model is on', async () => {
  const startBin = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
  const probe = fileURLToPath(new URL('./fixtures/host-probe.js', import.meta.url));
  const run = (args) => new Promise((resolve) => {
    const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    child.stdout.on('data', (c) => { out += c; });
    child.on('exit', () => resolve(JSON.parse(out)));
  });
  const direct = await run([probe]);
  assert.ok(direct.includes('writable_code') && direct.includes('permission_model'), JSON.stringify(direct));
  const started = await run([startBin, probe]);
  assert.ok(!started.includes('writable_code') && !started.includes('permission_model'), JSON.stringify(started));
});

test('a production app reports them once per process when it listens; the option is validated', async () => {
  const lines = [];
  const logger = { info: (l) => lines.push(String(l)), warn: (l) => lines.push(String(l)), error() {} };
  const t = await start(() => {}, { logger, egress: false, lockdown: false, secrets: false });
  await t.close();
  const first = lines.filter((l) => l.startsWith('[lootless] host:'));
  assert.ok(first.length >= 1, lines.join('\n'));
  const again = await start(() => {}, { logger, egress: false, lockdown: false, secrets: false });
  await again.close();
  assert.equal(lines.filter((l) => l.startsWith('[lootless] host:')).length, first.length, 'once per process');
  await assert.rejects(start(() => {}, { hostChecks: 'yes' }), /hostChecks must be a boolean/);
});
