// Regressions from an internal edge-case review (2026-12-19): boundary values, lifecycles, and error paths that
// crashed, hung, looped, or silently turned a protection off.
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { s, validate } from '../src/index.js';
import { RateLimiter, normalizeIp } from '../src/ratelimit.js';
import { createIsolation } from '../src/isolation/index.js';
import { createVault, generateVaultKey, memoryKeyStore } from '../src/vault.js';
import { parseMultipart } from '../src/multipart.js';
import { start } from './helpers.js';

const fs = createRequire(import.meta.url)('fs');

function runScript(script, file) {
  return new Promise((resolve) => {
    const args = file ? [file] : ['--input-type=module', '-e', script];
    const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (code) => resolve({ code, out, err }));
  });
}
const SRC = (f) => JSON.stringify(new URL(`../src/${f}`, import.meta.url).href);

test('lockdown: process._kill cannot start the inspector either (it bypassed the process.kill check)', { skip: process.platform === 'win32' && 'no SIGUSR1 on Windows' }, async () => {
  const r = await runScript(`
    import os from 'node:os';
    import { lockdown } from ${SRC('lockdown.js')};
    lockdown({ strict: true });
    try { process._kill(process.pid, os.constants.signals.SIGUSR1); console.log('sent'); } catch (e) { console.log(e.message.includes('lockdown') ? 'refused' : e.message); }
    setTimeout(() => process.exit(0), 300);`);
  assert.equal(r.out.trim(), 'refused');
  assert.doesNotMatch(r.err, /Debugger listening/);
});

describe('isolation', () => {
  test('a handler module that fails to load: the process pool backs off (it restarted ~20 sandboxes a second)', async () => {
    const iso = createIsolation({ env: 'test' });
    const ids = new Set();
    const lines = [];
    const pool = iso.pool({ module: new URL('./fixtures/edge/broken-handlers.js', import.meta.url), size: 2, log: (l) => {
      lines.push(l);
      const m = /^\[sandbox#(\d+)\]/.exec(l);
      if (m) ids.add(m[1]);
    } });
    await new Promise((r) => setTimeout(r, 3000));
    try {
      assert.ok(ids.size <= 8, `${ids.size} sandboxes started in 3s`);
      assert.equal(lines.filter((l) => l.includes('keep failing to start')).length, 1);
      await assert.rejects(pool.run({ user: { id: 'u' }, session: 'u', handler: 'x', ops: [], request: {} }), { status: 503 });
    } finally {
      await iso.close();
    }
  });

  test('a request longer than the capability lifetime keeps a valid token for its broker calls (they expired)', { timeout: 30_000 }, async () => {
    const iso = createIsolation({ env: 'test', capability: { ttlMs: 1000 } });
    iso.broker.define('notes.count', { access: 'read', shared: true }, () => 3);
    const pool = iso.pool({ module: new URL('./fixtures/edge/slow-handlers.js', import.meta.url), size: 1, timeoutMs: 20_000, log() {} });
    try {
      await pool.warm();
      const r = await pool.run({ user: { id: 'u1' }, session: 'u1', handler: 'slow', ops: ['notes.count'], request: { body: { waitMs: 2500 } } });
      assert.deepEqual(r, { ok: 3 });
    } finally {
      await iso.close();
    }
  });
});

describe('schemas refuse settings that would turn a check off', () => {
  test('limits: NaN, min > max, negatives, a string enum, an unknown-keys typo', () => {
    assert.throws(() => s.string({ max: Number(undefined) }), /max must be/);
    assert.throws(() => s.string({ min: 5, max: 3 }), /greater than max/);
    assert.throws(() => s.array(s.string(), { max: -1 }), /max must be/);
    assert.throws(() => s.int({ max: NaN }), /max must be/);
    assert.throws(() => s.enum('admin'), /non-empty array/);
    assert.throws(() => s.object({ a: s.string() }, { unknown: 'allow' }), /unknown must be/);
    assert.throws(() => s.array(s.string()).default({ f: () => 1 }), /cannot be copied/);
    assert.doesNotThrow(() => s.number({ min: -5, max: 5 }));
  });

  test('strings: lone surrogates are invalid (they passed, then crashed cookie encoding with a 500)', () => {
    assert.throws(() => validate(s.object({ v: s.string() }), { v: 'a\ud800b' }), (e) => e.issues?.[0]?.message === 'invalid characters');
    assert.deepEqual(validate(s.object({ v: s.string() }), { v: 'a😀b' }), { v: 'a😀b' });
  });
});

describe('clients behind proxies', () => {
  test('an X-Forwarded-For value with a port is one client (each port was its own rate-limit key)', async () => {
    assert.equal(normalizeIp('1.2.3.4:5678'), '1.2.3.4');
    assert.equal(normalizeIp('[2001:db8::1]:443'), '2001:db8::1');
    assert.equal(normalizeIp('2001:db8::1'), '2001:db8::1');
    assert.equal(normalizeIp('unknown'), null);
    const t = await start((app) => app.get('/', { public: true }, (ctx) => ({ ip: ctx.ip })), { trustProxy: true, rateLimit: { max: 2, windowMs: 60_000 } });
    try {
      const statuses = [];
      for (let port = 5000; port < 5004; port++) statuses.push((await t.request('GET', '/', { headers: { 'x-forwarded-for': `1.2.3.4:${port}` } })).status);
      assert.deepEqual(statuses, [200, 200, 429, 429]);
      assert.deepEqual((await t.request('GET', '/', { headers: { 'x-forwarded-for': '5.6.7.8:1' } })).json, { ip: '5.6.7.8' });
    } finally {
      await t.close();
    }
  });

  test('rate windows use a monotonic clock (a wall clock set back an hour extended every block)', () => {
    const rl = new RateLimiter({ windowMs: 60_000, max: 1 });
    rl.hit('9.9.9.9');
    const realNow = Date.now;
    Date.now = () => realNow() - 3_600_000;
    try {
      const r = rl.hit('9.9.9.9');
      assert.equal(r.ok, false);
      assert.ok(r.retryAfter <= 60, `retryAfter ${r.retryAfter}s`);
    } finally {
      Date.now = realNow;
    }
  });
});

describe('responses and error paths', () => {
  test('static: a file that cannot be opened is a 404 (the connection was dropped)', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'lootless-edge-'));
    writeFileSync(path.join(dir, 'locked.txt'), 'secret');
    const realOpen = fs.open;
    fs.open = function (p, ...rest) {
      if (String(p).endsWith('locked.txt')) return rest.at(-1)(Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' }));
      return realOpen.call(this, p, ...rest);
    };
    const t = await start((app) => app.static('/pub', dir), { rateLimit: false });
    try {
      const r = await t.request('GET', '/pub/locked.txt');
      assert.equal(r.status, 404);
      assert.doesNotMatch(String(r.headers['cache-control']), /public/);
    } finally {
      fs.open = realOpen;
      await t.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('204 and 304 are sent without a body', async () => {
    const t = await start((app) => {
      app.get('/empty', { public: true }, (ctx) => ctx.status(204).json({ ignored: true }));
    }, { rateLimit: false });
    try {
      const r = await t.request('GET', '/empty');
      assert.equal(r.status, 204);
      assert.equal(r.text, '');
      assert.equal(r.headers['content-length'], undefined);
    } finally {
      await t.close();
    }
  });

  test('multipart: a file part named only with filename* is a file (it became a text field)', () => {
    const b = 'xx';
    const body = Buffer.from(`--${b}\r\nContent-Disposition: form-data; name="f"; filename*=UTF-8''%ED%95%9C.txt\r\n\r\nhello\r\n--${b}--\r\n`);
    const r = parseMultipart(body, b, { types: new Set(['text/plain']), maxFiles: 1, maxFileBytes: 100, maxFields: 5 });
    assert.equal(r.files.length, 1);
    assert.equal(r.files[0].clientName, '한.txt');
    assert.deepEqual({ ...r.fields }, {});
  });

  test('vault: NaN and Infinity are not record ids (rows without ids shared one AAD)', async () => {
    const vault = createVault({ env: 'test', keys: [{ id: 'k1', key: generateVaultKey() }], fields: { 'notes.body': {} }, store: memoryKeyStore() });
    const v = vault.for('alice');
    await assert.rejects(v.seal('notes.body', NaN, 'x'), /record id/);
    await assert.rejects(v.seal('notes.body', Infinity, 'x'), /record id/);
    await assert.rejects(v.seal('notes.body', 1.5, 'x'), /record id/);
    assert.equal(await v.open('notes.body', 7, await v.seal('notes.body', 7, 'ok')), 'ok');
  });

  test('egress: a reporting callback that throws does not crash the process', async () => {
    const r = await runScript(`
      import { guardEgress } from ${SRC('egress.js')};
      guardEgress({ onRefused() { throw new Error('metrics client down'); } });
      process.on('uncaughtException', (e) => { console.log('UNCAUGHT ' + e.message); process.exit(1); });
      const res = await fetch('http://169.254.169.254/').then(() => 'reached', (e) => e.cause?.code);
      console.log(res);`);
    assert.equal(r.out.trim(), 'ERR_LOOTLESS_EGRESS', r.err);
  });

  test('serveCluster: giving up does not crash the primary with an unhandled rejection', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'lootless-cl-'));
    const file = path.join(dir, 'c.mjs');
    writeFileSync(file, `import { serveCluster } from ${SRC('cluster.js')};\nserveCluster(() => { throw new Error('boom'); }, { workers: 1, maxRestartsPerMinute: 2, logger: { warn() {}, error() {} } });\n`);
    try {
      const r = await runScript(null, file);
      assert.equal(r.code, 1);
      // the logger is silent: this text on stderr can only come from an unhandled rejection
      assert.doesNotMatch(r.err, /workers crashing repeatedly/, r.err);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
