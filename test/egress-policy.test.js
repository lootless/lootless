// Egress in lootless.policy.json: allow.egress and allow.egressMetadata, each with a reason. With a policy, the
// destinations come from it alone (createApp and guardEgress refuse them in code), whether or not lootless-start runs.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { loadPolicy } from '../src/policy.js';

const SRC = new URL('../src/', import.meta.url).href;
const START = new URL('../bin/lootless-start.js', import.meta.url);

function project(policy, app) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-egress-policy-')));
  writeFileSync(path.join(dir, 'package.json'), '{"type":"module"}');
  writeFileSync(path.join(dir, 'package-lock.json'), '{}');
  if (policy) writeFileSync(path.join(dir, 'lootless.policy.json'), JSON.stringify(policy));
  if (app) writeFileSync(path.join(dir, 'app.mjs'), app);
  return dir;
}

/** Runs node app.mjs (or lootless-start app.mjs) in dir; the app prints one JSON line. */
function run(dir, { start = false } = {}) {
  return new Promise((resolve) => {
    const args = start ? [START.pathname.replace(/^\/([A-Za-z]:)/, '$1'), 'app.mjs'] : ['app.mjs'];
    const child = spawn(process.execPath, args, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, LOOTLESS_POLICY: '', NODE_ENV: 'production' } });
    let out = '';
    let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (code) => {
      try {
        resolve({ code, err, ...JSON.parse(out.trim().split('\n').pop()) });
      } catch {
        resolve({ code, err, out });
      }
    });
  });
}

// two local servers: the policy lets the app reach the first, not the second
const PROBE = `
import net from 'node:net';
import { guardEgress, egressStatus } from '${SRC}egress.js';
const listen = () => new Promise((r) => { const s = net.createServer((c) => c.end()).listen(0, '127.0.0.1', () => r(s)); });
const [a, b] = [await listen(), await listen()];
const reach = (port) => new Promise((r) => { const c = net.connect(port, '127.0.0.1'); c.on('connect', () => { c.destroy(); r('ok'); }); c.on('error', (e) => r(e.code + ' ' + e.message)); });
`;

describe('[egress-policy] the file', () => {
  test('allow.egress and allow.egressMetadata load with their reasons; without them, no list', () => {
    const dir = project({ version: 1, allow: { egress: [{ to: 'api.stripe.com:443', reason: 'payments' }, { to: ' 10.0.0.0/8:5432 ', reason: 'the database' }], egressMetadata: { reason: 'instance role credentials' } } });
    const bare = project({ version: 1 });
    try {
      const p = loadPolicy(path.join(dir, 'lootless.policy.json'));
      assert.deepEqual(p.egress, [{ to: 'api.stripe.com:443', reason: 'payments' }, { to: '10.0.0.0/8:5432', reason: 'the database' }]);
      assert.deepEqual(p.egressMetadata, { reason: 'instance role credentials' });
      const q = loadPolicy(path.join(bare, 'lootless.policy.json'));
      assert.deepEqual([q.egress, q.egressMetadata], [null, null]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(bare, { recursive: true, force: true });
    }
  });

  test('a destination that is not one, a missing reason, an unknown key: refused, naming the entry', () => {
    const dir = project({ version: 1, allow: { egress: [{ to: 'http://api.example.com', reason: 'a url' }, { to: '10.0.0.0/33', reason: 'a range' }, { to: 'a.test' }, { to: 'b.test', reason: 'ok', port: 443 }], egressMetadata: {} } });
    try {
      assert.throws(() => loadPolicy(path.join(dir, 'lootless.policy.json')), (e) => {
        assert.match(e.message, /allow\.egress\[0\]: "to" "http:\/\/api\.example\.com" is not a host name, IP, or CIDR range/);
        assert.match(e.message, /allow\.egress\[1\]: "to" bad prefix/);
        assert.match(e.message, /allow\.egress\[2\]: needs a "reason"/);
        assert.match(e.message, /allow\.egress\[3\]: unknown key "port"/);
        assert.match(e.message, /allow\.egressMetadata: needs a "reason"/);
        return true;
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('[egress-policy] the policy is where the destinations come from', () => {
  test('node app.js (no lootless-start): guardEgress() takes allow.egress; others refused, the fix names the policy', async () => {
    const dir = project(null, `${PROBE}
      const fs = await import('node:fs');
      fs.writeFileSync('lootless.policy.json', JSON.stringify({ version: 1, allow: { egress: [{ to: '127.0.0.1:' + a.address().port, reason: 'the first service' }] } }));
      guardEgress();
      console.log(JSON.stringify({ allowed: await reach(a.address().port), other: await reach(b.address().port), status: egressStatus(), port: a.address().port }));
      process.exit(0);
    `);
    try {
      const r = await run(dir);
      assert.equal(r.allowed, 'ok', r.err || r.out);
      assert.match(r.other, /^ERR_LOOTLESS_EGRESS .*not on egress\.allow/);
      assert.match(r.other, /fix: if the app should reach it: \{ "to": "127\.0\.0\.1:\d+", "reason": "\.\.\." \} in allow\.egress of lootless\.policy\.json/);
      assert.deepEqual(r.status.allow, [`127.0.0.1:${r.port}`]);
      assert.equal(r.status.allowMetadata, false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a policy without allow.egress: no list (only metadata refused), and code may not add one', async () => {
    const dir = project({ version: 1 }, `${PROBE}
      let refused = '';
      try { guardEgress({ allow: ['127.0.0.1:' + a.address().port, 'api.stripe.com'], allowMetadata: true }); } catch (e) { refused = e.message; }
      guardEgress();
      const metadata = await new Promise((r) => { const c = net.connect(80, '169.254.169.254'); c.on('connect', () => { c.destroy(); r('ok'); }); c.on('error', (e) => r(e.code)); });
      console.log(JSON.stringify({ refused, other: await reach(b.address().port), metadata, status: egressStatus() }));
      process.exit(0);
    `);
    try {
      const r = await run(dir);
      assert.match(r.refused, /egress: this app has .*lootless\.policy\.json, so its destinations are declared there/, r.err || r.out);
      assert.match(r.refused, /fix: in "allow" of lootless\.policy\.json: "egress": \[\{ "to": "127\.0\.0\.1:\d+", "reason": "\.\.\." \}, \{ "to": "api\.stripe\.com", "reason": "\.\.\." \}\], "egressMetadata": \{ "reason": "\.\.\." \}/);
      assert.equal(r.other, 'ok');
      assert.equal(r.metadata, 'ERR_LOOTLESS_EGRESS');
      assert.deepEqual(r.status, { allow: null, allowMetadata: false, mode: 'enforce' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('createApp with a policy: egress.allow in code is a config problem with the entries to write; the policy applies at listen()', async () => {
    const dir = project({ version: 1, allow: { egress: [], egressMetadata: { reason: 'instance role credentials' } } }, `
      import { createApp } from '${SRC}index.js';
      import { egressStatus } from '${SRC}egress.js';
      const base = { env: 'production', secret: 'x'.repeat(48), allowedHosts: ['a.test'], logger: { info() {}, warn() {} }, lockdown: false };
      let problem = '';
      try { createApp({ ...base, egress: { allow: ['db.internal:5432'] } }); } catch (e) { problem = e.name + ': ' + e.message; }
      const app = createApp(base);
      await app.listen(0);
      console.log(JSON.stringify({ problem, status: egressStatus() }));
      process.exit(0);
    `);
    try {
      const r = await run(dir);
      assert.match(r.problem, /^ConfigError: [\s\S]*egress: this app has .*lootless\.policy\.json, so its egress destinations go there/, r.err || r.out);
      assert.match(r.problem, /"egress": \[\{ "to": "db\.internal:5432", "reason": "\.\.\." \}\]/);
      // [] refuses every destination; egressMetadata opens metadata
      assert.deepEqual(r.status, { allow: [], allowMetadata: true, mode: 'enforce' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('under lootless-start: the same policy, named by LOOTLESS_POLICY', async () => {
    const dir = project({ version: 1, allow: { egress: [{ to: 'api.stripe.com:443', reason: 'payments' }] } }, `
      import { guardEgress, egressStatus } from '${SRC}egress.js';
      guardEgress();
      console.log(JSON.stringify({ status: egressStatus(), named: process.env.LOOTLESS_POLICY }));
    `);
    try {
      const r = await run(dir, { start: true });
      assert.deepEqual(r.status, { allow: ['api.stripe.com:443'], allowMetadata: false, mode: 'enforce' }, r.err || r.out);
      assert.equal(r.named, path.join(dir, 'lootless.policy.json'));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
