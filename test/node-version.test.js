// The running Node against the known vulnerabilities of its line (src/node-version.js), in lootless-start, the host
// checks, and the policy.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { hostChecks } from '../src/index.js';
import { checkNode, nodeMessages } from '../src/node-version.js';
import { loadPolicy } from '../src/policy.js';
import { policyChanges } from '../src/policy-diff.js';

const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
const NOW = Date.parse('2026-12-22');
const cves = (version, options = {}) => checkNode({ version, platform: 'linux', now: NOW, ...options }).known.map((v) => v.cve);

function project(policy) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-node-')));
  writeFileSync(path.join(dir, 'package.json'), '{"type":"module"}');
  writeFileSync(path.join(dir, 'package-lock.json'), '{}');
  writeFileSync(path.join(dir, 'app.js'), "console.log('app runs');");
  // the launcher (not the app) reads another version than this Node's
  writeFileSync(path.join(dir, 'as.mjs'), "Object.defineProperty(process, 'versions', { value: { ...process.versions, node: process.env.AS_NODE } });");
  if (policy) writeFileSync(path.join(dir, 'lootless.policy.json'), JSON.stringify({ version: 1, ...policy }));
  return dir;
}
function start(as, policy) {
  const dir = project(policy);
  try {
    const r = spawnSync(process.execPath, ['--import', './as.mjs', START, 'app.js'], { cwd: dir, encoding: 'utf8', env: { ...process.env, AS_NODE: as, NODE_OPTIONS: '' }, timeout: 60_000 });
    return { status: r.status, ran: r.stdout.includes('app runs'), err: r.stderr };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('a version is measured against the fixes of its own line', () => {
  // JSON.parse, Node 26 only: fixed in 26.15.1, in a release not marked as a security release
  assert.deepEqual(cves('26.15.0'), ['CVE-2026-143945']);
  assert.deepEqual(cves('26.15.1'), []);
  assert.deepEqual(cves('26.15.1-rc.1'), ['CVE-2026-143945'], 'a pre-release comes before its release');
  assert.ok(!cves('24.0.0').includes('CVE-2026-143945'));
  // compared as numbers: 24.4.0 is older than 24.13.0
  assert.ok(cves('24.4.0').includes('CVE-2025-55130'));
  assert.equal(checkNode({ version: '22.19.0', now: NOW }).use, '22.24.0');
  // only on Windows
  assert.ok(!cves('24.4.0').includes('CVE-2025-27210'));
  assert.ok(cves('24.4.0', { platform: 'win32' }).includes('CVE-2025-27210'));
  assert.deepEqual(cves('26.15.0', { except: ['CVE-2026-143945'] }), []);
  // a line the list does not know, and text that is no version
  assert.deepEqual(checkNode({ version: '99.1.0' }), { known: [], use: null, ended: null });
  assert.deepEqual(checkNode({ version: 'nightly' }), { known: [], use: null, ended: null });
});

test('a line out of support is said from the day after its last', () => {
  assert.equal(checkNode({ version: '25.9.0', now: Date.parse('2026-06-01T23:00:00Z') }).ended, null);
  assert.equal(checkNode({ version: '25.9.0', now: Date.parse('2026-06-02') }).ended, '2026-06-01');
  assert.match(nodeMessages({ version: '25.9.0', now: NOW }).ended, /Node 25 is out of support since 2026-06-01[^]*use a supported line \(22, 24, 26\)/);
});

test('the list is well formed', () => {
  const { reviewed, lines, vulnerabilities } = JSON.parse(readFileSync(new URL('../src/node-advisories.json', import.meta.url), 'utf8'));
  assert.match(reviewed, /^\d{4}-\d\d-\d\d$/);
  assert.ok(vulnerabilities.length > 50);
  assert.equal(new Set(vulnerabilities.map((v) => v.cve)).size, vulnerabilities.length);
  for (const v of vulnerabilities) {
    assert.match(v.cve, /^CVE-\d{4}-\d{4,}$/);
    assert.ok(['critical', 'high', 'medium', 'low'].includes(v.severity), v.cve);
    assert.match(v.title, /^[\x20-\x7e]{5,140}$/, v.cve); // printed in terminals
    assert.ok(Object.keys(v.fixed).length, v.cve);
    for (const [line, fixed] of Object.entries(v.fixed)) assert.ok(lines[line] && fixed.startsWith(`${line}.`), v.cve);
  }
});

test('lootless-start reports a vulnerable Node and starts the app', () => {
  const r = start('26.15.0');
  assert.ok(r.ran, r.err);
  assert.match(r.err, /\[lootless-start\] Node 26\.15\.0 has 1 known vulnerability[^]*CVE-2026-143945 \(critical\)[^]*use Node 26\.15\.1 or later/);
  const fixed = start('26.15.1');
  assert.ok(fixed.ran, fixed.err);
  assert.doesNotMatch(fixed.err, /known vulnerabilit/);
});

test('nodeAdvisories in the policy: enforce refuses, exceptions and off pass', () => {
  const refused = start('26.15.0', { nodeAdvisories: { mode: 'enforce' } });
  assert.equal(refused.status, 2);
  assert.ok(!refused.ran);
  assert.match(refused.err, /CVE-2026-143945[^]*nodeAdvisories\.except/);
  const fixed = start('26.15.1', { nodeAdvisories: { mode: 'enforce' } });
  assert.ok(fixed.ran, fixed.err);
  const excepted = start('26.15.0', { nodeAdvisories: { mode: 'enforce', except: [{ cve: 'CVE-2026-143945', reason: 'our build carries the V8 fix' }] } });
  assert.ok(excepted.ran, excepted.err);
  const off = start('26.15.0', { nodeAdvisories: { mode: 'off', reason: 'checked by our image scanner' } });
  assert.ok(off.ran, off.err);
  assert.doesNotMatch(off.err, /known vulnerabilit/);
});

test('nodeAdvisories: what the policy file may say', () => {
  const problems = (nodeAdvisories) => {
    const dir = project({ nodeAdvisories });
    try {
      loadPolicy(path.join(dir, 'lootless.policy.json'));
      return '';
    } catch (e) {
      return e.message;
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  assert.equal(problems({ mode: 'enforce' }), '');
  assert.match(problems({ mode: 'refuse' }), /nodeAdvisories\.mode: must be "report", "enforce", "off"/);
  assert.match(problems({ mode: 'off' }), /nodeAdvisories: needs a "reason"/);
  assert.match(problems({ except: [{ cve: 'CVE-1', reason: 'long enough a reason' }] }), /nodeAdvisories\.except\[0\]: needs a "cve"/);
  assert.match(problems({ except: [{ cve: 'CVE-2026-143945' }] }), /needs a "reason"/);
  assert.match(problems({ exept: [] }), /unknown key "exept"/);
});

test('lootless-check --since: less than before is a widening', () => {
  const p = (nodeAdvisories) => ({ version: 1, nodeAdvisories });
  assert.deepEqual(policyChanges(p({ mode: 'enforce' }), p(undefined)).widened.map((w) => w.section), ['nodeAdvisories.mode']);
  assert.deepEqual(policyChanges(p(undefined), p({ mode: 'enforce' })).narrowed.map((w) => w.section), ['nodeAdvisories.mode']);
  const except = [{ cve: 'CVE-2026-143945', reason: 'our build carries the V8 fix' }];
  assert.deepEqual(policyChanges(p({ mode: 'enforce' }), p({ mode: 'enforce', except })).widened.map((w) => w.says), ['a Node with CVE-2026-143945 is accepted']);
});

test('host checks report the version of a production app', () => {
  const quiet = { entry: null, inspector: false, platform: 'win32', getuid: null, execArgv: [], nodeOptions: '', permission: {} };
  assert.deepEqual(hostChecks({ ...quiet, version: '26.15.0' }).map((f) => [f.check, f.level]), [['node_version', 'warn']]);
  assert.deepEqual(hostChecks({ ...quiet, version: '26.15.1' }), []);
  assert.deepEqual(hostChecks({ ...quiet, version: '26.15.0', advisories: { mode: 'report', except: ['CVE-2026-143945'] } }), []);
  assert.deepEqual(hostChecks({ ...quiet, version: '26.15.0', advisories: { mode: 'off' } }), []);
});
