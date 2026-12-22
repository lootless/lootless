// lootless-doctor (src/doctor.js): what it finds in a project, a Node, and a sandbox host, before the app starts.
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { examine, probeSandboxHost } from '../src/doctor.js';
import { REVIEWED_NODE } from '../src/node-version.js';
import { hashCanonical, lockText, sourceText, SOURCES_DIR } from '../src/codegen-lock.js';
import { startSandboxHost } from '../src/isolation/remote.js';

const DOCTOR = fileURLToPath(new URL('../bin/lootless-doctor.js', import.meta.url));
const NOW = Date.parse('2026-12-23');
const R = 'a reason for the test';
const ENV = { NODE_OPTIONS: '' };
const QUIET = { env: ENV, version: '24.24.0', platform: 'linux', now: NOW, host: { getuid: () => 1000 } };

function project(files = {}) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-doctor-')));
  for (const [name, content] of Object.entries({ 'package.json': '{"type":"module"}', 'package-lock.json': '{}', 'app.js': "throw new Error('the app ran');", ...files })) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), typeof content === 'string' ? content : JSON.stringify(content));
  }
  return dir;
}
async function inProject(files, fn) {
  const dir = project(files);
  try {
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 10 });
  }
}
const policy = (rest = {}) => ({ version: 1, ...rest });
const pkg = (name) => ({ [`node_modules/${name}/package.json`]: { name } });
const run = (files, options = {}) => inProject(files, async (dir) => (await examine({ target: dir, ...QUIET, ...options })).findings);
const at = (findings, check, level) => findings.filter((f) => f.check === check && (!level || f.level === level)).map((f) => f.message);
function cli(args, cwd) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [DOCTOR, ...args], { cwd, env: { ...process.env, NODE_OPTIONS: '' }, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (code) => resolve({ code, out, err }));
  });
}
// a lock of one recorded source, and its text
const recorded = (name, body = 'return 1') => {
  const hash = hashCanonical('Function', [body]);
  return { hash, files: { 'lootless.codegen.lock': lockText(new Map([[hash, name]])), [`${SOURCES_DIR}/${hash}.txt`]: sourceText(hash, name, 'Function', [body]) } };
};

describe('[doctor] the project', { concurrency: true }, () => {
  test('no policy is a choice, not a failure; a valid one is said to be', async () => {
    const none = await run({});
    assert.equal(at(none, 'policy', 'info').length, 1);
    assert.deepEqual(none.filter((f) => f.level === 'fail' || f.level === 'warn'), []);
    const valid = await run({ 'lootless.policy.json': policy({ gate: { mode: 'enforce' }, allow: { egress: [] } }) });
    assert.match(at(valid, 'policy', 'ok')[0], /is valid/);
    assert.deepEqual(valid.filter((f) => f.level === 'fail' || f.level === 'warn'), []);
  });

  test('what lootless-start refuses fails: an invalid policy, one below the project root', async () => {
    const invalid = await run({ 'lootless.policy.json': policy({ allow: { wrote: [], childProcess: {} } }) });
    assert.match(at(invalid, 'policy', 'fail')[0], /did you mean "write"[\s\S]*childProcess/);
    assert.match(at(invalid, 'lock', 'info')[0], /fix the policy first/);
    await inProject({ 'server/lootless.policy.json': policy(), 'server/app.js': '' }, async (dir) => {
      const { findings } = await examine({ target: path.join(dir, 'server', 'app.js'), ...QUIET });
      assert.match(at(findings, 'policy', 'fail')[0], /would be ignored/);
    });
    // the entry matters: a folder it is in may not be writable
    await inProject({ 'data/app.js': '', 'lootless.policy.json': policy({ allow: { write: [{ path: './data', reason: R }] } }) }, async (dir) => {
      const { findings } = await examine({ target: path.join(dir, 'data', 'app.js'), ...QUIET });
      assert.match(at(findings, 'policy', 'fail')[0], /holds the app's code/);
    });
  });

  test('an entry for a package that is not installed is a hole waiting for it', async () => {
    const allow = { addons: [{ package: 'bcrypt', reason: R }, { package: '@scope/gone', reason: R }], vm: [{ package: 'jsdom', reason: R }] };
    const warned = at(await run({ ...pkg('bcrypt'), 'lootless.policy.json': policy({ allow }) }), 'policy', 'warn');
    assert.equal(warned.length, 1);
    assert.match(warned[0], /allow\.addons names @scope\/gone, allow\.vm names jsdom/);
    assert.doesNotMatch(warned[0], /bcrypt/);
  });

  test('the lock: missing, malformed, of version 1, without the package, for one that is gone', async () => {
    const files = (more) => ({ ...pkg('ejs'), 'lootless.policy.json': policy({ allow: { codeGeneration: [{ package: 'ejs', reason: R }] } }), ...more });
    assert.match(at(await run(files({})), 'lock', 'fail')[0], /no lootless\.codegen\.lock: ejs .*refused every source[\s\S]*--codegen record/);
    assert.match(at(await run(files({ 'lootless.codegen.lock': '{' })), 'lock', 'fail')[0], /not valid JSON/);
    assert.match(at(await run(files({ 'lootless.codegen.lock': { version: 1, sources: {} } })), 'lock', 'fail')[0], /version 1/);
    const good = await run(files(recorded('ejs').files));
    assert.deepEqual([at(good, 'lock', 'ok').length, at(good, 'lock').length], [1, 1]);
    const other = at(await run(files(recorded('pug').files)), 'lock', 'warn');
    assert.match(other[0], /no source of ejs/);
    assert.match(other[1], /sources of pug, not installed/);
  });

  test('the texts of the lock: missing, rewritten, left over', async () => {
    const { hash, files } = recorded('ejs');
    const base = { ...pkg('ejs'), 'lootless.policy.json': policy({ allow: { codeGeneration: [{ package: 'ejs', reason: R }] } }), 'lootless.codegen.lock': files['lootless.codegen.lock'] };
    assert.match(at(await run(base), 'lock', 'info')[0], /1 source of .* has no file/);
    // a harmless text under the hash of other code
    const text = files[`${SOURCES_DIR}/${hash}.txt`].replace('return 1', 'return 2');
    assert.match(at(await run({ ...base, [`${SOURCES_DIR}/${hash}.txt`]: text }), 'lock', 'warn')[0], /not the source of the hash/);
    assert.match(at(await run({ ...base, ...files, [`${SOURCES_DIR}/${'0'.repeat(64)}.txt`]: 'x' }), 'lock', 'info')[0], /for no hash/);
  });
});

describe('[doctor] Node and the machine', { concurrency: true }, () => {
  test('known vulnerabilities warn, and fail where the policy has lootless-start refuse them', async () => {
    const old = { version: '26.15.0' };
    assert.match(at(await run({}, old), 'node', 'warn')[0], /CVE-2026-143945[\s\S]*use Node 26\.15\.1/);
    assert.equal(at(await run({ 'lootless.policy.json': policy({ nodeAdvisories: { mode: 'enforce' } }) }, old), 'node', 'fail').length, 1);
    assert.match(at(await run({ 'lootless.policy.json': policy({ nodeAdvisories: { mode: 'off', reason: R } }) }, old), 'node', 'info')[0], /not looked at/);
    // an exception this Node no longer needs
    const except = policy({ nodeAdvisories: { except: [{ cve: 'CVE-2026-143945', reason: R }] } });
    assert.deepEqual(at(await run({ 'lootless.policy.json': except }, old), 'node', 'info'), []);
    assert.match(at(await run({ 'lootless.policy.json': except }, { version: '26.15.1' }), 'node', 'info')[0], /can go/);
  });

  test('a Node that Lootless does not run on fails; a line nobody reviewed warns', async () => {
    for (const version of ['20.19.0', '22.18.0', '23.5.0']) assert.match(at(await run({}, { version }), 'node', 'fail')[0], /not one Lootless runs on/, version);
    assert.match(at(await run({}, { version: '28.0.0' }), 'node', 'warn')[0], /not reviewed/);
  });

  test('the reviewed lines are those with a reviewed API surface, on Linux and Windows', () => {
    for (const folder of ['cell-surface', 'lockdown-surface']) {
      const files = readdirSync(new URL(`./fixtures/${folder}/`, import.meta.url)).sort();
      assert.deepEqual(files, REVIEWED_NODE.flatMap((v) => [`node-v${v}-linux.json`, `node-v${v}-win32.json`]), folder);
    }
  });

  test('root, and options in NODE_OPTIONS', async () => {
    assert.match(at(await run({}, { host: { getuid: () => 0 } }), 'root', 'warn')[0], /running as root/);
    const f = await run({}, { env: { NODE_OPTIONS: '--inspect=0.0.0.0:9229 --allow-fs-write=*' } });
    assert.equal(at(f, 'inspector', 'warn').length, 1);
    assert.match(at(f, 'node_options', 'info')[0], /ignores them/);
  });
});

describe('[doctor] connections, only when asked', () => {
  // each in a process of its own: --connect installs the egress guard
  test('--connect tries what names a host and a port, through the policy\'s guard', async () => {
    let connections = 0;
    const server = net.createServer((s) => {
      connections++;
      s.on('error', () => {});
      s.end();
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const gone = net.createServer();
    await new Promise((r) => gone.listen(0, '127.0.0.1', r));
    const { port } = server.address();
    const closed = gone.address().port;
    await new Promise((r) => gone.close(r));
    try {
      const egress = [`127.0.0.1:${port}`, `127.0.0.1:${closed}`, '*.example.com:443', '10.0.0.0/8', 'example.com'].map((to) => ({ to, reason: R }));
      await inProject({ 'lootless.policy.json': policy({ allow: { egress } }) }, async (dir) => {
        const without = JSON.parse((await cli(['--json'], dir)).out).findings;
        assert.match(at(without, 'egress', 'info')[0], /5 destinations, not tried/);
        assert.equal(connections, 0);
        const { code, out } = await cli(['--json', '--connect'], dir);
        const f = JSON.parse(out).findings;
        assert.equal(connections, 1);
        assert.match(at(f, 'egress', 'ok')[0], /1 destination of allow\.egress reached/);
        assert.match(at(f, 'egress', 'warn')[0], new RegExp(`127\\.0\\.0\\.1:${closed} could not be reached from here: ECONNREFUSED`));
        assert.match(at(f, 'egress', 'info')[0], /not tried.*\*\.example\.com:443, 10\.0\.0\.0\/8, example\.com/);
        assert.equal(code, 0, 'a warning');
        assert.equal((await cli(['--strict', '--connect'], dir)).code, 1);
      });
    } finally {
      server.close();
    }
  });

  test('--sandbox-host: a host, something else, and nothing', async () => {
    const socketAt = (dir, name) => (process.platform === 'win32' ? `\\\\.\\pipe\\lootless-doctor-${process.pid}-${name}` : path.join(dir, name));
    await inProject({ 'handlers/h.js': 'export const x = 1;' }, async (dir) => {
      const host = await startSandboxHost({ socketPath: socketAt(dir, 'host'), appDir: path.join(dir, 'handlers'), launcher: false, logger: { info() {}, warn() {} } });
      const silent = net.createServer((s) => s.on('error', () => {}).resume());
      const other = net.createServer((s) => s.on('error', () => {}).end('HTTP/1.1 400 Bad Request\r\n\r\n'));
      await Promise.all([[silent, 'silent'], [other, 'other']].map(([s, name]) => new Promise((r) => s.listen(socketAt(dir, name), r))));
      try {
        assert.equal(await probeSandboxHost(socketAt(dir, 'host')), null);
        assert.match(await probeSandboxHost(socketAt(dir, 'silent'), 300), /did not answer/);
        assert.match(await probeSandboxHost(socketAt(dir, 'other')), /not as a sandbox host|without the answer/);
        assert.match(await probeSandboxHost(socketAt(dir, 'none')), /no socket at that path/);
        const { code, out } = await cli(['--sandbox-host', socketAt(dir, 'none')], dir);
        assert.equal(code, 1);
        assert.match(out, /fail {2}sandbox_host: no sandbox host/);
      } finally {
        for (const s of [host, silent, other]) s.close();
      }
    });
  });
});

describe('[doctor] the command', () => {
  test('runs no code of the app and writes nothing; names are shown escaped; wrong options exit 2', async () => {
    await inProject({ 'lootless.policy.json': policy({ allow: { 'x\u001b[2J': 1 } }) }, async (dir) => {
      const before = readdirSync(dir).sort();
      const { code, out, err } = await cli(['app.js'], dir);
      assert.equal(code, 1);
      assert.equal(err, '');
      assert.doesNotMatch(out, /the app ran|\u001b/);
      assert.match(out, /unknown key "x\\u\{1b\}/);
      assert.match(out, /\n {8}see: https/);
      assert.deepEqual(readdirSync(dir).sort(), before);
      for (const args of [['--nope'], ['--sandbox-host'], ['nowhere.js'], ['.', '.']]) assert.equal((await cli(args, dir)).code, 2, args.join(' '));
      assert.ok(existsSync(path.join(dir, 'app.js')));
    });
  });
});
