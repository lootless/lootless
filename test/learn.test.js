// lootless-start --learn (src/learn.js, src/learn-proposal.js): the app runs, and what it used becomes a proposed
// lootless.policy.json, each entry with a TODO reason and where it came from; nothing is applied.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { propose } from '../src/learn-proposal.js';

const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));

function project(files) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-learn-')));
  for (const [name, content] of Object.entries({ 'package.json': '{"type":"module"}', 'package-lock.json': '{}', ...files })) {
    const p = path.join(dir, name);
    if (content === null) {
      mkdirSync(p, { recursive: true });
      continue;
    }
    mkdirSync(path.dirname(p), { recursive: true });
    writeFileSync(p, typeof content === 'string' ? content : JSON.stringify(content));
  }
  return dir;
}
const learn = (dir, env = {}) => spawnSync(process.execPath, [START, '--learn', 'app.mjs'], { cwd: dir, encoding: 'utf8', env: { ...process.env, NODE_ENV: 'development', LOOTLESS_POLICY: '', ...env }, timeout: 60_000 });

describe('[learn] lootless-start --learn', () => {
  test('Node 26: node:sqlite under its new name is a use of it; node:ffi is said to have no entry', { skip: !process.allowedNodeEnvironmentFlags.has('--experimental-ffi') && 'no node:ffi in this Node' }, () => {
    const dir = project({ 'app.mjs': "import { Database } from 'node:sqlite';\nnew Database(':memory:').close();\nconst ffi = process.getBuiltinModule('node:ffi');\nfor (const open of [() => ffi.dlopen('no-such-library', {}), () => new ffi.DynamicLibrary('nor-this')]) try { open(); } catch {}\n" });
    try {
      const r = learn(dir);
      assert.equal(r.status, 0, r.stderr);
      assert.ok(JSON.parse(readFileSync(path.join(dir, 'lootless.policy.proposed.json'), 'utf8')).policy.allow.sqlite, r.stderr);
      assert.match(r.stderr, /node:ffi opened no-such-library/);
      assert.match(r.stderr, /node:ffi opened nor-this/);
      assert.doesNotMatch(r.stderr, /FFI is an experimental feature/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('what the app used, where from, and what happened during a request; nothing applied', () => {
    const outside = path.join(realpathSync.native(tmpdir()), `lootless-learn-outside-${process.pid}.txt`);
    writeFileSync(outside, 'x');
    const dir = project({
      data: null,
      uploads: null,
      'node_modules/gen/package.json': { name: 'gen', main: 'index.js' },
      'node_modules/gen/index.js': 'module.exports = (s) => Function(s)();\n',
      'w.mjs': "import { parentPort } from 'node:worker_threads';\nimport { writeFileSync } from 'node:fs';\nwriteFileSync(new URL('./data/w.txt', import.meta.url), 'w');\nparentPort.postMessage(1);\n",
      'app.mjs': `
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import { execFileSync } from 'node:child_process';
import { Worker } from 'node:worker_threads';
import { createRequire } from 'node:module';
fs.writeFileSync('./data/notes.json', '[]');
fs.readFileSync(${JSON.stringify(outside)});
execFileSync(process.execPath, ['-e', '0']);
await new Promise((r) => new Worker(new URL('./w.mjs', import.meta.url)).once('message', r));
createRequire(import.meta.url)('gen')('return 1');
const s = net.connect(443, 'api.example.test'); s.on('error', () => {});
const server = http.createServer((req, res) => { fs.writeFileSync('./uploads/u.bin', 'x'); res.end('ok'); }).listen(0, '127.0.0.1', async () => {
  await (await fetch('http://127.0.0.1:' + server.address().port + '/')).text();
  server.close(); setTimeout(() => process.exit(0), 100);
});
`,
    });
    try {
      const r = learn(dir);
      assert.equal(r.status, 0, r.stderr);
      assert.ok(!existsSync(path.join(dir, 'lootless.policy.json')), 'nothing applied');
      const { policy, evidence } = JSON.parse(readFileSync(path.join(dir, 'lootless.policy.proposed.json'), 'utf8'));
      assert.deepEqual(policy.allow.write.map((w) => w.path), ['./data', './uploads']);
      assert.match(policy.allow.write[1].reason, /seen once the app was taking connections/);
      assert.deepEqual(policy.allow.read, [{ path: outside, reason: 'TODO: why the app needs this' }]);
      assert.deepEqual(policy.allow.codeGeneration, [{ package: 'gen', reason: 'TODO: why the app needs this' }]);
      assert.deepEqual(policy.allow.egress, [{ to: 'api.example.test:443', reason: 'TODO: why the app needs this' }]);
      assert.ok(policy.allow.childProcess && policy.allow.worker);
      assert.deepEqual(evidence['allow.write ./data'].sort(), ['app.mjs:8', 'w.mjs:3']);
      assert.deepEqual(evidence['allow.write ./uploads'], ['app.mjs:14 (during a request)']);
      assert.deepEqual(evidence['allow.codeGeneration gen'], ['package gen']);
      // a TODO reason is not a reason: the proposal cannot pass for a policy as it is
      assert.match(r.stderr, /entries proposed in .*lootless\.policy\.proposed\.json/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(outside, { force: true });
    }
  });

  test('refused with NODE_ENV=production, and with options that grant something', () => {
    const dir = project({ 'app.mjs': 'console.log(1)' });
    try {
      const prod = learn(dir, { NODE_ENV: 'production' });
      assert.notEqual(prod.status, 0);
      assert.match(prod.stderr, /--learn runs the app unprotected.*not with NODE_ENV=production/);
      const opts = spawnSync(process.execPath, [START, '--learn', '--allow-worker', 'app.mjs'], { cwd: dir, encoding: 'utf8', env: { ...process.env, NODE_ENV: 'development' } });
      assert.match(opts.stderr, /--learn takes no other option/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('[learn] the proposal', () => {
  const root = path.resolve('/project');
  const at = (file, line, request = false) => ({ from: { file, line }, request });
  test('what the current policy allows is left out; node_modules writes, the app\'s own eval, and loopback are notes, not entries', () => {
    const policy = { write: [{ path: path.join(root, 'data') }], read: [], addons: [], codeGeneration: [{ package: 'ejs' }], egress: null };
    const { proposal, notes } = propose([
      { kind: 'write', value: path.join(root, 'data', 'x.json'), ...at('app.js', 1) },
      { kind: 'write', value: path.join(root, 'node_modules', 'x', 'cache'), ...at('app.js', 2) },
      { kind: 'codeGeneration', value: 'Function', from: { package: 'ejs' }, request: false },
      { kind: 'codeGeneration', value: 'eval', ...at('app.js', 3) },
      { kind: 'egress', value: 'localhost:5432', ...at('app.js', 4) },
      { kind: 'egress', value: '127.0.0.1:6379 (udp)', ...at('app.js', 5) },
      { kind: 'addon', value: path.join(root, 'node_modules', 'bcrypt', 'b.node'), from: { package: 'bcrypt' }, request: false },
    ], { root, policy });
    assert.deepEqual(proposal.policy.allow, { addons: [{ package: 'bcrypt', reason: 'TODO: why the app needs this' }] });
    assert.ok(notes.some((n) => /a write to node_modules/.test(n)));
    assert.ok(notes.some((n) => /the app's own code turns strings into code \(eval at app\.js:3\)/.test(n)));
  });
});

// An audit of learn mode (2026-12-20): each finding, tried again
describe('[learn] audit', () => {
  test('uses a request chose after its handler returned are marked; a worker with execArgv of its own is observed and cannot read the key; more channels seen', () => {
    const outside = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-learn-out-')));
    writeFileSync(path.join(outside, 'secret.env'), 'X=1');
    const dir = project({
      data: null,
      src: null,
      'src/lib.js': 'export const x = 1;\n',
      'w.mjs': "import { parentPort } from 'node:worker_threads';\nimport { writeFileSync } from 'node:fs';\nwriteFileSync(new URL('./data/w.txt', import.meta.url), 'w');\nparentPort.postMessage(String(process.env.LOOTLESS_LEARN_KEY));\n",
      'app.mjs': `
import fs from 'node:fs';
import http from 'node:http';
import vm from 'node:vm';
import { Worker } from 'node:worker_threads';
const queue = [];
setInterval(() => { const job = queue.shift(); if (job) fs.writeFileSync(job, 'x'); }, 20);
fs.writeFileSync(new TextEncoder().encode('./data/bytes.txt'), 'x');
await (async function () {}).constructor('return 1')();
vm.runInThisContext('1 + 1');
fs.writeFileSync(${JSON.stringify(path.join(outside, 'app.log'))}, 'x');
fs.readFileSync(${JSON.stringify(path.join(outside, 'secret.env'))});
fs.mkdirSync('.', { recursive: true });
const key = await new Promise((r) => new Worker(new URL('./w.mjs', import.meta.url), { execArgv: [] }).once('message', r));
console.log('worker key: ' + key);
const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', () => { fs.writeFileSync(body, 'x'); queue.push('./data/queued.txt'); res.end('ok'); });
}).listen(0, '127.0.0.1', async () => {
  await (await fetch('http://127.0.0.1:' + server.address().port + '/', { method: 'POST', body: './src/planted.js' })).text();
  await new Promise((r) => setTimeout(r, 100));
  server.close(); process.exit(0);
});
`,
    });
    try {
      const r = learn(dir);
      assert.equal(r.status, 0, r.stderr);
      assert.match(r.stdout, /worker key: undefined/, 'the key is not in a worker\'s environment');
      const { policy, evidence } = JSON.parse(readFileSync(path.join(dir, 'lootless.policy.proposed.json'), 'utf8'));
      const writes = Object.fromEntries(policy.allow.write.map((w) => [w.path, w.reason]));
      // ./src holds the app's code: a note, never an entry, even though a request wrote there
      assert.equal(writes['./src'], undefined);
      assert.match(r.stderr, /a write to \.\/src .*holds the app's code/);
      assert.match(r.stderr, /a write to the project root/);
      assert.ok(evidence['allow.write ./data'].some((e) => /\(during a request\)/.test(e)), 'the queued write, after serving began, is marked');
      assert.ok(evidence['allow.write ./data'].some((e) => /w\.mjs:3/.test(e)), 'the worker with execArgv: [] was observed');
      // a write outside the project does not hide a read next to it
      assert.ok(policy.allow.read.some((x) => x.path.endsWith('secret.env')));
      assert.ok(evidence['allow.codeGeneration'] === undefined);
      assert.match(r.stderr, /the app's own code turns strings into code \(AsyncFunction/);
      assert.match(r.stderr, /the app's own code turns strings into code \(vm\.runInThisContext/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  test('the proposal is not written through a link the app put there; NODE_ENV=Production is refused too', (t) => {
    const dir = project({ 'victim.txt': 'keep', 'app.mjs': "import fs from 'node:fs';\ntry { fs.symlinkSync('victim.txt', 'lootless.policy.proposed.json'); console.log('linked'); } catch { console.log('no link'); }\n" });
    try {
      const r = learn(dir);
      assert.equal(r.status, 0, r.stderr);
      if (!/linked/.test(r.stdout)) t.diagnostic('symbolic links need a privilege here: the link case is not exercised');
      assert.equal(readFileSync(path.join(dir, 'victim.txt'), 'utf8'), 'keep');
      assert.ok(JSON.parse(readFileSync(path.join(dir, 'lootless.policy.proposed.json'), 'utf8')).policy);
      assert.match(learn(dir, { NODE_ENV: 'Production' }).stderr, /not with NODE_ENV=production/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
