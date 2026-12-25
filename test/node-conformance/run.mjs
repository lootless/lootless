// Node's own tests, run against Lootless's wrappers: where Lootless replaces a Node API (egress wraps net and dgram),
// the call must behave as Node's does, errors included, unless the difference is the point. Each of Node's tests for
// the wrapped modules runs without and then with the wrapper preloaded; a test that passes without it and fails with
// it is a difference, and every difference must be listed in expected.json with why. Run on CI's Node versions. The
// run without the wrapper preloads an empty module, so that loading a preload (async_hooks resources, the inspector's
// view of the first lines) is the same in both runs and only the wrapper differs.
//
//   node test/node-conformance/run.mjs            (downloads Node's source for this Node version, once, into the cache)
//
// The source is the release tarball from nodejs.org, checked against the release's SHASUMS256.txt; only lib/ and the
// tests are extracted. LOOTLESS_NODE_SRC names a folder that holds them already.
import { createHash } from 'node:crypto';
import { execFile, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { availableParallelism, tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const version = process.version;
const cache = process.env.LOOTLESS_NODE_SRC || path.join(tmpdir(), 'lootless-node-src');
const root = path.join(cache, `node-${version}`);

// Closing the road to Node's internal modules uses message ports, and Node tells async_hooks when each has closed, a turn
// later. Tests that count such calls start after that.
const PORTS_CLOSED = 'await new Promise((resolve) => { setImmediate(() => setImmediate(resolve)); });\n';

// what is checked: a preload that installs a wrapper, and the tests of the modules it wraps (LOOTLESS_SUITE: one suite)
const SUITES = [
  {
    name: 'egress',
    preload: `import { guardEgress } from ${JSON.stringify(pathToFileURL(path.join(HERE, '..', '..', 'src', 'egress.js')).href)};\nguardEgress({ mode: 'enforce', log() {} });\n`,
    tests: /^test-(net|dgram)-|^test-http-(client|agent)/,
  },
  {
    // the guard wraps Worker (a worker created after it starts with the guard): Node's worker tests, under that wrapper
    name: 'egress-workers',
    preload: `import { guardEgress } from ${JSON.stringify(pathToFileURL(path.join(HERE, '..', '..', 'src', 'egress.js')).href)};\nguardEgress({ mode: 'enforce', log() {} });\n`,
    tests: /^test-worker/,
  },
  {
    // the vm guard wraps every function of vm that compiles a string (src/codegen-refusal.js): here it allows every
    // source, so that only the wrapping is checked (arguments, errors, classes, this)
    name: 'vm',
    preload: `import { guardVm } from ${JSON.stringify(pathToFileURL(path.join(HERE, '..', '..', 'src', 'codegen-refusal.js')).href)};\nguardVm(() => '');\n`,
    tests: /^test-vm-/,
  },
  {
    // what an app under lootless-start may still clone and transfer, with Node's internal modules out of reach
    name: 'internals',
    preload: `import { closeInternals } from ${JSON.stringify(pathToFileURL(path.join(HERE, '..', '..', 'src', 'isolation', 'seal-internals.js')).href)};\ncloseInternals();\n`,
    tests: /^test-(worker|structuredClone|messagechannel|messageport|messageevent|blob|file|blocklist|abortcontroller|whatwg-webstreams|webstreams|broadcastchannel|perf-hooks-histogram)/,
  },
  {
    // a cell's crypto jobs one at a time, and its zlib streams on its own thread
    name: 'jobs',
    preload: `import { compressHere, forgiveScopes, queueJobs, sealInternals } from ${JSON.stringify(pathToFileURL(path.join(HERE, '..', '..', 'src', 'isolation', 'seal-internals.js')).href)};\nconst binding = sealInternals({ clones: 'node' });\nqueueJobs(binding);\nforgiveScopes(binding, process.getBuiltinModule('node:async_hooks'));\ncompressHere(binding);\n${PORTS_CLOSED}`,
    tests: /^test-(crypto|webcrypto|zlib|async-(hooks|local|wrap))/,
  },
  {
    // the request gate wraps net.Server's emit and two of its options (src/start-gate.js): Node's server tests with it.
    // report is what every app under lootless-start gets: it may change nothing
    name: 'gate-report',
    preload: `import { installGate } from ${JSON.stringify(pathToFileURL(path.join(HERE, '..', '..', 'src', 'start-gate.js')).href)};\ninstallGate({ mode: 'report', log() {} });\n`,
    tests: /^test-(http2?|https)-/,
  },
  {
    name: 'gate',
    preload: `import { installGate } from ${JSON.stringify(pathToFileURL(path.join(HERE, '..', '..', 'src', 'start-gate.js')).href)};\ninstallGate({ mode: 'enforce', log() {} });\n`,
    tests: /^test-(http2?|https)-/,
  },
];

async function fetchSource() {
  if (existsSync(path.join(root, 'test', 'parallel'))) return;
  mkdirSync(cache, { recursive: true });
  const base = `https://nodejs.org/dist/${version}/`;
  const name = `node-${version}.tar.gz`;
  const sums = await (await fetch(`${base}SHASUMS256.txt`)).text();
  const expected = sums.split('\n').find((l) => l.endsWith(`  ${name}`))?.split(' ')[0];
  if (!expected) throw new Error(`no checksum for ${name}`);
  const body = Buffer.from(await (await fetch(`${base}${name}`)).arrayBuffer());
  const actual = createHash('sha256').update(body).digest('hex');
  if (actual !== expected) throw new Error(`${name}: sha256 ${actual}, expected ${expected}`);
  const file = path.join(cache, name);
  writeFileSync(file, body);
  // relative names, from inside the cache: GNU tar reads "C:..." as a remote host
  const r = spawnSync('tar', ['-xzf', name, `node-${version}/lib`, `node-${version}/test/common`, `node-${version}/test/fixtures`, `node-${version}/test/parallel`], { cwd: cache, stdio: 'inherit' });
  if (r.status !== 0) throw new Error('tar failed');
}

// Node's own runner gives each of these at once a number, for its temporary folder
const AT_ONCE = Math.max(1, Math.min(4, availableParallelism()));
function run(dir, file, preload, thread = 0) {
  const src = readFileSync(path.join(dir, file), 'utf8');
  const flags = (/^\/\/ Flags: (.*)$/m.exec(src)?.[1] ?? '').split(/\s+/).filter(Boolean);
  const args = [...flags, ...(preload ? [`--import=${preload}`] : []), file];
  return new Promise((resolve) => {
    execFile(process.execPath, args, { cwd: dir, encoding: 'utf8', timeout: 60_000, killSignal: 'SIGKILL', maxBuffer: 64 * 2 ** 20, env: { ...process.env, TEST_THREAD_ID: String(thread), TEST_SERIAL_ID: String(thread) } }, (error, stdout, stderr) => resolve({ ok: !error, tail: tailOf(stderr) }));
  });
}
const tailOf = (stderr) => (stderr || '').split('\n').filter((l) => l && !/^\s+at /.test(l)).slice(0, 4).join(' | ');

await fetchSource();
const expected = JSON.parse(readFileSync(path.join(HERE, 'expected.json'), 'utf8'));
const dir = path.join(root, 'test', 'parallel');
let failed = false;
const passes = new Map(); // file → whether it passes without a wrapper, for suites that share files
const emptyFile = path.join(cache, 'preload-empty.mjs');
writeFileSync(emptyFile, '');
const empty = pathToFileURL(emptyFile).href;
for (const suite of SUITES.filter((s) => !process.env.LOOTLESS_SUITE || s.name === process.env.LOOTLESS_SUITE)) {
  const preloadFile = path.join(cache, `preload-${suite.name}.mjs`);
  writeFileSync(preloadFile, suite.preload);
  const preload = pathToFileURL(preloadFile).href;
  const files = readdirSync(dir).filter((f) => suite.tests.test(f) && f.endsWith('.js')).sort();
  const known = expected[suite.name] ?? {};
  const differences = [];
  let compared = 0;
  const queue = [...files];
  const again = [];
  await Promise.all(Array.from({ length: AT_ONCE }, async (_, thread) => {
    for (let f = queue.shift(); f !== undefined; f = queue.shift()) {
      if (!passes.has(f)) passes.set(f, (await run(dir, f, empty, thread)).ok);
      if (!passes.get(f)) continue; // fails here without Lootless (platform, environment): not ours to judge
      compared++;
      if (!(await run(dir, f, preload, thread)).ok) again.push(f);
    }
  }));
  // a difference counts when it is there with nothing else running: some of these tests measure time
  for (const f of again.sort()) {
    const r = await run(dir, f, preload);
    if (!r.ok) differences.push([f, r.tail]);
  }
  const unexpected = differences.filter(([f]) => !Object.hasOwn(known, f));
  const gone = Object.keys(known).filter((f) => files.includes(f) && !differences.some(([d]) => d === f));
  console.log(`[node-conformance] ${suite.name} on Node ${version}: ${files.length} tests, ${compared} pass without the wrapper, ${differences.length} differ with it (${differences.length - unexpected.length} expected)`);
  for (const [f, tail] of unexpected) console.log(`  unexpected: ${f}\n    ${tail.slice(0, 500)}`);
  for (const f of gone) console.log(`  listed in expected.json but no longer different: ${f} (remove it)`);
  if (unexpected.length) failed = true;
}
process.exit(failed ? 1 : 0);
