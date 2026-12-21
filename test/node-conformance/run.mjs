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
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const version = process.version;
const cache = process.env.LOOTLESS_NODE_SRC || path.join(tmpdir(), 'lootless-node-src');
const root = path.join(cache, `node-${version}`);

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

function run(dir, file, preload) {
  const src = readFileSync(path.join(dir, file), 'utf8');
  const flags = (/^\/\/ Flags: (.*)$/m.exec(src)?.[1] ?? '').split(/\s+/).filter(Boolean);
  const args = [...flags, ...(preload ? [`--import=${preload}`] : []), file];
  const r = spawnSync(process.execPath, args, { cwd: dir, encoding: 'utf8', timeout: 60_000 });
  return { ok: r.status === 0, tail: (r.stderr || '').split('\n').filter((l) => l && !/^\s+at /.test(l)).slice(0, 4).join(' | ') };
}

await fetchSource();
const expected = JSON.parse(readFileSync(path.join(HERE, 'expected.json'), 'utf8'));
const dir = path.join(root, 'test', 'parallel');
let failed = false;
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
  for (const f of files) {
    if (!run(dir, f, empty).ok) continue; // fails here without Lootless (platform, environment): not ours to judge
    compared++;
    const r = run(dir, f, preload);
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
