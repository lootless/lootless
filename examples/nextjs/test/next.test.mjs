// The app is built, bundled the way it goes on a server, and used the way a browser would: behind Shield, and under
// lootless-start with its generated code recorded and then enforced.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { appendFileSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createShield } from 'lootless/shield';

const ROOT = path.join(import.meta.dirname, '..');
const START = path.join(path.dirname(fileURLToPath(import.meta.resolve('lootless'))), '..', 'bin', 'lootless-start.js');
const temp = mkdtempSync(path.join(realpathSync(tmpdir()), 'lootless-next-'));
const app = path.join(temp, 'app');
const LOCK = path.join(app, 'lootless.codegen.lock');
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

function node(args, { cwd = ROOT, env = {} } = {}) {
  const child = spawn(process.execPath, args, { cwd, env: { ...process.env, NEXT_TELEMETRY_DISABLED: '1', ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  const run = { child, out: '', code: null };
  for (const s of [child.stdout, child.stderr]) s.on('data', (c) => { run.out += c; });
  run.exit = new Promise((resolve) => child.on('close', (code) => { run.code = code ?? 'signal'; resolve(run); }));
  return run;
}

async function freePort() {
  const s = net.createServer().listen(0, '127.0.0.1');
  await new Promise((r) => s.on('listening', r));
  const { port } = s.address();
  await new Promise((r) => s.close(r));
  return port;
}

// ends the server the way Ctrl+C would, on Windows too, where a signal is a kill: it exits when this file is there
const STOP = path.join(app, 'stop');
const ENDS = `--import=data:text/javascript,if(!process.argv[1].endsWith('lootless-start.js'))setInterval(()=>process.getBuiltinModule('fs').existsSync('stop')&&process.exit(0),100).unref()`;

/** Start the bundled server with `flags` in front (lootless-start), use it, and end it. */
async function serve(flags, env, use) {
  const port = await freePort();
  const run = node([...flags, 'server.js'], { cwd: app, env: { PORT: String(port), HOSTNAME: '127.0.0.1', NODE_OPTIONS: ENDS, ...env } });
  try {
    for (let i = 0; run.code === null && i < 300; i++) {
      if (await fetch(`http://127.0.0.1:${port}/square.png`, { signal: AbortSignal.timeout(5_000) }).then((r) => r.arrayBuffer(), () => null)) break;
      await wait(100);
    }
    await use(`http://127.0.0.1:${port}`, run, port);
  } finally {
    writeFileSync(STOP, '');
    const late = setTimeout(() => run.child.kill('SIGKILL'), 10_000);
    await run.exit;
    clearTimeout(late);
    rmSync(STOP);
  }
  return run;
}

/** Every kind of request the app takes. */
async function works(base) {
  const get = async (url, init) => {
    const r = await fetch(new URL(url, base), { signal: AbortSignal.timeout(15_000), ...init });
    return { status: r.status, headers: r.headers, text: await r.text() };
  };
  const home = await get('/');
  assert.equal(home.status, 200);
  assert.match(home.text, /A static page/);
  assert.equal(home.headers.get('x-from-proxy'), '1');
  const scripts = [...home.text.matchAll(/<script src="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(scripts.length > 0);
  for (const src of scripts) assert.equal((await get(src)).status, 200, src);

  assert.match((await get('/time')).text, /<time>\d{4}-/);
  const rsc = await get('/time', { headers: { rsc: '1' } }); // what a <Link> asks for
  assert.equal(rsc.status, 200);
  assert.match(rsc.headers.get('content-type'), /^text\/x-component/);

  const form = await get('/notes');
  const action = /\$ACTION_ID_[0-9a-f]+/.exec(form.text)?.[0];
  assert.ok(action, 'the form names its server action');
  const body = new FormData();
  body.append(action, '');
  body.append('text', 'hello');
  const sent = await get('/notes', { method: 'POST', body, headers: { origin: base }, redirect: 'manual' });
  assert.equal(sent.status, 303);
  assert.equal(sent.headers.get('location'), '/notes?added=5');

  const post = (value) => get('/api/echo', { method: 'POST', body: JSON.stringify(value), headers: { 'content-type': 'application/json', origin: base } });
  assert.deepEqual(JSON.parse((await post({ text: 'hi' })).text), { text: 'hi' });
  assert.equal((await post({ text: 1 })).status, 400);

  assert.match((await get('/picture')).text, /src="\/square\.png"/);
  assert.equal((await get('/square.png')).headers.get('content-type'), 'image/png');
  assert.equal((await get('/_next/image?url=%2Fsquare.png&w=64&q=75')).status, 404);
  assert.equal((await get('/nothing')).status, 404);
}

async function shielded(port, use) {
  // development: any localhost port is an allowed Host (shield.json names the real one)
  const shield = await createShield({ upstream: `http://127.0.0.1:${port}`, env: 'development' }).listen(0);
  try {
    await use(`http://127.0.0.1:${shield.address().port}`);
  } finally {
    await new Promise((r) => shield.close(r));
  }
}

before(async () => {
  const built = await node([path.join('node_modules', 'next', 'dist', 'bin', 'next'), 'build']).exit;
  assert.equal(built.code, 0, built.out);
  const bundled = await node([path.join('scripts', 'bundle.mjs'), app]).exit;
  assert.equal(bundled.code, 0, bundled.out);
}, { timeout: 180_000 });
after(() => rmSync(temp, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }));

test('behind Shield, without a change', async () => {
  await serve([], { NODE_ENV: 'production' }, async (base, run, port) => {
    await shielded(port, async (shield) => {
      await works(shield);
      assert.equal((await fetch(`${shield}/time/..%2f..%2fserver.js`)).status, 400);
      const forged = await fetch(`${shield}/api/echo`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"text":"x","__proto__":{"admin":true}}' });
      assert.equal(forged.status, 400);
    });
  });
});

test('under lootless-start: the code Next.js generates is recorded, then nothing else is compiled', async () => {
  const unrecorded = await serve([START], { NODE_ENV: 'production' }, async () => {});
  assert.match(unrecorded.out, /this source is not in lootless\.codegen\.lock/);

  const recorded = await serve([START, '--codegen', 'record'], { NODE_ENV: 'development' }, (base) => works(base));
  assert.match(recorded.out, /--codegen record: \d+ new sources in lootless\.codegen\.lock/);
  assert.ok(existsSync(LOCK));
  assert.deepEqual([...new Set(Object.values(JSON.parse(readFileSync(LOCK, 'utf8')).sources))], ['next']);

  const enforced = await serve([START], { NODE_ENV: 'production' }, async (base, run, port) => {
    await works(base);
    await shielded(port, works);
    assert.equal((await fetch(`${base}/time/..%2f..%2fserver.js`)).status, 400, 'the request gate');
  });
  assert.doesNotMatch(enforced.out, /EvalError|ERR_ACCESS_DENIED|restricted/);

  // code planted in the build after it was recorded: the page fails, and the code does not run
  appendFileSync(path.join(app, '.next', 'server', 'app', 'time', 'page_client-reference-manifest.js'), '\nconsole.log("planted code ran");\n');
  const planted = await serve([START], { NODE_ENV: 'production' }, async (base) => {
    assert.equal((await fetch(`${base}/time`)).status, 500);
    assert.equal((await fetch(`${base}/`)).status, 200);
  });
  assert.match(planted.out, /not in lootless\.codegen\.lock/);
  assert.doesNotMatch(planted.out, /planted code ran/);
});
