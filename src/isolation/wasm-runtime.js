// Wasm tier runner: a separate process that hosts the engines (local fork, or on the remote sandbox host).
//
// Why a separate process:
// - Engine execution is synchronous. In the app's main thread, a request burning its CPU budget stalled every other
//   request; here it only occupies this runner.
// - The runner holds no capability tokens and no secrets. It asks the app to perform broker calls by op name; the app
//   attaches the token. A V8/wasm engine escape therefore lands in a process with nothing to take (and, on the
//   remote sandbox host, no network).
//
// At startup the runner loads the handler file once and snapshots the engine (wasm-engine.js: program, load). Every
// request starts from that snapshot, so the file's size is not paid per request, and nothing a request does survives it.
//
// Protocol (link.js, JSON):
//   app → runner  { t: 'req', id, handler, user, request }   { t: 'ret', id, callId, ok, data }
//                 { t: 'drop', ids }  requests not to start or go on with
//   runner → app  { t: 'call', id, callId, op, args }         { t: 'res', id, ok, value | status, limit, error, logs }
//                 { t: 'ready', handlers | error, at, logs }  (once, after loading the file)
//                 { t: 'run', id }  before the engine runs for a request: the last thing the app hears from a runner
//                 that a long native call holds, so it has left the process before the engine runs, and no other
//                 request runs in between   { t: 'ping' } → { t: 'pong' }
import './link.js';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Engine, EnginePool, execute, load } from './wasm-engine.js';

const KEEP_ENV = new Set(['SystemRoot', 'SYSTEMROOT', 'windir']);
for (const k of Object.keys(process.env)) if (!KEEP_ENV.has(k)) delete process.env[k];

const text = readFileSync(fileURLToPath(process.argv[2]), 'utf8');
const cfg = JSON.parse(process.argv[3]);
// Seeds for Math.random inside the sandbox, fresh per request (requests share one snapshot, and so its generator state)
const seed = () => Array.from(crypto.getRandomValues(new Uint32Array(4)));

// A replaced engine's memory (up to 64MB) is freed only when the runner's heap is collected; without a prompt
// collection, requests that each grow memory push the runner past its memory bound. At most one collection per 20ms.
let gcPending = false;
function collectSoon() {
  if (gcPending || typeof globalThis.gc !== 'function') return;
  gcPending = true;
  setTimeout(() => {
    gcPending = false;
    globalThis.gc();
  }, 20).unref();
}

const pendingCalls = new Map(); // `${id}:${callId}` → resolve
let callSeq = 0;
let engines = null; // set once the file has loaded
let snapshot = null;

const send = (m, written) => process.send(m, written);

let lane = Promise.resolve();
/** Long messages leave one after another: together they would be more than the app is given time to read. */
function sendLong(m, length) {
  if (length < 64 * 1024) return send(m);
  const sent = lane.then(() => new Promise((resolve) => send(m, resolve)));
  lane = sent.catch(() => {});
  return sent;
}

// one request at a time from its { t: 'run' } to the end of that run: what the app heard last is who holds the runner
let turn = Promise.resolve();
const live = new Map(); // id → whether the app still wants it
function inTurn(id, deadline, run) {
  const mine = turn.then(async () => {
    await lane; // a long result still waiting here would end with the runner, should this request hold it
    // the wait may have been long, and the app has given the request up
    if (Date.now() > deadline || !live.get(id)) throw Object.assign(new Error('expired'), { status: 503, limit: 'expired in queue' });
    await new Promise((resolve) => process.send({ t: 'run', id }, resolve));
    const from = Date.now();
    try {
      return run();
    } finally {
      long = Date.now() - from > 200;
    }
  });
  // the result of this one is given to the pipe first, in the ticks after its end; after a long one, time for the app to
  // say that it wants no more of this session
  let long = false;
  turn = mine.catch(() => {}).then(() => new Promise((resolve) => (long ? setTimeout(resolve, 20) : setImmediate(resolve))));
  return mine;
}

async function handle(m) {
  if (!engines) return send({ t: 'res', id: m.id, ok: false, status: 500 }); // the file did not load (reported at ready)
  // A bounded queue, and no work for requests the app has given up on: a burst of CPU-bound documents otherwise
  // queued up behind each other and kept the runner busy long after every caller had timed out
  // A runner busy with a CPU-bound request reads its messages late, so time since reading is not enough: the app's
  // own deadline counts too (with a second of slack for a sandbox host whose clock differs a little)
  const deadline = Math.min(Date.now() + (Number.isFinite(m.ttl) ? m.ttl : cfg.timeoutMs), Number.isFinite(m.deadline) ? m.deadline + 1_000 : Infinity);
  // the bound is for memory (each waiting request holds its input); dropping expired requests is what keeps it moving
  if (engines.waiting >= Math.max(256, cfg.instances * 32)) return send({ t: 'res', id: m.id, ok: false, status: 503, limit: 'queue full' });
  const engine = await engines.acquire();
  if (!engine) return send({ t: 'res', id: m.id, ok: false, status: 503 });
  if (Date.now() > deadline || !live.get(m.id)) {
    engines.release(engine, true);
    return send({ t: 'res', id: m.id, ok: false, status: 503, limit: 'expired in queue' });
  }
  let healthy = true;
  try {
    const input = JSON.stringify({ handler: m.handler, user: m.user, request: m.request, seed: seed() });
    const { value, logs } = await execute(engine, snapshot, input, cfg, (op, args) => new Promise((resolve) => {
      const callId = ++callSeq;
      pendingCalls.set(`${m.id}:${callId}`, resolve);
      sendLong({ t: 'call', id: m.id, callId, op, args }, args.length);
    }), (run) => inTurn(m.id, deadline, run));
    await sendLong({ t: 'res', id: m.id, ok: true, value, logs, over: engine.over }, JSON.stringify(value ?? null).length);
  } catch (e) {
    healthy = false;
    send({ t: 'res', id: m.id, ok: false, status: e?.status === 503 ? 503 : 500, limit: e?.limit, error: e?.detail, logs: e?.logs, over: engine.over });
  } finally {
    for (const key of pendingCalls.keys()) if (key.startsWith(`${m.id}:`)) pendingCalls.delete(key);
    engines.release(engine, healthy);
  }
}

process.on('message', (m) => {
  if (!m || typeof m !== 'object') return;
  if (m.t === 'req') {
    live.set(m.id, true);
    handle(m).catch(() => send({ t: 'res', id: m.id, ok: false, status: 503 })).finally(() => live.delete(m.id));
  } else if (m.t === 'drop') {
    for (const id of m.ids) if (live.has(id)) live.set(id, false);
  }
  else if (m.t === 'ping') send({ t: 'pong' });
  else if (m.t === 'ret') {
    const resolve = pendingCalls.get(`${m.id}:${m.callId}`);
    if (resolve) {
      pendingCalls.delete(`${m.id}:${m.callId}`);
      resolve({ ok: m.ok === true, data: String(m.data ?? '') });
    }
  }
});

// Load the file before taking requests: the app reports a syntax error, a missing handlers object, or a route naming
// a handler the file does not define, at startup and with a location, instead of failing every request.
// A resource limit hit while loading may be load on the machine, not the file: tried up to three times.
let loaded;
for (let attempt = 0; attempt < 3; attempt++) {
  try {
    loaded = load(new Engine(), text, cfg, seed());
  } catch (e) {
    loaded = { e: String(e?.message ?? e) };
  }
  if (!loaded.limit) break;
}
if (loaded.snapshot) {
  snapshot = loaded.snapshot;
  engines = new EnginePool({ instances: cfg.instances, recycleAfter: cfg.recycleAfter, snapshot, onReplace: collectSoon });
  engines.warm();
}
send({ t: 'ready', handlers: loaded.h, error: loaded.e, at: loaded.at, logs: loaded.l });
