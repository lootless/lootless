// Wasm tier runner: a separate process that hosts the engines (local fork, or on the remote sandbox host).
//
// Why a separate process:
// - Engine execution is synchronous. In the app's main thread, a request burning its CPU budget stalled every other
//   request; here it only occupies this runner.
// - The runner holds no capability tokens and no secrets. It asks the app to perform broker calls by op name; the app
//   attaches the token. A V8/wasm engine escape therefore lands in a process with nothing to take (and, on the
//   remote sandbox host, no network).
//
// Protocol (IPC, JSON):
//   app → runner  { t: 'req', id, handler, user, request }   { t: 'ret', id, callId, ok, data }
//   runner → app  { t: 'call', id, callId, op, args }         { t: 'res', id, ok, value | status, limit, error, logs }
//                 { t: 'ready', handlers | error, logs }  (once, after loading the file)
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { EnginePool, execute, inspect, wrap } from './wasm-engine.js';

const KEEP_ENV = new Set(['SystemRoot', 'SYSTEMROOT', 'windir']);
for (const k of Object.keys(process.env)) if (!KEEP_ENV.has(k)) delete process.env[k];
process.on('disconnect', () => process.exit(0));

const text = readFileSync(fileURLToPath(process.argv[2]), 'utf8');
const source = wrap(text);
const cfg = JSON.parse(process.argv[3]);
const engines = new EnginePool({ instances: cfg.instances, recycleAfter: cfg.recycleAfter });
engines.warm();

const pendingCalls = new Map(); // `${id}:${callId}` → resolve
let callSeq = 0;

function send(m) {
  if (process.connected) process.send(m);
}

async function handle(m) {
  const engine = await engines.acquire();
  if (!engine) return send({ t: 'res', id: m.id, ok: false, status: 503 });
  let healthy = true;
  try {
    const input = JSON.stringify({ handler: m.handler, user: m.user, request: m.request });
    const { value, logs } = await execute(engine, source, input, cfg, (op, args) => new Promise((resolve) => {
      const callId = ++callSeq;
      pendingCalls.set(`${m.id}:${callId}`, resolve);
      send({ t: 'call', id: m.id, callId, op, args });
    }));
    send({ t: 'res', id: m.id, ok: true, value, logs });
  } catch (e) {
    healthy = false;
    send({ t: 'res', id: m.id, ok: false, status: e?.status === 503 ? 503 : 500, limit: e?.limit, error: e?.detail, logs: e?.logs });
  } finally {
    for (const key of pendingCalls.keys()) if (key.startsWith(`${m.id}:`)) pendingCalls.delete(key);
    engine.end();
    engines.release(engine, healthy);
  }
}

process.on('message', (m) => {
  if (!m || typeof m !== 'object') return;
  if (m.t === 'req') handle(m);
  else if (m.t === 'ret') {
    const resolve = pendingCalls.get(`${m.id}:${m.callId}`);
    if (resolve) {
      pendingCalls.delete(`${m.id}:${m.callId}`);
      resolve({ ok: m.ok === true, data: String(m.data ?? '') });
    }
  }
});

// Load the file once before taking requests: the app reports a syntax error, a missing handlers object, or a route
// naming a handler the file does not define, at startup and with a location, instead of failing every request.
// A resource limit hit while loading may be load on the machine, not the file: tried up to three times.
let loaded;
for (let attempt = 0; attempt < 3; attempt++) {
  const probe = await engines.acquire();
  try {
    loaded = inspect(probe, text, cfg);
  } catch (e) {
    loaded = { e: String(e?.message ?? e) };
  } finally {
    probe.end();
    engines.release(probe, false);
  }
  if (!loaded.limit) break;
}
send({ t: 'ready', handlers: loaded.h, error: loaded.e, at: loaded.at, logs: loaded.l });
