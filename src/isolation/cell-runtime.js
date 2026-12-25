// Runtime that runs inside a cell (per-user worker thread = separate V8 isolate).
// The protocol is the same as the process tier's runtime.js; only the channel is parentPort instead of IPC.
// Order matters: seal -> load handlers. Even a handler module's top-level code runs in the sealed state.
import { sealCell } from './seal.js';

const { parentPort, workerData } = process.getBuiltinModule('node:worker_threads');
sealCell({ wasm: workerData.wasm === true, memoryMb: workerData.memoryMb });

// lootless-ignore dynamic-load: the handler module named by the pool configuration, not by input
const handlers = (await import(workerData.handlerUrl)).default;
// what goes to the shard goes as text, made here: see onCellMessage in shard-runtime.js
const { stringify } = JSON;
const json = (value) => stringify(value === undefined ? null : value) ?? 'null';
const pendingCalls = new Map();
let seq = 0;

// The cell never holds a capability: calls name the request, and the app attaches that request's capability.
function brokerFor(req) {
  return Object.freeze({
    call(op, args) {
      return new Promise((resolve, reject) => {
        let text;
        try {
          text = json(args);
        } catch {
          throw Object.assign(new Error('arguments are not JSON'), { status: 400 });
        }
        const id = ++seq;
        pendingCalls.set(id, { req, resolve, reject });
        parentPort.postMessage({ t: 'call', id, req, op, json: text });
      });
    },
  });
}

parentPort.on('message', async (m) => {
  if (m?.t === 'ret') {
    const p = pendingCalls.get(m.id);
    if (!p || p.req !== m.req) return;
    pendingCalls.delete(m.id);
    if (m.ok) p.resolve(m.value);
    else p.reject(Object.assign(new Error(m.error), { status: m.status }));
    return;
  }
  if (m?.t === 'req') {
    const { handler, ...request } = m.payload;
    try {
      const fn = handlers[handler];
      if (typeof fn !== 'function') throw Object.assign(new Error('no such handler'), { status: 500 });
      const value = await fn({ ...request, broker: brokerFor(m.id) });
      parentPort.postMessage({ t: 'res', id: m.id, ok: true, json: json(value) });
    } catch (e) {
      const status = Number.isInteger(e?.status) && e.status >= 400 && e.status < 500 ? e.status : 500;
      parentPort.postMessage({ t: 'res', id: m.id, ok: false, status, error: String(e?.message ?? e).slice(0, 200) });
    }
  }
});
