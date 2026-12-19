// Runtime that runs inside a sandbox process.
// This process starts in the following state (see pool.js):
//   - Node permission model: file reads only from allowed code directories; no writes, process spawning, workers, or addons
//   - empty environment (no secrets)
//   - the only channel to the outside is one IPC channel to the parent
// Code here is assumed to be taken over by an attacker eventually. So this file is "inside" the trust boundary.

// This is an ES module (the package's "type"), but the sandbox may not read the package.json that says so: Node then
// tells by the syntax, and some Node 22 releases took a file whose only import is an import() for CommonJS. A static import
// settles it.
import process from 'node:process';

// On Windows, even when env is passed empty, libuv copies "required" variables such as PATH, USERNAME, USERPROFILE
// from the parent. Delete them before handler code loads (keep only SystemRoot-like ones needed to start).
const KEEP_ENV = new Set(['SystemRoot', 'SYSTEMROOT', 'windir']);
for (const k of Object.keys(process.env)) if (!KEEP_ENV.has(k)) delete process.env[k];

// lootless-ignore dynamic-load: the handler module named by the pool configuration, not by input
const handlers = (await import(process.argv[2])).default;
const pendingCalls = new Map();
let seq = 0;

function brokerFor(cap) {
  return Object.freeze({
    call(op, args) {
      return new Promise((resolve, reject) => {
        const id = ++seq;
        pendingCalls.set(id, { resolve, reject });
        process.send({ t: 'call', id, cap, op, args });
      });
    },
  });
}

process.on('message', async (m) => {
  if (m?.t === 'ret') {
    const p = pendingCalls.get(m.id);
    if (!p) return;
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
      const value = await fn({ ...request, broker: brokerFor(m.cap) });
      process.send({ t: 'res', id: m.id, ok: true, value: value === undefined ? null : value });
    } catch (e) {
      const status = Number.isInteger(e?.status) && e.status >= 400 && e.status < 500 ? e.status : 500;
      process.send({ t: 'res', id: m.id, ok: false, status, error: String(e?.message ?? e).slice(0, 200) });
    }
  }
});

// If the parent (host) dies, IPC disconnects. Exit immediately so no orphan sandbox remains.
// (On Windows, killing the parent does not kill child processes.)
process.on('disconnect', () => process.exit(0));

process.send({ t: 'ready' });
