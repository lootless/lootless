// Shard process: an OS process hosting cells (worker isolates) for multiple users.
// Run conditions (see cells.js): --permission (+ --allow-worker, read-only code directories), no env, heap cap,
// WebAssembly disabled by the cell seal (can be allowed via option).
//
// Trust boundary: cells are untrusted. The shard is one level further in than cells, but the host does not fully trust the shard either
// (the host checks that a session the shard claims is actually assigned to that shard).
import './link.js';
import { Worker } from 'node:worker_threads';
import { sanitizeLogText } from './util.js';
import { SecureChannel } from './channel.js';

const KEEP_ENV = new Set(['SystemRoot', 'SYSTEMROOT', 'windir']);
for (const k of Object.keys(process.env)) if (!KEEP_ENV.has(k)) delete process.env[k];

const handlerUrl = process.argv[2];
const cfg = JSON.parse(process.argv[3]);
const CELL_RUNTIME = new URL('./cell-runtime.js', import.meta.url);
const MB = 2 ** 20;

/** session → cell (assigned cell) */
const cells = new Map();
/** Pre-warmed unassigned cells: already sealed with handlers loaded. Once assigned, never reused for another user. */
const warm = [];
let cellSeq = 0;

// Cells can read and write the descriptor of the pipe to the app directly (shared fd table), so everything on it is encrypted
// and authenticated. The handshake completes before any cell exists. See channel.js.
const channel = new SecureChannel('shard');

function send(m) {
  if (channel.established) process.send(channel.seal(m));
}

/** What a cell threw, as text: its message may be an object that does not become a string, which would throw here. */
const text = (v) => (typeof v === 'string' ? v : typeof v === 'number' ? String(v) : v === undefined || v === null ? '' : `(${typeof v})`);

function log(cell, chunk) {
  if (cell.logLeft <= 0) return;
  const text = chunk.toString('utf8', 0, Math.min(chunk.length, cell.logLeft));
  cell.logLeft -= chunk.length;
  for (const line of sanitizeLogText(text).split('\n')) if (line) send({ t: 'log', line: `[cell#${cell.id}] ${line}` });
  if (cell.logLeft <= 0) send({ t: 'log', line: `[cell#${cell.id}] (log limit reached; further output dropped)` });
}

function createCell() {
  const worker = new Worker(CELL_RUNTIME, {
    workerData: { handlerUrl, wasm: cfg.wasm === true },
    env: {},
    resourceLimits: { maxOldGenerationSizeMb: cfg.cellMemoryMb, maxYoungGenerationSizeMb: 8, stackSizeMb: 4 },
    stdout: true,
    stderr: true,
  });
  const cell = { id: ++cellSeq, session: null, worker, pending: new Set(), requests: 0, lastUsed: Date.now(), logLeft: cfg.logBytes, dead: false };
  worker.stdout.on('data', (c) => log(cell, c));
  worker.stderr.on('data', (c) => log(cell, c));
  worker.on('message', (m) => onCellMessage(cell, m));
  // uncaught exception/OOM -> 'exit' follows. Keep the reason for diagnostics (attacker-controlled string, so sanitize and limit length)
  worker.on('error', (e) => send({ t: 'log', line: `[cell#${cell.id}] crashed: ${sanitizeLogText(`${text(e?.code)} ${text(e?.message ?? e)}`).slice(0, 300)}` }));
  worker.on('exit', () => destroy(cell, 'exited'));
  return cell;
}

function assign(session) {
  let cell;
  while ((cell = warm.shift()) && cell.dead);
  cell ??= createCell();
  cell.session = session;
  cell.lastUsed = Date.now();
  cells.set(session, cell);
  setImmediate(refillWarm);
  return cell;
}

function refillWarm() {
  while (warm.length < cfg.warmCells && cells.size + warm.length < cfg.maxCells) warm.push(createCell());
}

function destroy(cell, reason) {
  if (cell.dead) return;
  cell.dead = true;
  const w = warm.indexOf(cell);
  if (w !== -1) warm.splice(w, 1);
  if (cell.session !== null && cells.get(cell.session) === cell) cells.delete(cell.session);
  cell.worker.terminate().catch(() => {});
  for (const id of cell.pending) send({ t: 'res', id, ok: false, status: 503 });
  cell.pending.clear();
  if (cell.session !== null) send({ t: 'cell-exit', session: cell.session, reason });
}

function onCellMessage(cell, m) {
  if (!m || typeof m !== 'object') return;
  // sent back to the cell below: anything but a number (a port that came with the message) could not be, and thrown
  // here it ends the shard
  if (m.t === 'call' && !Number.isSafeInteger(m.id)) return;
  if (m.t === 'res' && cell.pending.has(m.id)) {
    cell.pending.delete(m.id);
    // postMessage carries what JSON does not (a BigInt): thrown here, it ended the shard and every user's requests on it
    try {
      send({ t: 'res', id: m.id, ok: m.ok === true, value: m.value, status: m.status, error: m.error });
    } catch {
      send({ t: 'res', id: m.id, ok: false, status: 500 });
    }
    if (cell.requests >= cfg.maxRequests && cell.pending.size === 0) destroy(cell, 'max_requests');
  } else if (m.t === 'call' && cell.pending.has(m.req)) {
    // attach the session from the shard's own assignment info, not from a value the cell claims; the app attaches the
    // capability for that request (capabilities never enter the shard)
    try {
      send({ t: 'call', id: m.id, req: m.req, session: cell.session, op: m.op, args: m.args });
    } catch {
      cell.worker.postMessage({ t: 'ret', id: m.id, ok: false, status: 400, error: 'arguments are not JSON' });
    }
  } else if (m.t === 'call') {
    cell.worker.postMessage({ t: 'ret', id: m.id, ok: false, status: 403, error: 'request_not_pending' });
  }
}

function evictIdle() {
  for (const cell of cells.values()) {
    if (cell.pending.size === 0) {
      destroy(cell, 'evicted');
      return true;
    }
  }
  return false;
}

process.on('message', (frame) => {
  if (!channel.established) {
    if (frame?.t !== 'hello') process.exit(70);
    channel.establish(frame.pub);
    refillWarm(); // the first cells are created only now
    send({ t: 'ready' });
    return;
  }
  let m;
  try {
    m = channel.open(frame);
  } catch {
    process.exit(70); // tampered channel: nothing on it can be trusted any more
  }
  if (!m || typeof m !== 'object') return;
  if (m.t === 'req') {
    let cell = cells.get(m.session);
    if (!cell) {
      if (cells.size >= cfg.maxCells && !evictIdle()) return send({ t: 'res', id: m.id, ok: false, status: 503 });
      cell = assign(m.session);
    }
    cell.pending.add(m.id);
    cell.requests++;
    cell.lastUsed = Date.now();
    cell.worker.postMessage({ t: 'req', id: m.id, payload: m.payload });
  } else if (m.t === 'ret') {
    cells.get(m.session)?.worker.postMessage({ t: 'ret', id: m.id, ok: m.ok, value: m.value, status: m.status, error: m.error });
  } else if (m.t === 'kill') {
    const cell = cells.get(m.session);
    if (cell) destroy(cell, m.reason ?? 'killed');
  } else if (m.t === 'ping') send({ t: 'pong' });
});

// Watchdog: measures per-cell off-heap memory (Buffer/ArrayBuffer) that the heap cap (resourceLimits) misses, and terminates only cells over the limit.
// Cells cannot disable this watchdog (it runs on the shard main thread).
const watchdog = setInterval(async () => {
  const now = Date.now();
  for (const cell of cells.values()) {
    if (cell.pending.size === 0 && now - cell.lastUsed > cfg.idleMs) {
      destroy(cell, 'idle');
      continue;
    }
    try {
      const s = await cell.worker.getHeapStatistics();
      if (s.external_memory > cfg.externalMemoryMb * MB) destroy(cell, 'external_memory');
    } catch {
      /* already terminated */
    }
  }
}, cfg.watchdogMs);
watchdog.unref();

process.send({ t: 'hello', pub: channel.publicKey });
