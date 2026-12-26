// Shard process: an OS process hosting cells (worker isolates) for multiple users.
// Run conditions (see cells.js): --permission (+ --allow-worker, read-only code directories), no env, heap cap,
// WebAssembly disabled by the cell seal (can be allowed via option).
//
// Trust boundary: cells are untrusted. The shard is one level further in than cells, but the host does not fully trust the shard either
// (the host checks that a session the shard claims is actually assigned to that shard).
import './link.js';
import { Worker } from 'node:worker_threads';
import { randomBytes } from 'node:crypto';
import { sanitizeLogText } from './util.js';
import { SecureChannel } from './channel.js';
import { sealInternals } from './seal-internals.js';

const KEEP_ENV = new Set(['SystemRoot', 'SYSTEMROOT', 'windir']);
for (const k of Object.keys(process.env)) if (!KEEP_ENV.has(k)) delete process.env[k];

// cells send plain data: an object that names a class of Node's to be made here is none
sealInternals({ clones: 'none' });
// A cell has the port on which its thread talks to the Worker object here. What Node does not expect on it, it answers
// with an assertion in this thread, which every cell of the shard would share.
const internalMessage = Object.getOwnPropertySymbols(Worker.prototype).find((s) => s.description === 'kOnMessage');
if (!internalMessage) throw new Error('[lootless] failed to seal the port of a cell');
const onInternalMessage = Worker.prototype[internalMessage];
Worker.prototype[internalMessage] = function (m) {
  const cell = byWorker.get(this);
  if (cell?.dead) return;
  try {
    if (cell && !expected(cell, m)) return destroy(cell, 'flood');
    return onInternalMessage.call(this, m);
  } catch {
    if (cell) destroy(cell, 'flood');
  }
};
/**
 * Whether a message on that port is one that Node's own side of the thread sends. Output past what is logged is cut
 * here (each piece is work for this thread), and a cell that sends more pieces than a program writes is ended.
 */
function expected(cell, m) {
  if (m.type !== 'stdioPayload') return ++cell.internal <= MAX_JUNK;
  const { chunks } = m;
  if (Object.keys(m).length !== 3 || !Array.isArray(chunks)) return false;
  const now = performance.now();
  if (now - cell.outputFrom > 1_000) {
    cell.outputFrom = now;
    cell.output = 0;
  }
  cell.output += chunks.length + 1;
  if (cell.output > MAX_OUTPUT) return false;
  for (const c of chunks) if (typeof c?.chunk !== 'string' && !(c?.chunk instanceof Uint8Array) || (typeof c.encoding !== 'string' && c.encoding !== undefined && c.encoding !== null)) return false;
  // one goes on, so that the cell's stream does
  chunks.length = Math.min(chunks.length, Math.max(1, cell.logLeft));
  return true;
}

const handlerUrl = process.argv[2];
const cfg = JSON.parse(process.argv[3]);
const CELL_RUNTIME = new URL('./cell-runtime.js', import.meta.url);
const MB = 2 ** 20;
/** A cell that was ended and is still there after this long is held by one native call (pbkdf2Sync), which nothing interrupts. */
const STUCK_MS = 3_000;
/** Cells of several users that are late together, or a slow thread pool, say that no call of this cell holds it: it has this long. */
const STUCK_TOGETHER_MS = 15_000;
/** From here on the end of a cell is late: it takes some 10 ms, and 250 on a machine whose processors are all busy. */
const LATE_MS = 1_000;
/** A small job given to the thread pool that all cells share comes back in no time, unless the pool is held. */
const POOL_MS = 5_000;
/** From here on the pool is slow. A cell that has a job in it cannot end before that job had its turn. */
const POOL_SLOW_MS = 500;
/** One user has at most this many threads that go on after their cells were ended; then no new cell until one is gone. */
const MAX_LATE = 2;
/** Broker calls of one cell passed on at once and per second; more wait here. A cell that has more waiting than WAITING, or sends what is no message, is ended. */
const CALLS = Object.freeze({ burst: 1_000, perSecond: 1_000, bytesPerSecond: 32 * MB });
const WAITING = Object.freeze({ calls: 10_000, bytes: 64 * MB });
const MAX_JUNK = 100;
/** Pieces of output of one cell in a second. */
const MAX_OUTPUT = 1_000_000;
/** Results longer than this leave one after another: together they would be more than the app is given time to read. */
const LONG = 1 * MB;
/** The longest result, as JSON text: what the channel takes at most. */
const MOST_RESULT = 12 * MB;
/** What the process holds without any cell, and what each cell takes besides what its own figures say. */
const BASE_BYTES = 128 * MB;
const CELL_BYTES = 10 * MB;
/** What a cell has outside its heap without having done anything (3 to 4 MB), and some more: cells below it are not counted, however many there are. */
const HOLDS = 8 * MB;
/** An app of an earlier version, or one that leaves the default, does not send it. */
const MAX_HELD = (cfg.shardExternalMemoryMb ?? 512) * MB;

/** session → cell (assigned cell) */
const cells = new Map();
const byWorker = new WeakMap();
/** Pre-warmed unassigned cells: already sealed with handlers loaded. Once assigned, never reused for another user. */
const warm = [];
let cellSeq = 0;

// Cells can read and write the descriptor of the pipe to the app directly (shared fd table), so everything on it is encrypted
// and authenticated. The handshake completes before any cell exists. See channel.js.
const channel = new SecureChannel('shard');

function send(m, written) {
  if (channel.established) process.send(channel.seal(m), written);
}

let lane = Promise.resolve();
/** A result, at once or, when it is long, after the long ones before it have left. */
function sendResult(cell, m, length) {
  if (length < LONG) return send(m);
  if (cell.long + length > WAITING.bytes) return send({ t: 'res', id: m.id, ok: false, status: 503 });
  cell.long += length;
  lane = lane.then(() => new Promise((resolve) => {
    try {
      send(m, resolve);
    } catch {
      send({ t: 'res', id: m.id, ok: false, status: 500 });
      resolve();
    }
  })).then(() => { cell.long -= length; });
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
    workerData: { handlerUrl, wasm: cfg.wasm === true, memoryMb: cfg.externalMemoryMb },
    env: {},
    resourceLimits: { maxOldGenerationSizeMb: cfg.cellMemoryMb, maxYoungGenerationSizeMb: 8, stackSizeMb: 4 },
    stdout: true,
    stderr: true,
  });
  const cell = {
    id: ++cellSeq, session: null, user: null, worker, pending: new Set(), requests: 0, lastUsed: Date.now(), logLeft: cfg.logBytes, dead: false,
    first: Infinity, // the first request it was given: answers to earlier ones are another cell's
    calls: [], callBytes: 0, room: CALLS.burst, roomBytes: CALLS.bytesPerSecond, filled: performance.now(), timer: null, junk: 0, long: 0, internal: 0, output: 0, outputFrom: 0, failed: false,
    memory: 0, external: 0, measuring: 0, ended: 0, bad: false,
  };
  byWorker.set(worker, cell);
  for (const stream of [worker.stdout, worker.stderr]) {
    stream.on('data', (c) => log(cell, c));
    stream.on('error', () => destroy(cell, 'flood')); // not text: written by hand
  }
  worker.on('messageerror', () => destroy(cell, 'flood')); // an object that is not plain data
  worker.on('message', (m) => onCellMessage(cell, m));
  // uncaught exception/OOM -> 'exit' follows. Keep the reason for diagnostics (attacker-controlled string, so sanitize and limit length)
  worker.on('error', (e) => {
    if (cell.failed) return destroy(cell, 'flood'); // a thread fails once
    cell.failed = true;
    send({ t: 'log', line: `[cell#${cell.id}] crashed: ${sanitizeLogText(`${text(e?.code)} ${text(e?.message ?? e)}`).slice(0, 300)}` });
  });
  worker.on('exit', () => destroy(cell, 'exited'));
  return cell;
}

function assign(session, user) {
  let cell;
  while ((cell = warm.shift()) && cell.dead);
  cell ??= createCell();
  cell.session = session;
  cell.user = user;
  cell.lastUsed = Date.now();
  cells.set(session, cell);
  setImmediate(refillWarm);
  return cell;
}

function refillWarm() {
  while (warm.length < cfg.warmCells && cells.size + warm.length < cfg.maxCells) warm.push(createCell());
}

/** Cells that were ended and are still there. */
const ending = new Set();
/** user → when a cell of theirs that was late was gone. */
const lately = new Map();
let stuck = false; // whether the app was told of one

/**
 * Whether the ends of other users' cells are late too, as many users as this one has such cells. Users, not sessions: a
 * fresh sandbox has a session of its own for every request.
 */
function lateTogether({ user }) {
  const now = performance.now();
  const others = new Set();
  let own = 0;
  for (const [who, at] of lately) if (who !== user && now - at < STUCK_MS) others.add(who);
  for (const cell of ending) {
    if (now - cell.ended < LATE_MS) continue;
    if (cell.user === user) own++;
    else others.add(cell.user);
  }
  return others.size > 0 && others.size >= own;
}

function lookAtEnd(cell) {
  // this thread may have been busy itself: then the news that it is gone is read first
  setTimeout(() => {
    if (!ending.has(cell)) return;
    if (performance.now() - cell.ended < STUCK_TOGETHER_MS && (poolSlow() || lateTogether(cell))) return lookAtEnd(cell);
    ending.delete(cell);
    stuck = true;
    send({ t: 'stuck', session: cell.session, more: othersLate() });
  }, 200).unref();
}

/** The app ends the shard after a report, but not before it is known of the other late cells whether they are held too. */
function othersLate() {
  const now = performance.now();
  for (const cell of ending) if (now - cell.ended >= LATE_MS) return true;
  return false;
}

function gone(cell) {
  if (!ending.delete(cell)) return;
  const now = performance.now();
  if (now - cell.ended >= LATE_MS) {
    for (const [who, at] of lately) if (now - at >= STUCK_MS) lately.delete(who);
    lately.set(cell.user, now);
  }
  if (stuck && !othersLate()) send({ t: 'judged' });
}

/** Whether a user's ended cells still hold as many threads as one user may. */
function holdsThreads(user, session) {
  if (session.startsWith('transform:')) return false; // all calls of a transformer have the same user
  const now = performance.now();
  let n = 0;
  for (const cell of ending) if (cell.user === user && (cell.bad || now - cell.ended >= LATE_MS)) n++;
  return n >= MAX_LATE;
}

/** Ends that say that the cell may be held. The others are ended while they do nothing. */
const BAD = new Set(['flood', 'timeout', 'external_memory', 'unresponsive']);

function destroy(cell, reason) {
  if (cell.dead) return;
  cell.dead = true;
  const w = warm.indexOf(cell);
  if (w !== -1) warm.splice(w, 1);
  if (cell.session !== null && cells.get(cell.session) === cell) cells.delete(cell.session);
  clearTimeout(cell.timer);
  cell.calls = [];
  // the app stops giving this session cells, and work to this shard
  if (cell.session !== null) {
    cell.ended = performance.now();
    cell.bad = BAD.has(reason);
    ending.add(cell);
    setTimeout(lookAtEnd, STUCK_MS, cell).unref();
  }
  cell.worker.terminate().catch(() => {}).finally(() => gone(cell));
  for (const id of cell.pending) send({ t: 'res', id, ok: false, status: 503 });
  cell.pending.clear();
  if (cell.session !== null) send({ t: 'cell-exit', session: cell.session, reason });
}

function onCellMessage(cell, m) {
  if (cell.dead) return;
  const call = m?.t === 'call';
  // sent back to the cell below: anything but a number (a port that came with the message) could not be, and thrown
  // here it ends the shard
  const known = call ? Number.isSafeInteger(m.id) && Number.isSafeInteger(m.req) && typeof m.op === 'string' && typeof m.json === 'string'
    : m?.t === 'res' && cell.pending.has(m.id) && (m.ok !== true || typeof m.json === 'string');
  if (!known) {
    if (++cell.junk > MAX_JUNK) destroy(cell, 'flood');
    return;
  }
  if (m.t === 'res' && cell.pending.has(m.id)) {
    cell.pending.delete(m.id);
    cell.lastUsed = Date.now();
    // the value comes as text, made by the cell: an object is not walked here. A small message can hold one that is large
    // as JSON (a Buffer), or that takes this thread, which all cells share, minutes to go through. Nor is the text read:
    // it may be nested deeper than this thread's stack, or be many times its length as objects. The app reads it
    try {
      const { json } = m;
      const status = Number.isInteger(m.status) ? m.status : undefined;
      const error = typeof m.error === 'string' ? m.error.slice(0, 200) : undefined;
      if (m.ok !== true) send({ t: 'res', id: m.id, ok: false, status, error });
      else if (json.length > MOST_RESULT) send({ t: 'res', id: m.id, ok: false, status: 500, error: 'the result is too large' });
      else sendResult(cell, { t: 'res', id: m.id, ok: true, json }, json.length);
    } catch {
      send({ t: 'res', id: m.id, ok: false, status: 500 });
    }
    if (cell.requests >= cfg.maxRequests && cell.pending.size === 0) destroy(cell, 'max_requests');
  } else if (call) queueCall(cell, m);
}

const answer = (cell, m, status, error) => cell.worker.postMessage({ t: 'ret', id: m.id, req: m.req, ok: false, status, error });

/** One cell's calls take their share of the app's time and of this thread's, whatever it sends. */
function queueCall(cell, m) {
  const { length } = m.json;
  if (length > cfg.maxMessageBytes) return answer(cell, m, 413, 'denied');
  if (m.op.length > 256) return answer(cell, m, 403, 'unknown_op');
  cell.calls.push({ m: { id: m.id, req: m.req, op: m.op, json: m.json }, length });
  cell.callBytes += length;
  if (cell.calls.length > WAITING.calls || cell.callBytes > WAITING.bytes) return destroy(cell, 'flood');
  if (!cell.timer) passCalls(cell);
}

function passCalls(cell) {
  cell.timer = null;
  const now = performance.now();
  const s = (now - cell.filled) / 1_000;
  cell.filled = now;
  cell.room = Math.min(CALLS.burst, cell.room + s * CALLS.perSecond);
  cell.roomBytes = Math.min(CALLS.bytesPerSecond, cell.roomBytes + s * CALLS.bytesPerSecond);
  let n = 0;
  while (n < cell.calls.length && cell.room >= 1 && cell.roomBytes > 0) {
    const { m, length } = cell.calls[n++];
    cell.room--;
    cell.roomBytes -= length;
    cell.callBytes -= length;
    // the session comes from the shard's own assignment info, not from a value the cell claims; the app attaches the
    // capability for that request (capabilities never enter the shard)
    if (cell.pending.has(m.req)) send({ t: 'call', id: m.id, req: m.req, session: cell.session, op: m.op, json: m.json });
    else answer(cell, m, 403, 'request_not_pending');
  }
  cell.calls.splice(0, n);
  if (cell.calls.length > 0) cell.timer = setTimeout(passCalls, 20, cell);
}

/**
 * A cell that has answered keeps the buffers it is done with until V8 collects, 5 to 30 seconds later when the cell does
 * nothing more. Many cells in that time hold more than the machine has, and then every cell of the shard is late: past
 * the limit some are ended, and their users get a new one with their next request. Only cells that hold more than an
 * equal share are, those idle longest first: a few that hold much do not cost the others theirs. Cells at work do not
 * count: they cannot be ended here, and the idle ones would pay for them.
 */
let evicted = 0; // not yet reported
function freeIdle() {
  let held = 0;
  const idle = [];
  for (const cell of cells.values()) {
    if (cell.pending.size > 0 || cell.external < HOLDS) continue;
    held += cell.external;
    idle.push(cell);
  }
  if (held <= MAX_HELD) return;
  idle.sort((a, b) => a.lastUsed - b.lastUsed);
  while (held > MAX_HELD) {
    // one of them holds as much as the average, which is above the share
    const share = MAX_HELD / idle.length;
    const [cell] = idle.splice(idle.findIndex((c) => c.external > share), 1);
    held -= cell.external;
    destroy(cell, 'evicted');
    if (evicted++ === 0) setTimeout(() => {
      send({ t: 'evicted', cells: evicted });
      evicted = 0;
    }, 1_000).unref();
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
      const user = String(m.payload?.user?.id);
      if (holdsThreads(user, m.session)) return send({ t: 'res', id: m.id, ok: false, status: 503 });
      if (cells.size >= cfg.maxCells && !evictIdle()) return send({ t: 'res', id: m.id, ok: false, status: 503 });
      cell = assign(m.session, user);
    }
    cell.pending.add(m.id);
    if (cell.first === Infinity) cell.first = m.id;
    cell.requests++;
    cell.lastUsed = Date.now();
    cell.worker.postMessage({ t: 'req', id: m.id, payload: m.payload });
  } else if (m.t === 'ret') {
    // an answer for a cell that is gone is not one for the cell that took its place, whose calls have the same numbers
    const cell = cells.get(m.session);
    if (cell && m.req >= cell.first) cell.worker.postMessage({ t: 'ret', id: m.id, req: m.req, ok: m.ok, value: m.value, status: m.status, error: m.error });
  } else if (m.t === 'kill') {
    const cell = cells.get(m.session);
    if (cell) destroy(cell, m.reason ?? 'killed');
  } else if (m.t === 'ping') send({ t: 'pong' });
});

// Watchdog: measures per-cell off-heap memory (Buffer/ArrayBuffer) that the heap cap (resourceLimits) misses, and terminates only cells over the limit.
// Cells cannot disable this watchdog (it runs on the shard main thread). Each cell is asked on its own: one that is
// inside a native call answers late, and holds up no other's.
async function measure(cell) {
  if (cell.dead) return;
  if (cell.measuring) {
    // it has answered its requests and is inside a native call: no time limit of a request ends it
    const since = cell.measuring;
    if (cell.pending.size === 0 && performance.now() - since > STUCK_MS) {
      // this thread may have been busy itself: the answer, if there is one, is read first
      setTimeout(() => { if (cell.measuring === since && cell.pending.size === 0) destroy(cell, 'unresponsive'); }, 200).unref();
    }
    return;
  }
  cell.measuring = performance.now();
  try {
    const s = await cell.worker.getHeapStatistics();
    cell.memory = s.total_heap_size + s.external_memory + s.malloced_memory;
    cell.external = s.external_memory;
    if (s.external_memory > cfg.externalMemoryMb * MB) destroy(cell, 'external_memory');
  } catch {
    /* already terminated */
  }
  cell.measuring = 0;
}

/**
 * What the cells hold together and no figure names: messages waiting in a port, Blobs, keys, a thread of the pool. It
 * cannot be laid at one cell's door from here, so the shard says that it is held; the app ends it and splits its
 * sessions up, as after a crash, until the one is found.
 */
let asked = 0; // when the pool was given its job
let slowAt = -Infinity; // when it last took long over one
const poolSlow = () => performance.now() - slowAt < STUCK_MS || (asked !== 0 && performance.now() - asked > POOL_SLOW_MS);
let heavy = 0; // checks in a row over the limit
let told = false;
function watchProcess() {
  if (cells.size === 0 || told) return;
  const now = performance.now();
  if (asked === 0) {
    asked = now;
    randomBytes(1, () => {
      if (performance.now() - asked > POOL_SLOW_MS) slowAt = performance.now();
      asked = 0;
    });
  } else if (now - asked > POOL_MS) {
    // this thread may have been busy itself: the answer, if there is one, is read first
    const since = asked;
    setTimeout(() => { if (asked === since) held('thread_pool'); }, 200);
  }
  let known = BASE_BYTES + (cells.size + warm.length + ending.size) * CELL_BYTES;
  for (const cell of cells.values()) known += cell.memory;
  for (const cell of warm) known += cell.memory;
  for (const cell of ending) known += cell.memory;
  heavy = process.memoryUsage.rss() - known > cfg.nativeMemoryMb * MB ? heavy + 1 : 0;
  if (heavy >= 3) held('memory');
}
function held(what) {
  if (told) return;
  told = true;
  send({ t: 'held', what });
}

const watchdog = setInterval(() => {
  const now = Date.now();
  for (const cell of cells.values()) {
    if (cell.pending.size === 0 && now - cell.lastUsed > cfg.idleMs) destroy(cell, 'idle');
    else measure(cell);
  }
  freeIdle();
}, cfg.watchdogMs);
watchdog.unref();
setInterval(watchProcess, 500).unref();

process.send({ t: 'hello', pub: channel.publicKey });
