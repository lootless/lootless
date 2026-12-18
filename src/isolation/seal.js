// Cell (worker isolate) seal.
// A cell is a thread in a shared process, so process-wide APIs could affect other users' cells.
// Seal what the Node permission model does not block, before user code loads.
//
// ⚠ This is a denylist. If a new Node version adds a process-wide API, it becomes a hole.
//   So the "API surface audit" in test/cells.test.js compares every API visible in a cell against a snapshot
//   and fails if an unreviewed API appears. When changing this file, review that snapshot too.
//
// This module does not statically import the modules it seals (so ESM namespaces do not capture pre-seal values).

export const DENY = Object.freeze({
  // Cross-thread channels: cells of different users share a shard process. BroadcastChannel and postMessageToThread
  // let a stored payload in a victim's cell hand data to an attacker's cell on the same shard (reproduced), and
  // locks.query() exposes lock names held by other cells.
  'node:worker_threads': ['Worker', 'BroadcastChannel', 'postMessageToThread', 'locks'], // nested workers: escape the cell's memory cap
  'node:v8': ['setFlagsFromString', 'writeHeapSnapshot', 'getHeapSnapshot', 'setHeapSnapshotNearHeapLimit'], // process-wide V8 flags, heap dumps
  'node:os': ['setPriority', 'userInfo', 'networkInterfaces', 'hostname'], // changing host priority, exposing host info
  'node:trace_events': ['createTracing'],
  'node:inspector': ['Session', 'open', 'close', 'url', 'waitForDebugger'], // already blocked by the permission model; defense in depth
  'node:sqlite': ['DatabaseSync', 'StatementSync', 'Session', 'backup'], // in-memory DB is off-heap memory the watchdog cannot see (300MB measured)
  'node:wasi': ['WASI'],
  'node:cluster': ['fork', 'setupPrimary', 'setupMaster'],
  'node:module': ['register', 'registerHooks'],
  'node:child_process': ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork'],
  // creating a new context (realm) would yield pre-seal WebAssembly/SharedArrayBuffer again
  'node:vm': ['createContext', 'runInNewContext', 'runInContext', 'compileFunction', 'Script', 'SourceTextModule', 'SyntheticModule', 'measureMemory'],
});

export const PROCESS_DENY = Object.freeze([
  'kill', // process.kill(process.pid): kills every cell in the same shard
  '_kill', // internal original of kill (measured: shard exits)
  'reallyExit', // exits the whole process (measured: shard exits)
  'execve', // replaces the process image
  '_rawDebug', // writes directly to stderr -> bypasses the per-cell log limit (measured: 1,303 lines)
  '_debugProcess',
  '_debugEnd',
  '_startProfilerIdleNotifier',
  '_stopProfilerIdleNotifier',
  // POSIX process identity changes: one cell could change the uid/gid of the whole shard (mostly unsupported in workers, but defense in depth)
  'setuid', 'setgid', 'seteuid', 'setegid', 'setgroups', 'initgroups',
  'loadEnvFile',
  'dlopen',
  'binding',
  '_linkedBinding',
  'report', // process report: host info such as native stacks and loaded libraries
  'setSourceMapsEnabled',
]);

function denied(name) {
  return function () {
    throw Object.assign(new Error(`${name} is denied inside a lootless cell`), { code: 'ERR_ACCESS_DENIED' });
  };
}

function lock(obj, name, value) {
  try {
    Object.defineProperty(obj, name, { value, writable: false, configurable: false, enumerable: true });
  } catch (e) {
    // if sealing fails, the cell does not start (fail closed)
    throw new Error(`[lootless] failed to seal ${name}: ${e.message}`);
  }
}

export function sealCell({ wasm = false } = {}) {
  // WebAssembly memory is outside the V8 heap, so the heap cap does not apply (1GB allocation measured). Disabled by default.
  if (!wasm) lock(globalThis, 'WebAssembly', undefined);
  for (const [mod, names] of Object.entries(DENY)) {
    let m;
    try {
      m = process.getBuiltinModule(mod);
    } catch {
      continue; // module that cannot be loaded in a worker at all (e.g. trace_events) -> user code cannot reach it either
    }
    // seal only existing properties (creating missing names would grow the API surface; if one appears later, the surface audit catches it)
    for (const name of names) if (name in m) lock(m, name, denied(`${mod}.${name}`));
  }
  for (const name of PROCESS_DENY) {
    if (!(name in process)) continue;
    // report is an object, not a function, so replace it with a sealed object of the same shape
    const value = name === 'report'
      ? Object.freeze({ getReport: denied('process.report.getReport'), writeReport: denied('process.report.writeReport') })
      : denied(`process.${name}`);
    lock(process, name, value);
  }
  // writing process.title: changes the process name visible to the OS (violates the black-box principle)
  lock(process, 'title', 'lootless-cell');
  // cells do not need shared memory (a cross-thread sharing channel + high-resolution timer)
  lock(globalThis, 'SharedArrayBuffer', undefined);
  lock(globalThis, 'BroadcastChannel', undefined);
  if (globalThis.navigator && 'locks' in globalThis.navigator) lock(globalThis.navigator, 'locks', undefined);
  // also update already-created built-in ESM namespaces to the sealed values
  process.getBuiltinModule('node:module').syncBuiltinESMExports();
}
