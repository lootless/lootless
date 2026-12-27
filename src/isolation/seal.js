// Cell (worker isolate) seal.
// A cell is a thread in a shared process, so process-wide APIs could affect other users' cells.
// Seal what the Node permission model does not block, before user code loads.
//
// ⚠ This is a denylist. If a new Node version adds a process-wide API, it becomes a hole.
//   So the "API surface audit" in test/cells.test.js compares every API visible in a cell against a snapshot
//   and fails if an unreviewed API appears. When changing this file, review that snapshot too.
//
// This module does not statically import the modules it seals (so ESM namespaces do not capture pre-seal values).
import { fileURLToPath } from 'node:url';
import { sealShared } from './seal-shared.js';
import { compressHere, forgiveScopes, hideClass, queueJobs, sealInternals } from './seal-internals.js';

export const DENY = Object.freeze({
  // Cross-thread channels: cells of different users share a shard process. BroadcastChannel and postMessageToThread
  // let a stored payload in a victim's cell hand data to an attacker's cell on the same shard (reproduced), and
  // locks.query() exposes lock names held by other cells.
  'node:worker_threads': ['Worker', 'BroadcastChannel', 'postMessageToThread', 'locks'], // nested workers: escape the cell's memory cap
  'node:v8': ['setFlagsFromString', 'writeHeapSnapshot', 'getHeapSnapshot', 'setHeapSnapshotNearHeapLimit', 'setHeapProfileNearHeapLimit', 'startHeapProfile', 'startCpuProfile'], // process-wide V8 flags, heap dumps; profilers keep their samples outside the heap the cell is held to
  'node:os': ['setPriority', 'userInfo', 'networkInterfaces', 'hostname'], // changing host priority, exposing host info
  'node:trace_events': ['createTracing'],
  'node:inspector': ['Session', 'open', 'close', 'url', 'waitForDebugger'], // already blocked by the permission model; defense in depth
  'node:sqlite': ['DatabaseSync', 'StatementSync', 'Database', 'Statement', 'Session', 'backup'], // in-memory DB is off-heap memory the watchdog cannot see (300MB measured)
  'node:wasi': ['WASI'],
  'node:cluster': ['fork', 'setupPrimary', 'setupMaster'],
  'node:module': ['register', 'registerHooks'],
  'node:child_process': ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork', '_forkChild', 'ChildProcess'], // ChildProcess: a handle that was never started signals whatever number is in its memory (measured on Node 22.19: the app's process group)
  // creating a new context (realm) would yield pre-seal WebAssembly/SharedArrayBuffer again
  'node:vm': ['createContext', 'runInNewContext', 'runInContext', 'compileFunction', 'createScript', 'Script', 'SourceTextModule', 'SyntheticModule', 'measureMemory'],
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
    // listed as before: what the API surface audit sees is what Node shows
    Object.defineProperty(obj, name, { value, writable: false, configurable: false, enumerable: Object.getOwnPropertyDescriptor(obj, name)?.enumerable ?? true });
  } catch (e) {
    // if sealing fails, the cell does not start (fail closed)
    throw new Error(`[lootless] failed to seal ${name}: ${e.message}`);
  }
}

/** Replace functions of a built-in module; only existing ones (creating missing names would grow the API surface). */
function sealModule(mod, names = DENY[mod]) {
  let m;
  try {
    m = process.getBuiltinModule(mod);
  } catch {
    return; // module that cannot be loaded in a worker at all (e.g. trace_events) -> user code cannot reach it either
  }
  if (!m) return; // switched off (--no-experimental-sqlite)
  // if a name appears later, the surface audit catches it
  for (const name of names) if (name in m) lock(m, name, denied(`${mod}.${name}`));
}

function sealProcessObject() {
  for (const name of PROCESS_DENY) {
    if (!(name in process)) continue;
    // report is an object, not a function, so replace it with a sealed object of the same shape
    const value = name === 'report'
      ? Object.freeze({ getReport: denied('process.report.getReport'), writeReport: denied('process.report.writeReport') })
      : denied(`process.${name}`);
    lock(process, name, value);
  }
}

/** What answers whether a file exists, or where a package is, without asking the permission model. */
function sealLookups() {
  const module = process.getBuiltinModule('node:module');
  for (const name of ['_stat', 'findPackageJSON']) if (name in module) lock(module, name, denied(`node:module.${name}`));
}

/**
 * A process tier sandbox: what the permission model does not cover. A signal to the parent, which runs as the same
 * user, ends the sandbox host (SIGKILL) or opens the app's debugger (SIGUSR1); node:sqlite reads and writes any file, and V8's
 * flags name files to write a function's source to; setPriority slows the parent down.
 */
export function sealProcess() {
  sealInternals();
  sealProcessObject();
  for (const mod of ['node:sqlite', 'node:trace_events', 'node:inspector', 'node:v8', 'node:child_process', 'node:cluster']) sealModule(mod);
  sealModule('node:os', ['setPriority']);
  sealLookups();
  process.getBuiltinModule('node:module').syncBuiltinESMExports();
}

/**
 * Gives the network permission back, for good: sockets, pipes, and DNS are then refused by Node itself, and the pipe
 * already open to the parent goes on. Node 26 has that permission; 22 and 24 do not (there the sandbox host's container
 * refuses the network). Each thread has its own copy, so the shard and every cell do this.
 */
export function leaveNetwork() {
  if (!process.permission?.has('net')) return;
  process.permission.drop('net');
  if (process.permission.has('net')) throw new Error('[lootless] the network permission could not be given back');
}

/** memoryMb: the most one call may take outside the heap (cells.externalMemoryMb). */
export function sealCell({ wasm = false, memoryMb = 64 } = {}) {
  const builtin = process.getBuiltinModule.bind(process);
  const binding = sealInternals();
  queueJobs(binding);
  forgiveScopes(binding, builtin('node:async_hooks'));
  compressHere(binding);
  hideClass(binding, 'fs', 'FileHandle'); // new FileHandle(n) is descriptor n of the whole shard
  const { read, late } = sealShared(builtin, { memory: memoryMb * 2 ** 20 });
  leaveNetwork();
  // WebAssembly memory is outside the V8 heap, so the heap cap does not apply (1GB allocation measured). Disabled by default.
  if (!wasm) lock(globalThis, 'WebAssembly', undefined);
  const refusesWasm = !wasm;
  const registerHooks = builtin('node:module').registerHooks;
  registerHooks({
    // by whatever name and from whatever loader, a built-in module is sealed before it is handed over
    resolve(specifier, context, next) {
      const resolved = next(specifier, context);
      late(resolved.url);
      return resolved;
    },
    load(url, context, next) {
      // Node would read the file through a descriptor of fs's own functions, which a cell does not have
      const file = url[0] === 'f' && url[1] === 'i' && url[2] === 'l' && url[3] === 'e' && url[4] === ':';
      const loaded = next(url, file && context.format !== 'commonjs' ? { ...context, source: read(fileURLToPath(url)) } : context);
      // an imported wasm module (a data:application/wasm URL is enough) brings its memory, and with it the constructors
      if (refusesWasm && loaded.format === 'wasm') throw Object.assign(new Error('WebAssembly modules are denied inside a lootless cell'), { code: 'ERR_ACCESS_DENIED' });
      return loaded;
    },
  });
  // a script made by other means runs in no new context either
  const { Script } = process.getBuiltinModule('node:vm');
  for (const name of ['runInNewContext', 'runInContext']) lock(Script.prototype, name, denied(`vm.Script.${name}`));
  for (const mod of Object.keys(DENY)) sealModule(mod);
  sealProcessObject();
  sealLookups();
  lock(process, 'getBuiltinModule', function getBuiltinModule(id) {
    late(id);
    return builtin(id);
  });
  // writing process.title: changes the process name visible to the OS (violates the black-box principle)
  lock(process, 'title', 'lootless-cell');
  // cells do not need shared memory (a cross-thread sharing channel + high-resolution timer)
  lock(globalThis, 'SharedArrayBuffer', undefined);
  lock(globalThis, 'BroadcastChannel', undefined);
  if (globalThis.navigator && 'locks' in globalThis.navigator) lock(globalThis.navigator, 'locks', undefined);
  // also update already-created built-in ESM namespaces to the sealed values
  process.getBuiltinModule('node:module').syncBuiltinESMExports();
}
