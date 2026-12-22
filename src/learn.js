// lootless-start --learn: run the app (or its tests) and write down what it uses beyond the defaults, for a proposed
// lootless.policy.json. Nothing is refused here: the permission model and V8's refusal are off while learning, so this
// runs only where an app may run unprotected (lootless-start refuses it with NODE_ENV=production). Each use is noted
// with where it came from (a package, or a file of the app and its line), and whether it happened while the process
// was handling an HTTP request: an entry seen only then may have been steered by a request, and the proposal says so.
//
// What is noted: files written (anywhere) and read (outside the project), native addons loaded, child processes and
// worker threads started, strings turned into code (Function, eval), __proto__ used, and outbound TCP and UDP
// destinations. Lines go to lootless-start on a pipe, each with the run's key (taken out of the environment here,
// before the app's first line), and lootless-start writes the proposal.
import { leaves } from './paths.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { packageFromPath } from './hints.js';

const fs = process.getBuiltinModule('node:fs');
const fsp = process.getBuiltinModule('node:fs/promises');
const net = process.getBuiltinModule('node:net');
const dgram = process.getBuiltinModule('node:dgram');
const http = process.getBuiltinModule('node:http');
const https = process.getBuiltinModule('node:https');
const childProcess = process.getBuiltinModule('node:child_process');
const workerThreads = process.getBuiltinModule('node:worker_threads');
const nodeModule = process.getBuiltinModule('node:module');

const SELF = fileURLToPath(import.meta.url);
// captured before any app code: a package that replaces them could otherwise name another package as the caller
const captureStackTrace = Error.captureStackTrace;
const vm = process.getBuiltinModule('node:vm');
const SRC = path.dirname(SELF);
const IMPORT = `--import=${import.meta.url}`;
const writeSync = fs.writeSync;
const MAX_LINES = 20_000;

export function installLearning({ fd, key, root }) {
  const seen = new Set();
  let lines = 0;
  const inRequest = new AsyncLocalStorage();
  // Fail safe: once the app has accepted a connection, anything may be a request's doing (a body read in a stream
  // event, a queue drained later, an upgrade, http2, a raw TCP server), so every use from then on is marked; only
  // what the app did before it took a connection is not
  let serving = false;

  // where a use came from: the first frame outside Lootless and Node, as a package name or the app's file:line
  const origin = () => {
    const prepare = Error.prepareStackTrace;
    const limit = Error.stackTraceLimit;
    let sites = [];
    try {
      const structured = (_, s) => s;
      Error.prepareStackTrace = structured;
      Error.stackTraceLimit = 30;
      // a getter-only prepareStackTrace ignores the assignment: then the stack is not trusted
      if (Error.prepareStackTrace !== structured) return { file: '(unknown: the stack is hooked)', line: null };
      const holder = {};
      Reflect.apply(captureStackTrace, Error, [holder, origin]);
      sites = holder.stack;
    } catch {
    } finally {
      Error.prepareStackTrace = prepare;
      Error.stackTraceLimit = limit;
    }
    for (const s of Array.isArray(sites) ? sites : []) {
      let file = s.getFileName?.();
      if (!file || file.startsWith('node:') || !(file.startsWith('file:') || path.isAbsolute(file))) continue;
      if (file.startsWith('file:')) {
        try {
          file = fileURLToPath(file);
        } catch {
          continue;
        }
      }
      if (file === SELF || path.dirname(file) === SRC) continue;
      const pkg = packageFromPath(file);
      if (pkg) return { package: pkg };
      const rel = path.relative(root, file);
      return { file: leaves(rel) ? file : rel.split(path.sep).join('/'), line: s.getLineNumber?.() ?? null };
    }
    return { file: '(unknown)', line: null };
  };

  const note = (kind, value) => {
    try {
      const from = origin();
      const request = inRequest.getStore() === true || serving;
      const id = `${kind}\u0000${value}\u0000${from.package ?? `${from.file}:${from.line}`}\u0000${request}`;
      if (seen.has(id) || lines >= MAX_LINES) return;
      seen.add(id);
      lines++;
      writeSync(fd, `${key}\t${JSON.stringify({ kind, value, from, request })}\n`);
    } catch {
      /* learning must not break the app */
    }
  };

  // ── HTTP requests: what happens while one is handled is marked ──
  for (const Server of [http.Server, https.Server]) {
    const emit = Server.prototype.emit;
    Server.prototype.emit = function (event, ...args) {
      if (event === 'connection' || event === 'secureConnection') serving = true;
      if (event === 'request') return inRequest.run(true, () => emit.call(this, event, ...args));
      return emit.call(this, event, ...args);
    };
  }
  // every server of every kind (http, https, http2, net) accepts through net.Server: the first connection starts
  // 'serving'
  const serverEmit = net.Server.prototype.emit;
  net.Server.prototype.emit = function (event, ...args) {
    if (event === 'connection' || event === 'secureConnection') serving = true;
    return serverEmit.call(this, event, ...args);
  };

  // ── Files: written anywhere, read outside the project ──
  const asPath = (p) => {
    try {
      if (typeof p === 'string') return path.resolve(p);
      if (p instanceof Uint8Array) return path.resolve(Buffer.from(p).toString());
      // a URL, or an object Node takes as one ({ href, protocol: 'file:' })
      if (p && typeof p === 'object' && String(p.protocol) === 'file:') return fileURLToPath(String(p.href));
      if (typeof p === 'number') return null; // a file descriptor: its open was noted
    } catch {}
    return null;
  };
  const outside = (p) => {
    const rel = path.relative(root, p);
    return leaves(rel);
  };
  const write = (p) => {
    const abs = asPath(p);
    if (abs) note('write', abs);
  };
  // a folder made: the folder itself is what the app writes (not its parent)
  const writeDir = (p) => {
    const abs = asPath(p);
    if (abs) note('writeDir', abs);
  };
  const read = (p) => {
    const abs = asPath(p);
    if (abs && outside(abs) && !abs.startsWith(SRC)) note('read', abs);
  };
  const writing = (flags) => {
    if (typeof flags === 'number') return (flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_TRUNC)) !== 0;
    return typeof flags === 'string' && /[wa+]/.test(flags);
  };
  const wrap = (target, name, before) => {
    const original = target[name];
    if (typeof original !== 'function') return;
    target[name] = function (...args) {
      before(args);
      return original.apply(this, args);
    };
  };
  const WRITE_FIRST = ['writeFile', 'appendFile', 'mkdtemp', 'rm', 'rmdir', 'unlink', 'truncate', 'utimes', 'lutimes', 'chmod', 'lchmod', 'chown', 'lchown'];
  const WRITE_SECOND = ['copyFile', 'cp', 'symlink', 'link'];
  const READ_FIRST = ['readFile', 'readdir', 'opendir', 'stat', 'lstat', 'access', 'readlink', 'realpath', 'exists'];
  for (const target of [fs, fsp]) {
    for (const base of WRITE_FIRST) for (const name of [base, `${base}Sync`]) wrap(target, name, (a) => write(a[0]));
    for (const base of WRITE_SECOND) for (const name of [base, `${base}Sync`]) wrap(target, name, (a) => write(a[1]));
    for (const base of READ_FIRST) for (const name of [base, `${base}Sync`]) wrap(target, name, (a) => read(a[0]));
    for (const name of ['open', 'openSync']) wrap(target, name, (a) => (writing(a[1]) ? write(a[0]) : read(a[0])));
    for (const name of ['mkdir', 'mkdirSync']) wrap(target, name, (a) => writeDir(a[0]));
    // a rename changes both folders: the one it leaves and the one it enters
    for (const name of ['rename', 'renameSync']) {
      wrap(target, name, (a) => {
        write(a[0]);
        write(a[1]);
      });
    }
  }
  wrap(fs, 'createWriteStream', (a) => write(a[0]));
  wrap(fs, 'createReadStream', (a) => read(a[0]));

  // ── Native addons, processes, workers ──
  wrap(process, 'dlopen', (a) => note('addon', String(a[1] ?? '')));
  for (const name of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork']) wrap(childProcess, name, (a) => note('childProcess', String(a[0] ?? '').slice(0, 200)));
  // what every function above ends in, for a ChildProcess made directly
  wrap(childProcess.ChildProcess.prototype, 'spawn', (a) => note('childProcess', String(a[0]?.file ?? '').slice(0, 200)));
  const Worker = workerThreads.Worker;
  workerThreads.Worker = class extends Worker {
    constructor(file, options) {
      note('worker', String(file instanceof URL ? file.href : file).slice(0, 300));
      // a worker learns too: it runs this module first (added to execArgv of its own, which would drop the inherited
      // --import), and gets the key its preload takes out of its environment before the worker's code runs
      const opts = { ...options };
      if (Array.isArray(opts.execArgv) && !opts.execArgv.includes(IMPORT)) opts.execArgv = [IMPORT, ...opts.execArgv];
      if (opts.env === workerThreads.SHARE_ENV) note('worker', 'a worker sharing the environment: not observed (SHARE_ENV)');
      else opts.env = { ...(opts.env ?? process.env), LOOTLESS_LEARN_KEY: key, LOOTLESS_LEARN_FD: String(fd), LOOTLESS_LEARN_ROOT: root };
      super(file, opts);
    }
  };

  // ── Code from strings: Function and its async and generator kinds, eval, vm ──
  const noteCode = (kind) => note('codeGeneration', kind);
  const observe = (Native, name) => {
    const Learned = function (...args) {
      noteCode(name);
      return Reflect.construct(Native, args, new.target ?? Native);
    };
    Object.defineProperty(Learned, 'name', { value: Native.name });
    Learned.prototype = Native.prototype;
    Object.defineProperty(Native.prototype, 'constructor', { value: Learned, writable: true, configurable: true, enumerable: false });
    return Learned;
  };
  globalThis.Function = observe(Function, 'Function');
  observe((async function () {}).constructor, 'AsyncFunction');
  observe(function* () {}.constructor, 'GeneratorFunction');
  observe((async function* () {}).constructor, 'AsyncGeneratorFunction');
  for (const name of ['runInThisContext', 'runInNewContext', 'runInContext', 'compileFunction']) wrap(vm, name, () => noteCode(`vm.${name}`));
  // lootless-ignore vm: learn mode observes the app's vm.Script and passes it on
  const Script = vm.Script;
  // lootless-ignore vm: the same, replaced by the observing subclass
  vm.Script = class extends Script {
    constructor(...args) {
      noteCode('vm.Script');
      super(...args);
    }
  };
  // lootless-ignore eval: learn mode observes the app's own eval and passes it on, as it would run without Lootless
  const nativeEval = globalThis.eval;
  // lootless-ignore eval: the same, the global binding replaced by the observing wrapper
  globalThis.eval = function (source) {
    if (typeof source === 'string') noteCode('eval');
    // lootless-ignore eval: indirect, as a call through globalThis.eval is
    return nativeEval(source);
  };

  // ── node:sqlite: a database opened is a use of it (the files are not listed: allow.sqlite is for all of them) ──
  try {
    const sqlite = process.getBuiltinModule('node:sqlite');
    const Database = sqlite?.DatabaseSync;
    if (typeof Database === 'function') {
      const Learned = new Proxy(Database, {
        construct(target, args, newTarget) {
          note('sqlite', String(args[0] ?? '').slice(0, 300));
          return Reflect.construct(target, args, newTarget);
        },
      });
      // Node 26 has the same class under two names
      for (const name of ['DatabaseSync', 'Database']) if (sqlite[name] === Database) sqlite[name] = Learned;
      Object.defineProperty(Database.prototype, 'constructor', { value: Learned, writable: true, configurable: true, enumerable: false });
    }
  } catch {}

  // ── node:ffi (Node 26): native code, which no policy entry allows ──
  const { emitWarning } = process;
  try {
    process.emitWarning = () => {}; // loading it warns that it is experimental: not what the app did
    const ffi = process.getBuiltinModule('node:ffi');
    process.emitWarning = emitWarning;
    if (ffi) {
      wrap(ffi, 'dlopen', (a) => note('ffi', String(a[0] ?? '').slice(0, 300)));
      const Library = ffi.DynamicLibrary;
      ffi.DynamicLibrary = new Proxy(Library, {
        construct(target, args, newTarget) {
          note('ffi', String(args[0] ?? '').slice(0, 300));
          return Reflect.construct(target, args, newTarget);
        },
      });
    }
  } catch {
    process.emitWarning = emitWarning;
  }

  // ── __proto__ ──
  const proto = Object.getOwnPropertyDescriptor(Object.prototype, '__proto__');
  if (proto?.get && proto.configurable) {
    Object.defineProperty(Object.prototype, '__proto__', {
      get() {
        note('proto', 'get');
        return proto.get.call(this);
      },
      set(v) {
        note('proto', 'set');
        return proto.set.call(this, v);
      },
      configurable: true,
      enumerable: false,
    });
  }

  // ── Outbound connections: TCP and UDP ──
  const connect = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function (...args) {
    try {
      let o = Array.isArray(args[0]) ? args[0][0] : args[0];
      if (o === null || typeof o !== 'object') o = typeof o === 'string' && !(Number(o) >= 0) ? { path: o } : { port: o, host: typeof args[1] === 'string' ? args[1] : 'localhost' };
      if (!o.path) note('egress', `${o.host ?? 'localhost'}:${o.port}`);
    } catch {}
    return connect.apply(this, args);
  };
  wrap(dgram.Socket.prototype, 'connect', (a) => note('egress', `${typeof a[1] === 'string' ? a[1] : 'localhost'}:${a[0]} (udp)`));
  wrap(dgram.Socket.prototype, 'send', (a) => {
    const long = Boolean(a[4] || (a[3] && typeof a[3] !== 'function'));
    const port = long ? a[3] : a[1];
    const host = long ? a[4] : a[2];
    if (port !== undefined && typeof port !== 'function') note('egress', `${typeof host === 'string' ? host : 'localhost'}:${port} (udp)`);
  });

  nodeModule.syncBuiltinESMExports();
}

// Installed only when lootless-start --learn preloads this module (it sets the key, which is taken out here)
const key = process.env.LOOTLESS_LEARN_KEY;
const fd = Number(process.env.LOOTLESS_LEARN_FD);
const root = process.env.LOOTLESS_LEARN_ROOT;
delete process.env.LOOTLESS_LEARN_KEY;
if (key && Number.isInteger(fd) && root) installLearning({ fd, key, root });
