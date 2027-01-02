// Worker threads under lootless-start: a worker is what allow.worker (or --allow-worker) grants, and no more.
//
// Node gives a worker the parent's permission model only when the worker inherits the parent's flags: a Worker given
// execArgv of its own (even []) starts without --permission, without V8's refusal of code from strings, and without
// the preload (Node's SECURITY.md lists this as intended: allow.worker trusts the code that creates workers). Here
// that code is any dependency, so a worker inherits the flags, always: execArgv is refused. The preload in a worker
// reads its policy and the folders the app may write from the worker's environment, which `env` sets: those values
// are the ones lootless-start gave the main thread, captured when this module loaded, whatever `env` says.
//
// A worker's code is also a file, as an app's other modules are: not a string (eval: true), not a data: or http: URL,
// and not a file in a directory the app may write. The options are copied once and the copy is checked and passed on,
// so an option read twice (a getter) cannot say one thing to the check and another to Node; what is passed on is frozen,
// with the file as a string, since Node can hand it to code of the app before it reads it. The worker sees to it as well
// that it starts from a file (src/worker-file.cjs). Installed from the app's
// first line by src/preload.js (with a policy that allows workers) and src/codegen-refusal.js (--allow-worker), and
// by lockdown at listen(). Applies to Worker as imported later and to named imports (synced); a reference taken
// before keeps the original.
import { leaves } from './paths.js';
import {
  ArrayPrototypeSome,
  ObjectFreeze,
  ObjectGetPrototypeOf,
  ObjectPreventExtensions,
  ObjectSetPrototypeOf,
  ReflectGetOwnPropertyDescriptor,
  SymbolFor,
  FileURLToPath,
  FsRealpathSyncNative,
  ObjectDefineProperty,
  ReflectApply,
  ReflectConstruct,
  ReflectOwnKeys,
  StringPrototypeSlice,
  StringPrototypeSplit,
  StringPrototypeStartsWith,
  RegExpPrototypeExec,
} from './primordials-core.js';
import { withHint, SEE } from './hints.js';

const workerThreads = process.getBuiltinModule('node:worker_threads');
const nodeModule = process.getBuiltinModule('node:module');
const path = process.getBuiltinModule('node:path');
const URLCtor = URL;
const hrefGetter = Object.getOwnPropertyDescriptor(URL.prototype, 'href').get;
/** The href of a URL, whatever the app made of URL.prototype. */
export const hrefOf = (url) => ReflectApply(hrefGetter, url, []);
/** Adds to the end of a list by definition: an assignment would ask a setter on Array.prototype. */
export const append = (list, value) => ObjectDefineProperty(list, list.length, { value, writable: true, enumerable: true, configurable: true });
const EventEmitter = process.getBuiltinModule('node:events');
const ObjectPrototype = Object.prototype;
const pathRelative = path.relative;
const pathResolve = path.resolve;
const DELIMITER = path.delimiter;

// what lootless-start gave this thread, before any app code ran (a worker's own copy comes from its parent's guard)
export const LAUNCH = Object.freeze({ policy: process.env.LOOTLESS_POLICY || '', writable: process.env.LOOTLESS_WRITABLE || '', nodeOptions: process.env.NODE_OPTIONS || '', gate: process.env.LOOTLESS_GATE || '', started: process.permission !== undefined });
// Under lootless-start, NODE_OPTIONS too: Node reads a worker's from its env, and --import data:... or --require there
// is code from a string, or from a folder the app may write, before the worker's first guard. And the compile cache and
// NODE_DEBUG (see bin/lootless-start.js).
const FIXED_ENV = LAUNCH.started ? /^(LOOTLESS_|NODE_OPTIONS$|NODE_DEBUG$|NODE_(DISABLE_)?COMPILE_CACHE$)/i : /^LOOTLESS_/i;
// Names that say what native code the process starts with, taken from the launch as well: a file in a folder the app may
// write is one of them.
const NATIVE_ENV = /^(LD_|DYLD_|OPENSSL_(CONF|MODULES|ENGINES)$|GCONV_PATH$)/i;
const NATIVE = [];
if (LAUNCH.started) for (const k of ReflectOwnKeys(process.env)) if (RegExpPrototypeExec(NATIVE_ENV, k)) NATIVE[NATIVE.length] = [k, process.env[k]];

const canonical = (p) => {
  try {
    return FsRealpathSyncNative(p);
  } catch {
    // Windows' other ways to write the same path
    return pathResolve(process.platform === 'win32' && RegExpPrototypeExec(/^[\\/]{2}[?.][\\/][a-z]:/i, p) ? StringPrototypeSlice(p, 4) : p);
  }
};
const inside = (p, d) => {
  const rel = pathRelative(d, p);
  return rel === '' || !leaves(rel);
};
// what Node reads of a worker's options
const OPTIONS = ['argv', 'env', 'eval', 'execArgv', 'name', 'resourceLimits', 'stderr', 'stdin', 'stdout', 'trackUnmanagedFds', 'transferList', 'workerData'];
/**
 * A worker's options as one plain copy, whatever was given: each read once, and none from Object.prototype, which Node
 * would ask again. Node reads a function's properties as an object's, and nothing of any other value.
 */
export function copyOptions(options) {
  const out = ObjectSetPrototypeOf({}, null);
  if (options === null || (typeof options !== 'object' && typeof options !== 'function')) return out;
  const own = ReflectOwnKeys(options);
  for (let i = 0; i < own.length; i++) out[own[i]] = options[own[i]];
  // inherited ones (a class's getters, Object.create(defaults)), by the names Node knows
  for (let from = ObjectGetPrototypeOf(options); from !== null && from !== ObjectPrototype; from = ObjectGetPrototypeOf(from)) {
    for (let i = 0; i < OPTIONS.length; i++) if (!(OPTIONS[i] in out) && ReflectGetOwnPropertyDescriptor(from, OPTIONS[i])) out[OPTIONS[i]] = options[OPTIONS[i]];
  }
  if (out.execArgv === null) out.execArgv = undefined; // the same to Node
  return out;
}
/** The folders the app may write, canonical. */
export function writableDirs() {
  const out = [];
  for (const p of StringPrototypeSplit(LAUNCH.writable, DELIMITER)) if (p) append(out, canonical(p));
  return out;
}
/** Whether a file is in a folder the app may write. */
export function inWritable(file, dirs = writableDirs()) {
  const f = canonical(file);
  return ArrayPrototypeSome(dirs, (d) => inside(f, d));
}

// registered keys: lootless-start may run one copy of Lootless and the app import another
const TAMED = SymbolFor('lootless.tamed');
const CARRY = SymbolFor('lootless.egress.carry');
/** Whether Worker is a worker guard's (lootless-start's or lockdown's). */
export const workersGuarded = () => workerThreads.Worker[TAMED] === true;
// the egress guard's options, once it is installed (src/egress.js): a worker starts with them, through the preload
// (LOOTLESS_EGRESS) under lootless-start, or through the guard's worker entry (withEntry adds it) otherwise. Fixed once
// set, on globalThis so that every copy of this module sees the same.
export function carryEgress(options, withEntry) {
  if (ReflectGetOwnPropertyDescriptor(globalThis, CARRY)) return;
  // options: a function, since listen() may still set the mode of a guard lootless-start installed
  ObjectDefineProperty(globalThis, CARRY, { value: ObjectFreeze({ options, withEntry }), writable: false, configurable: false, enumerable: false });
}
const carried = () => {
  const d = ReflectGetOwnPropertyDescriptor(globalThis, CARRY);
  return d ? d.value : null;
};
const refusal = (what, fix, see) => Object.assign(new Error(withHint(`[lootless] lockdown: ${what} is refused`, fix, see)), { code: 'ERR_LOOTLESS_LOCKDOWN' });
const define = (obj, name, value) => ObjectDefineProperty(obj, name, { value, writable: false, configurable: false, enumerable: false });

/**
 * The environment a worker, or a process the app forks (src/fork-guard.js), starts with: the one given, with
 * lootless-start's values put back.
 */
export function launchEnvironment(source) {
  // no prototype: Node reads inherited names too, and one on Object.prototype would come after this
  const out = ObjectSetPrototypeOf({}, null);
  for (const k of ReflectOwnKeys(source)) {
    // the environment is a list of name=value: a name that holds "=" sets another one. And __proto__ would give out names of its own
    if (typeof k !== 'string' || RegExpPrototypeExec(/[=\0]|^__proto__$/, k) || RegExpPrototypeExec(FIXED_ENV, k)) continue;
    if (LAUNCH.started && RegExpPrototypeExec(NATIVE_ENV, k)) continue;
    if (!ReflectGetOwnPropertyDescriptor(source, k)?.enumerable) continue; // as Node
    // as the text Node would make of it
    const value = source[k];
    out[k] = value === undefined ? value : `${value}`;
  }
  if (LAUNCH.started) {
    for (let i = 0; i < NATIVE.length; i++) out[NATIVE[i][0]] = NATIVE[i][1];
    if (LAUNCH.nodeOptions) out.NODE_OPTIONS = LAUNCH.nodeOptions;
    out.NODE_DISABLE_COMPILE_CACHE = '1';
  }
  if (LAUNCH.policy) out.LOOTLESS_POLICY = LAUNCH.policy;
  if (LAUNCH.writable) out.LOOTLESS_WRITABLE = LAUNCH.writable;
  if (LAUNCH.gate) out.LOOTLESS_GATE = LAUNCH.gate;
  return out;
}

/**
 * Guard new Worker(...). mode 'report' logs what would be refused (log(line)); the flags and the environment are
 * fixed in both modes, since they are not a refusal of the app's code but what keeps the worker under the policy.
 */
export function guardWorkers({ mode = 'enforce', log = null, preloaded = false } = {}) {
  const Original = workerThreads.Worker;
  if (Original[TAMED]) return;
  const refuse = (what, fix, see = SEE.inProcess) => {
    if (mode === 'enforce') throw refusal(what, fix, see);
    log?.(withHint(`[lootless] lockdown (report mode): ${what}; this is refused in production`, fix, see));
  };
  const writable = writableDirs();
  // what the worker will load, as a string (a fresh URL when it is not a file's): checked, then handed to Worker as
  // checked. Anything else
  // (an object with href and protocol, which Worker also takes as a URL) is refused.
  const target = (filename) => {
    if (typeof filename === 'string') return filename;
    if (filename instanceof URLCtor) {
      const href = hrefOf(filename);
      return StringPrototypeStartsWith(href, 'file:') ? FileURLToPath(href) : new URLCtor(href);
    }
    if (filename === null || (typeof filename !== 'object' && typeof filename !== 'function')) return filename; // Node's own error
    refuse('a worker from an object that is not a URL or a path', "new Worker(new URL('./worker.js', import.meta.url)), or a path string");
    return filename;
  };
  const check = (filename, options) => {
    if (options.eval) refuse('a worker from a string (eval: true)', "put the worker's code in a file and pass its path or file: URL");
    if (options.execArgv !== undefined) throw refusal('a worker with execArgv of its own (it would start without the permission model and the preload)', 'leave execArgv out: a worker gets the flags of the process (limit its memory with resourceLimits)', SEE.policy);
    if (options.env === workerThreads.SHARE_ENV) throw refusal('a worker sharing the environment (SHARE_ENV)', 'leave env out, or pass an object', SEE.policy);
    let url = null;
    if (filename instanceof URLCtor) url = filename;
    else if (typeof filename === 'string' && RegExpPrototypeExec(/^[a-z][a-z0-9+.-]+:/i, filename)) {
      try {
        url = new URLCtor(filename);
      } catch {}
    }
    const href = url && hrefOf(url);
    if (url && !StringPrototypeStartsWith(href, 'file:')) return refuse(`a worker from a ${StringPrototypeSplit(href, ':')[0]}: URL`, "put the worker's code in a file of the project and pass its path or file: URL");
    if (!writable.length) return;
    const file = url ? FileURLToPath(url) : pathResolve(String(filename));
    if (inWritable(file, writable)) refuse(`a worker from a writable directory (${canonical(file)})`, 'move the worker file out of the folders in allow.write: the app may not run code it can write', SEE.policy);
  };
  const environment = (env) => {
    // Node's own refusal, which it would not come to: what it gets is always an object
    if (env !== undefined && env !== null && typeof env !== 'object') throw ObjectDefineProperty(new TypeError('The "options.env" property must be of type object or one of undefined, null, or worker_threads.SHARE_ENV'), 'code', { value: 'ERR_INVALID_ARG_TYPE', writable: true, enumerable: true, configurable: true });
    const out = launchEnvironment(env === undefined || env === null ? process.env : env);
    const egress = carried();
    if (egress) out.LOOTLESS_EGRESS = typeof egress.options === 'function' ? egress.options() : egress.options;
    return out;
  };
  const Worker = replaceWorker((filename, options) => {
    const what = target(filename);
    const opts = copyOptions(options);
    check(what, opts);
    opts.env = environment(opts.env);
    // without lootless-start's preload in the worker, the egress guard comes in with its entry (src/egress.js)
    const egress = preloaded ? null : carried();
    if (egress) egress.withEntry(opts);
    ObjectFreeze(opts.env);
    return [what, ObjectFreeze(opts)];
  }, { fixed: true, only: preloaded });
  define(Worker, TAMED, true);
  nodeModule.syncBuiltinESMExports();
}

/**
 * worker_threads.Worker replaced by one that hands Node the arguments prepare(filename, options) returns. Not a
 * subclass: the class it replaces would be its prototype, and the constructor of every worker's, for the asking.
 * With `only`, Node's own class starts nothing for anyone else who comes by it (the worker Node keeps for
 * module.register() is of a class that extends it): its super() is a class that asks who called.
 */
export function replaceWorker(prepare, { fixed, only = false }) {
  const Original = workerThreads.Worker;
  let ours = false;
  const Worker = function (filename, options) {
    if (!new.target) throw new TypeError("Class constructor Worker cannot be invoked without 'new'");
    const args = prepare(filename, options);
    try {
      ours = true;
      return ReflectConstruct(Original, args, new.target);
    } finally {
      ours = false;
    }
  };
  ObjectSetPrototypeOf(Worker, ObjectGetPrototypeOf(Original));
  ObjectDefineProperty(Worker, 'name', { value: 'Worker', writable: false, configurable: true, enumerable: false });
  ObjectDefineProperty(Worker, 'length', { value: Original.length, writable: false, configurable: true, enumerable: false });
  ObjectDefineProperty(Worker, 'prototype', { value: Original.prototype, writable: false, configurable: false, enumerable: false });
  ObjectDefineProperty(Original.prototype, 'constructor', { value: Worker, writable: !fixed, configurable: !fixed, enumerable: false });
  if (only) {
    // a class with a parent, so that nothing of new.target is read before this runs; Node calls super() before it looks
    // at what it was given, and module hooks, whose worker starts this way too, are registered before this or not at all
    class Only extends EventEmitter {
      constructor() {
        if (!ours) throw refusal("a worker made with Node's own class, past the guard", "new Worker(...) from node:worker_threads", SEE.policy);
        ours = false;
        super();
      }
    }
    ObjectSetPrototypeOf(Original, Only);
    ObjectPreventExtensions(Original); // its prototype stays
  }
  // enumerable, as Node's own: an ES module facade made after this (import { Worker }) exports enumerable keys only
  ObjectDefineProperty(workerThreads, 'Worker', { value: Worker, writable: false, configurable: !fixed, enumerable: true });
  return Worker;
}
