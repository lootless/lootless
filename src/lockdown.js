// Lockdown: make the main process a poor place to turn a bug into code execution.
//
// Most remote code execution in Node apps goes through one of a few steps, each of which a running process can refuse:
//   - turning a string into code: eval, new Function and its async/generator siblings, Module.prototype._compile
//     (template-engine SSTI, unsafe deserializers, prototype chains reaching Function via constructor.constructor);
//   - prototype pollution: adding a property to Object.prototype (or another built-in prototype) that a gadget reads
//     later (child_process options such as shell or env, template compiler options);
//   - loading what the app never needed: child_process, cluster, vm, worker_threads, inspector after startup, code from
//     data: or http: URLs, module hooks, native bindings (process.binding, process.dlopen), process.execve, or
//     activating the debugger.
//
// By default lockdown() refuses, for the rest of the process's life, what no ordinary library does at run time and V8's
// flag does not cover: adding to built-in prototypes (pollution), code from data: or http: URLs, file URLs with a query
// or hash, modules in directories the app may write (as lootless-start reports them), and Module.prototype._compile on
// strings; where eval and Function are refused (V8's flag, or strict), new vm contexts refuse them too. Not vm itself,
// which some libraries use at run time: lootless-check finds it in your code. strict: true also refuses the other steps in JavaScript; that is a deny
// list (it conflicts with libraries that compile at run time, and Node keeps adding APIs), so the recommended way to
// refuse code generation, processes, native addons, and file writes is lootless-start, where Node and V8 enforce them.
// It is meant to run once the app has loaded (app.listen() calls it): modules imported before it keep working.
//
// What it is: protection against a single gadget (one eval of input, one polluting merge, one import of input). What it
// is not: a sandbox. Code that already runs can use whatever the app's modules hold (a module that imported vm or
// child_process before lockdown still has it; a library that kept a reference to Function before lockdown, such as
// lodash's _.template, still compiles strings), and memory corruption is out of reach of anything in-process. Isolation
// and the vault limit what such a bug can take. For a layer enforced by Node itself, start the process with
// bin/lootless-start (the permission model and flags).
import module from 'node:module';
import { readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { constants as osConstants } from 'node:os';
import { EventEmitter } from 'node:events';
import { Readable, Writable, Duplex, Transform, Stream } from 'node:stream';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import vm from 'node:vm';
import workerThreads from 'node:worker_threads';
import { loadPolicy, packageOf, canonical, inside } from './policy.js';
import { withHint, SEE, FIX_LINE, packageFromPath } from './hints.js';

const NODE_CLASSES = [http.Agent, http.ClientRequest, http.IncomingMessage, http.OutgoingMessage, http.ServerResponse, http.Server, https.Agent, https.Server, net.Socket, net.Server, tls.TLSSocket, tls.Server];

const DENIED_MODULES = new Set(['child_process', 'cluster', 'vm', 'worker_threads', 'inspector', 'inspector/promises', 'repl', 'wasi']);
const ALLOWED_SCHEMES = new Set(['file:', 'node:']);
const SIGUSR1 = osConstants.signals.SIGUSR1; // 10 on Linux, 30 on macOS; undefined on Windows

let state = null; // { mode, allowCodeGeneration, allowModules }

// report mode is what a developer sees first: it carries the same fix as the refusal
function report(log, what, fix, see) {
  log?.(withHint(`[lootless] lockdown (report mode): ${what}; this is refused in production`, fix, see));
}

const refusal = (what, fix, see) => Object.assign(new Error(withHint(`[lootless] lockdown: ${what} is refused`, fix, see)), { code: 'ERR_LOOTLESS_LOCKDOWN' });
const evalRefusal = (message, fix, see) => Object.assign(new EvalError(withHint(message, fix, see)), { code: 'ERR_LOOTLESS_LOCKDOWN' });

const CODEGEN_FIX = `compile templates and schemas before app.listen(), or ahead of time with lootless-build${FIX_LINE}or name the package under lootless-start: allow.codeGeneration in lootless.policy.json, with a recorded lock${FIX_LINE}or lockdown: { strict: true, allowCodeGeneration: true } in createApp, which allows it for every library`;

const define = (obj, name, value) => Object.defineProperty(obj, name, { value, writable: false, configurable: false, enumerable: false });

function tameCodeGeneration(mode, log) {
  const ctors = [
    Function,
    Object.getPrototypeOf(async function () {}).constructor,
    Object.getPrototypeOf(function* () {}).constructor,
    Object.getPrototypeOf(async function* () {}).constructor,
  ];
  for (const C of ctors) {
    const name = C.name;
    // A function expression, not a method: it must stay constructible (new Function in report mode). Same prototype,
    // so instanceof Function and typeof keep working; calling or constructing it is refused.
    const tamed = function (...args) {
      if (mode === 'enforce') throw evalRefusal(`[lootless] lockdown: code generation from strings is disabled (${name})`, CODEGEN_FIX, SEE.codegen);
      report(log, `${name} constructor called`, CODEGEN_FIX, SEE.codegen);
      return new.target ? Reflect.construct(C, args, new.target) : C(...args);
    };
    Object.defineProperty(tamed, 'name', { value: name });
    Object.defineProperty(tamed, 'length', { value: 1 });
    Object.defineProperty(tamed, 'prototype', { value: C.prototype, writable: false });
    define(C.prototype, 'constructor', tamed);
    if (globalThis[name] === C) define(globalThis, name, tamed);
  }
  // eval: replacing it turns direct eval into a plain call, which changes scoping, so report mode leaves it alone (and
  // therefore does not report it)
  if (mode === 'enforce') {
    define(globalThis, 'eval', {
      eval() {
        throw evalRefusal('[lootless] lockdown: code generation from strings is disabled (eval)', CODEGEN_FIX, SEE.codegen);
      },
    }.eval);
  }
}

/**
 * Module.prototype._compile turns a string into a CommonJS module. The loader passes it the file it read; anything else
 * (process.mainModule._compile(input), new Module()._compile(input)) is code from a string, which V8's flag in
 * lootless-start does not stop. Part of the default: the loader's own calls always match their file.
 */
function tameCompile(mode, log) {
  const Module = module.Module;
  const compile = Module.prototype._compile;
  // modules of packages in allow.codeGeneration load rewritten (src/preload.js), and it keeps what it gave the loader
  // only under lootless-start with a policy, where src/preload.js defined it before any other code ran
  const rewritten = process.env.LOOTLESS_POLICY ? globalThis[Symbol.for('lootless.rewritten')] : undefined;
  define(Module.prototype, '_compile', function _compile(content, filename, ...rest) {
    let fromDisk = false;
    try {
      fromDisk = typeof filename === 'string' && (readFileSync(filename, 'utf8') === content || rewritten?.has(filename, content) === true);
    } catch {
      fromDisk = false;
    }
    if (!fromDisk) {
      const fix = 'load the module from its file (require or import), or bundle it ahead of time; there is no exception for this';
      if (mode === 'enforce') throw evalRefusal('[lootless] lockdown: compiling a module from a string is disabled (Module.prototype._compile)', fix, SEE.inProcess);
      report(log, 'Module.prototype._compile called with content that is not the file', fix, SEE.inProcess);
    }
    return compile.call(this, content, filename, ...rest);
  });
}

/**
 * A context made by vm turns strings into code again whatever the main context allows: Node gives every new context
 * codeGeneration { strings: true } unless told otherwise, and that context's Function can be called from anywhere. So
 * when the main context refuses code generation (V8's flag under lootless-start, or strict), new contexts refuse it too
 * (code run with vm itself still runs: that is vm, which lootless-check reports), and asking for strings: true is
 * refused. Applies to vm as imported after lockdown, and to named imports (synced); a reference taken before keeps the
 * original. WebAssembly compilation (codeGeneration.wasm) is left as asked.
 */
function tameVmContexts(mode, log) {
  const options = (o, key, filenameForm) => {
    const given = filenameForm && typeof o === 'string' ? { filename: o } : (o ?? {});
    if (typeof given !== 'object') return o; // vm rejects it with its own error
    const cg = given[key];
    if (cg !== undefined && (cg === null || typeof cg !== 'object')) return o;
    if (cg?.strings === true) {
      const fix = 'code that is not the app\'s runs in an isolate: iso.transformer(), not a vm context';
      if (mode === 'enforce') throw evalRefusal(`[lootless] lockdown: a vm context with code generation from strings is disabled (${key}.strings)`, fix, SEE.isolation);
      report(log, `a vm context asked for ${key}: { strings: true }`, fix, SEE.isolation);
      return o;
    }
    if (mode !== 'enforce') return o;
    return { ...given, [key]: { ...cg, strings: false } };
  };
  const { createContext, runInNewContext } = vm;
  // lootless-ignore vm: wraps vm to refuse code generation in new contexts; runs no code
  const scriptRunInNewContext = vm.Script.prototype.runInNewContext;
  define(vm, 'createContext', function createContext_(contextObject, opts) {
    return createContext.call(this, contextObject, options(opts, 'codeGeneration', false));
  });
  define(vm, 'runInNewContext', function runInNewContext_(code, contextObject, opts) {
    return runInNewContext.call(this, code, contextObject, options(opts, 'contextCodeGeneration', true));
  });
  // lootless-ignore vm: the same wrapper, for Script
  define(vm.Script.prototype, 'runInNewContext', function runInNewContext_(contextObject, opts) {
    return scriptRunInNewContext.call(this, contextObject, options(opts, 'contextCodeGeneration', false));
  });
  module.syncBuiltinESMExports();
}

/**
 * A worker's code is a file, as an app's other modules are: not a string (eval: true), not a data: or http: URL, and
 * not a file in a directory the app may write. Under lootless-start a worker is otherwise exactly what allow.worker
 * grants; src/preload.js applies this from the app's first line when the policy allows workers. Applies to Worker as
 * imported later and to named imports (synced); a reference taken before keeps the original.
 */
const TAMED = Symbol('lootless.tamed');
export function tameWorkers(mode = 'enforce', log = null) {
  const Original = workerThreads.Worker;
  if (Original[TAMED]) return;
  const refuse = (what, fix, see = SEE.inProcess) => {
    if (mode === 'enforce') throw refusal(what, fix, see);
    report(log, what, fix, see);
  };
  const writable = String(process.env.LOOTLESS_WRITABLE ?? '').split(path.delimiter).filter(Boolean).map((p) => {
    try {
      return canonical(p);
    } catch {
      return path.resolve(p);
    }
  });
  // a URL's own href, read through URL.prototype's getter (a subclass or a look-alike object can say anything)
  const hrefOf = Object.getOwnPropertyDescriptor(URL.prototype, 'href').get;
  // what the worker will load, as a string or a fresh URL: checked, then handed to Worker as checked. Anything else
  // (an object with href and protocol, which Worker also takes as a URL) is refused.
  const target = (filename) => {
    if (typeof filename === 'string') return filename;
    if (filename instanceof URL) return new URL(Reflect.apply(hrefOf, filename, []));
    refuse('a worker from an object that is not a URL or a path', "new Worker(new URL('./worker.js', import.meta.url)), or a path string");
    return filename;
  };
  const check = (filename, options) => {
    if (options?.eval) return refuse('a worker from a string (eval: true)', "put the worker's code in a file and pass its path or file: URL");
    let url = null;
    if (filename instanceof URL) url = filename;
    else if (typeof filename === 'string' && /^[a-z][a-z0-9+.-]+:/i.test(filename)) {
      try {
        url = new URL(filename);
      } catch {}
    }
    if (url && url.protocol !== 'file:') return refuse(`a worker from a ${url.protocol} URL`, "put the worker's code in a file of the project and pass its path or file: URL");
    if (!writable.length) return;
    let file = url ? fileURLToPath(url) : path.resolve(String(filename));
    try {
      file = canonical(file);
    } catch {}
    if (writable.some((d) => inside(file, d))) refuse(`a worker from a writable directory (${file})`, 'move the worker file out of the folders in allow.write: the app may not run code it can write', SEE.policy);
  };
  class Worker extends Original {
    constructor(filename, options) {
      const what = target(filename);
      check(what, options);
      super(what, options);
    }
  }
  define(Worker, TAMED, true);
  define(workerThreads, 'Worker', Worker);
  module.syncBuiltinESMExports();
}

/** Whether this context refuses eval/Function (V8's flag, as lootless-start sets it). */
function codeGenerationRefused() {
  try {
    new Function(''); // lootless-ignore function-constructor: an empty probe, never input
    return false;
  } catch {
    return true;
  }
}

/** Built-in prototypes and namespaces, JavaScript's and Node's: nothing can be added to them. */
function intrinsics() {
  const ctors = [
    Object, Function, Array, String, Number, Boolean, Symbol, BigInt, RegExp, Date, Promise, Map, Set, WeakMap, WeakSet,
    WeakRef, FinalizationRegistry, ArrayBuffer, SharedArrayBuffer, DataView,
    Error, TypeError, RangeError, SyntaxError, ReferenceError, EvalError, URIError, AggregateError,
    Int8Array, Uint8Array, Uint8ClampedArray, Int16Array, Uint16Array, Int32Array, Uint32Array, Float32Array, Float64Array, BigInt64Array, BigUint64Array,
    Object.getPrototypeOf(Uint8Array),
    // Node's own: gadgets also read options from these
    Buffer, EventEmitter, Stream, Readable, Writable, Duplex, Transform, URL, URLSearchParams, AbortController, AbortSignal,
    globalThis.Headers, globalThis.Request, globalThis.Response, globalThis.FormData, globalThis.Blob, TextEncoder, TextDecoder,
    ...Object.getOwnPropertyNames(Intl).map((k) => Intl[k]), // not enumerable: Object.values(Intl) is empty
    // every other built-in class on the global object (EventTarget, Event, DOMException, streams, MessagePort, ...)
    ...Object.getOwnPropertyNames(globalThis).filter((k) => /^[A-Z]/.test(k)).map((k) => {
      try {
        return globalThis[k];
      } catch {
        return undefined;
      }
    }),
    ...NODE_CLASSES,
  ].filter((C) => typeof C === 'function' && C.prototype && typeof C.prototype === 'object');
  const protos = [...new Set(ctors.map((C) => C.prototype))];
  const IteratorProto = Object.getPrototypeOf(Object.getPrototypeOf([][Symbol.iterator]()));
  protos.push(IteratorProto, Object.getPrototypeOf([][Symbol.iterator]()), Object.getPrototypeOf(new Map()[Symbol.iterator]()), Object.getPrototypeOf(new Set()[Symbol.iterator]()), Object.getPrototypeOf(''[Symbol.iterator]()));
  if (globalThis.Iterator?.from) protos.push(Object.getPrototypeOf(globalThis.Iterator.from([]))); // iterator helpers
  for (const fn of [async function () {}, function* () {}, async function* () {}]) {
    const p = Object.getPrototypeOf(fn);
    protos.push(p);
    if (p.prototype) protos.push(p.prototype, Object.getPrototypeOf(p.prototype));
  }
  return [...protos, JSON, Math, Reflect, Atomics, Intl];
}

function denyLoads(allowModules, mode, log, strict) {
  const refuse = (what, fix, see = SEE.inProcess) => {
    if (mode === 'enforce') throw refusal(what, fix, see);
    report(log, what, fix, see);
  };
  const deniedName = (id) => {
    if (!strict) return null; // module refusals are strict-only; code from URLs is refused always
    const bare = String(id).replace(/^node:/, '');
    return DENIED_MODULES.has(bare) && !allowModules.has(bare) ? bare : null;
  };
  const always = (what, fix) => {
    throw refusal(what, fix, SEE.inProcess);
  };
  // Directories the app may write (lootless-start passes them): a module there could have been planted by a file-write bug
  // compared by canonical names: on Windows ./DATA and ./data, or a short name, are the same folder
  const canon = (p) => {
    try {
      return canonical(p);
    } catch {
      return path.resolve(p);
    }
  };
  const writable = String(process.env.LOOTLESS_WRITABLE ?? '').split(path.delimiter).filter(Boolean).map(canon);
  module.registerHooks({
    resolve(specifier, context, next) {
      const bare = deniedName(specifier);
      if (bare) refuse(`loading ${bare} after startup`, `import ${bare} at the top of the app, before app.listen()${FIX_LINE}or lockdown: { strict: true, allowModules: ['${bare}'] } in createApp`);
      const scheme = /^[a-z][a-z0-9+.-]*:/i.exec(specifier)?.[0].toLowerCase();
      // code from URLs: refused in every mode (no app imports those at run time; V8's flag does not stop them)
      if (scheme && scheme.length > 2 && !ALLOWED_SCHEMES.has(scheme)) always(`loading code from a ${scheme} URL`, 'load code from files of the project; there is no exception for this');
      const resolved = next(specifier, context);
      if (resolved?.url?.startsWith('file:')) {
        const u = new URL(resolved.url);
        // a query or hash loads a file again as a new module: the app entry re-run, a module evaluated twice
        if (u.search || u.hash) refuse('loading a file URL with a query or hash after startup', 'import the file without ?query or #hash (reloading a module after startup is not allowed)');
        if (writable.length) {
          const file = canon(fileURLToPath(u));
          if (writable.some((d) => inside(file, d))) always(`loading code from a writable directory (${file})`, 'keep modules out of the folders in allow.write: the app writes data there, not code');
        }
      }
      return resolved;
    },
  });
  if (!strict) return;
  // Hooks registered later run first and could resolve to a denied module or supply any source: no more hooks
  if (mode === 'enforce') {
    for (const name of ['registerHooks', 'register']) {
      if (typeof module[name] !== 'function') continue;
      define(module, name, function () {
        refuse(`module.${name} after startup`, `call module.${name}() before app.listen()`);
      });
    }
    module.syncBuiltinESMExports(); // named imports of node:module see the replacements too
  }
  // process.getBuiltinModule loads built-ins without going through resolve hooks
  const getBuiltin = process.getBuiltinModule;
  if (typeof getBuiltin === 'function') {
    define(process, 'getBuiltinModule', function getBuiltinModule(id) {
      const bare = deniedName(id);
      if (bare) refuse(`loading ${bare} after startup (getBuiltinModule)`, `import ${bare} at the top of the app, before app.listen()${FIX_LINE}or lockdown: { strict: true, allowModules: ['${bare}'] } in createApp`);
      return getBuiltin.call(process, id);
    });
  }
}

/** A .node file inside a node_modules directory (by its real path: a symlink elsewhere does not count). */
// the packages a policy names in allow.addons and its project root (null: no policy, any installed addon)
let addonPackages = null;
let addonRoot = null;

function installedAddon(filename) {
  if (typeof filename !== 'string' || !filename.endsWith('.node')) return false;
  try {
    // Windows passes long-path forms (\\?\C:\...), which realpath does not take
    const real = realpathSync(filename.replace(/^\\\\\?\\/, ''));
    if (!real.endsWith('.node') || !real.split(/[\\/]/).includes('node_modules')) return false;
    if (!addonPackages) return true;
    // an installed package by its place under the project root, not any folder named node_modules
    return addonPackages.has(packageOf(canonical(real), addonRoot));
  } catch {
    return false;
  }
}

/**
 * With a policy, native addons load only from the packages it names (allow.addons). Applied from the first line by
 * src/preload.js (lootless-start), else by lockdown(); once.
 */
export function limitAddons(packages, root, mode = 'enforce', log = null) {
  if (addonPackages) return;
  addonPackages = new Set(packages);
  addonRoot = root;
  const original = process.dlopen;
  define(process, 'dlopen', function dlopen(...args) {
    if (installedAddon(args[1])) return original.apply(process, args);
    const pkg = packageFromPath(args[1]);
    const fix = pkg ? `add { "package": "${pkg}", "reason": "what it is for" } to allow.addons in lootless.policy.json` : 'install the addon as a package in node_modules and name it in allow.addons of lootless.policy.json';
    if (mode === 'enforce') throw Object.assign(new Error(withHint(`[lootless] lockdown: native addon ${String(args[1]).slice(0, 200)} is not from a package in allow.addons of the policy`, fix, SEE.policy)), { code: 'ERR_LOOTLESS_LOCKDOWN' });
    report(log, `native addon ${String(args[1]).slice(0, 200)} loaded, not from a package in allow.addons`, fix, SEE.policy);
    return original.apply(process, args);
  });
}

function denyNative(mode, log) {
  for (const name of ['binding', '_linkedBinding', 'dlopen', '_debugProcess', '_debugEnd', 'execve']) {
    if (name === 'dlopen' && addonPackages) continue; // limitAddons applies the same rule, narrowed by the policy
    const original = process[name];
    if (typeof original !== 'function') continue;
    define(process, name, {
      [name](...args) {
        // An addon installed in node_modules may still load (better-sqlite3 loads its binary on first use, after
        // startup). Planting one there takes writing to node_modules, which read-only code and lootless-start prevent.
        if (name === 'dlopen' && installedAddon(args[1])) return original.apply(process, args);
        const fix = name === 'dlopen' ? 'install the addon as a package: addons in node_modules load (require it as usual)' : `process.${name} is a Node internal; use the public API that does the same`;
        if (mode === 'enforce') throw Object.assign(new Error(withHint(`[lootless] lockdown: process.${name} is disabled`, fix, SEE.inProcess)), { code: 'ERR_LOOTLESS_LOCKDOWN' });
        report(log, `process.${name} called`, fix, SEE.inProcess);
        return original.apply(process, args);
      },
    }[name]);
  }
  // SIGUSR1 starts the inspector (a debugger anyone reaching its port can drive). pid 0 and negative pids signal a
  // process group, which includes this process.
  // process.kill calls the raw binding process._kill(pid, signalNumber), which is reachable too: both are checked
  // Arguments are reduced to primitives once, checked, and those same values passed on: an object with valueOf could
  // pass the check as one value and reach the binding (which converts again) as another. The binding takes numeric
  // strings too ('10'), so signals are compared as numbers.
  const primitive = (v) => (v !== null && (typeof v === 'object' || typeof v === 'function') ? Number.NaN : v);
  // the binding turns a pid that is not an integer (NaN from an object) into 0, which signals the whole process group
  const pidOf = (pid) => {
    const p = Number(primitive(pid));
    if (!Number.isSafeInteger(p)) throw new TypeError('[lootless] lockdown: process.kill needs an integer pid');
    return p;
  };
  // an object as a signal is refused (as NaN it would read as 'no signal' and send SIGTERM); the binding wants integers
  const sigOf = (signal, numeric) => {
    if (signal !== null && (typeof signal === 'object' || typeof signal === 'function')) throw new TypeError('[lootless] lockdown: process.kill needs a signal name or number');
    if (!numeric) return signal;
    const n = Number(signal);
    if (!Number.isSafeInteger(n)) throw new TypeError('[lootless] lockdown: process._kill needs a signal number');
    return n;
  };
  const checkUsr1 = (pid, signal) => {
    const usr1 = signal === 'SIGUSR1' || (SIGUSR1 !== undefined && typeof signal !== 'string' && Number(signal) === SIGUSR1) || (SIGUSR1 !== undefined && typeof signal === 'string' && signal.trim() !== '' && Number(signal) === SIGUSR1);
    if (!usr1 || !(Number(pid) <= 0 || Number(pid) === process.pid)) return;
    const fix = 'start Node with --inspect while developing; the inspector cannot be turned on at run time';
    if (mode === 'enforce') throw Object.assign(new Error(withHint('[lootless] lockdown: activating the inspector is disabled', fix, SEE.inProcess)), { code: 'ERR_LOOTLESS_LOCKDOWN' });
    report(log, 'SIGUSR1 sent to this process', fix, SEE.inProcess);
  };
  const realKill = process.kill;
  const rawKill = process._kill;
  if (typeof rawKill === 'function') {
    define(process, '_kill', function _kill(pid, signal) {
      const p = pidOf(pid);
      const s = sigOf(signal, true); // the binding takes signal numbers
      checkUsr1(p, s);
      return rawKill.call(process, p, s);
    });
  }
  define(process, 'kill', function kill(pid, signal) {
    const p = pidOf(pid);
    const s = sigOf(signal, false);
    checkUsr1(p, s);
    return realKill.call(process, p, s);
  });
}

/**
 * Lock the process down. mode: 'enforce' (refuse) or 'report' (log what would be refused; for development).
 * Options: allowCodeGeneration (keep eval/Function, for libraries that compile templates or validators),
 * allowModules (module names to keep loadable after startup). Idempotent; a second call with other options throws.
 */
export function lockdown({ mode = 'enforce', strict = false, allowCodeGeneration = false, allowModules = [], log = (line) => process.stderr.write(`${line}\n`) } = {}) {
  if (mode !== 'enforce' && mode !== 'report') throw new TypeError("[lootless] lockdown mode must be 'enforce' or 'report'");
  if (typeof strict !== 'boolean') throw new TypeError('[lootless] lockdown strict must be a boolean');
  if (!Array.isArray(allowModules) || allowModules.some((m) => typeof m !== 'string')) throw new TypeError('[lootless] lockdown allowModules must be an array of module names');
  if (!strict && (allowCodeGeneration || allowModules.length)) throw new TypeError('[lootless] lockdown allowCodeGeneration and allowModules are exceptions to strict: true');
  const wanted = { mode, strict, allowCodeGeneration: allowCodeGeneration === true, allowModules: [...new Set(allowModules.map((m) => m.replace(/^node:/, '')))].sort() };
  if (state) {
    if (JSON.stringify(state) !== JSON.stringify(wanted)) throw new Error('[lootless] lockdown already applied with other options');
    return status();
  }
  // lootless-start names the app's policy; its exceptions are the only ones (checked before anything changes)
  const policy = process.env.LOOTLESS_POLICY ? loadPolicy(process.env.LOOTLESS_POLICY) : null;
  // Prototype pollution is never legitimate: refused in both modes. First, so that nothing below can be polluted.
  for (const o of intrinsics()) Object.preventExtensions(o);
  // strict: the JavaScript-level refusals. They conflict with libraries that compile at run time and keep needing
  // updates as Node adds APIs; lootless-start enforces the same steps from below (the permission model, V8 flags).
  // Code from data: and http: URLs, from writable directories, and Module._compile on strings: no app does these at run
  // time, and the V8 flag of lootless-start does not stop them
  denyLoads(new Set(wanted.allowModules), mode, log, strict);
  tameCompile(mode, log);
  tameWorkers(mode, log);
  if (policy) limitAddons(policy.addons.map((a) => a.package), policy.dir, mode, log);
  if (codeGenerationRefused() || (strict && !wanted.allowCodeGeneration)) tameVmContexts(mode, log);
  if (strict) {
    if (!wanted.allowCodeGeneration) tameCodeGeneration(mode, log);
    denyNative(mode, log);
  }
  state = wanted; // only once every step applied
  return status();
}

/** null if lockdown() has not run, else its options. */
export function status() {
  return state ? { ...state, allowModules: [...state.allowModules] } : null;
}
