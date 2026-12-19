// Lockdown: make the main process a poor place to turn a bug into code execution.
//
// Most remote code execution in Node apps goes through one of a few steps, each of which a running process can refuse:
//   - turning a string into code: eval, new Function and its async/generator siblings (template-engine SSTI,
//     unsafe deserializers, prototype chains reaching Function via constructor.constructor);
//   - prototype pollution: adding a property to Object.prototype (or another built-in prototype) that a gadget reads
//     later (child_process options such as shell or env, template compiler options);
//   - loading what the app never needed: child_process, vm, worker_threads, inspector after startup, code from data:
//     or http: URLs, native bindings (process.binding, process.dlopen), or activating the debugger.
//
// lockdown() refuses all of these for the rest of the process's life. It is meant to run once the app has loaded
// (app.listen() calls it): modules imported before it keep working, only new loads are refused.
//
// Not a sandbox: code that already runs can still use whatever the app's modules hold (a module that imported
// child_process before lockdown still has it). The point is that an attacker rarely gets to run code at all. Memory
// corruption is out of reach of anything in-process; isolation and the vault limit what such a bug can take. For
// defense in depth start the process with bin/lootless-start (Node's permission model and flags).
import module from 'node:module';

const DENIED_MODULES = new Set(['child_process', 'vm', 'worker_threads', 'inspector', 'inspector/promises', 'repl', 'wasi']);
const ALLOWED_SCHEMES = new Set(['file:', 'node:']);

let state = null; // { mode, allowCodeGeneration, allowModules }

function report(log, what) {
  log?.(`[lootless] lockdown (report mode): ${what}; this is refused in production`);
}

function tameCodeGeneration(mode, log) {
  const original = Function;
  const ctors = [
    original,
    Object.getPrototypeOf(async function () {}).constructor,
    Object.getPrototypeOf(function* () {}).constructor,
    Object.getPrototypeOf(async function* () {}).constructor,
  ];
  for (const C of ctors) {
    const name = C.name;
    // Same prototype, so instanceof Function and typeof keep working; calling or constructing it is refused
    // a function expression, not a method: it must stay constructible (new Function in report mode)
    const tamed = function (...args) {
      if (mode === 'enforce') throw new EvalError(`[lootless] lockdown: code generation from strings is disabled (${name}). Pass lockdown: { allowCodeGeneration: true } to createApp if a library needs it.`);
      report(log, `${name} constructor called`);
      return new.target ? Reflect.construct(C, args, new.target) : C(...args);
    };
    Object.defineProperty(tamed, 'name', { value: name });
    Object.defineProperty(tamed, 'prototype', { value: C.prototype, writable: false });
    Object.defineProperty(C.prototype, 'constructor', { value: tamed, writable: false, configurable: false, enumerable: false });
    if (globalThis[name] === C) Object.defineProperty(globalThis, name, { value: tamed, writable: false, configurable: false, enumerable: false });
  }
  // eval: replacing it turns direct eval into a plain call, which changes scoping; report mode leaves it alone
  if (mode === 'enforce') {
    const evalDenied = {
      eval() {
        throw new EvalError('[lootless] lockdown: code generation from strings is disabled (eval). Pass lockdown: { allowCodeGeneration: true } to createApp if a library needs it.');
      },
    }.eval;
    Object.defineProperty(globalThis, 'eval', { value: evalDenied, writable: false, configurable: false, enumerable: false });
  }
}

/** Built-in prototypes and namespaces: nothing can be added to them (overriding an inherited method on an instance still works). */
function intrinsics() {
  const protos = [
    Object, Function, Array, String, Number, Boolean, Symbol, BigInt, RegExp, Date, Promise, Map, Set, WeakMap, WeakSet,
    WeakRef, FinalizationRegistry, ArrayBuffer, SharedArrayBuffer, DataView,
    Error, TypeError, RangeError, SyntaxError, ReferenceError, EvalError, URIError, AggregateError,
  ].map((C) => C.prototype);
  const TypedArray = Object.getPrototypeOf(Uint8Array);
  protos.push(TypedArray.prototype);
  for (const C of [Int8Array, Uint8Array, Uint8ClampedArray, Int16Array, Uint16Array, Int32Array, Uint32Array, Float32Array, Float64Array, BigInt64Array, BigUint64Array]) protos.push(C.prototype);
  const IteratorProto = Object.getPrototypeOf(Object.getPrototypeOf([][Symbol.iterator]()));
  protos.push(IteratorProto, Object.getPrototypeOf([][Symbol.iterator]()), Object.getPrototypeOf(new Map()[Symbol.iterator]()), Object.getPrototypeOf(new Set()[Symbol.iterator]()), Object.getPrototypeOf(''[Symbol.iterator]()));
  for (const fn of [async function () {}, function* () {}, async function* () {}]) {
    const p = Object.getPrototypeOf(fn);
    protos.push(p);
    if (p.prototype) protos.push(p.prototype, Object.getPrototypeOf(p.prototype));
  }
  return [...protos, JSON, Math, Reflect, Atomics, Intl];
}

function denyLoads(allowModules, mode, log) {
  module.registerHooks({
    resolve(specifier, context, next) {
      const bare = specifier.startsWith('node:') ? specifier.slice(5) : specifier;
      if (DENIED_MODULES.has(bare) && !allowModules.has(bare)) {
        if (mode === 'enforce') throw Object.assign(new Error(`[lootless] lockdown: loading ${specifier} after startup is refused. Import it before app.listen(), or list it in lockdown: { allowModules }.`), { code: 'ERR_LOOTLESS_LOCKDOWN' });
        report(log, `${specifier} loaded after startup`);
      }
      const scheme = /^[a-z][a-z0-9+.-]*:/i.exec(specifier)?.[0].toLowerCase();
      if (scheme && scheme.length > 2 && !ALLOWED_SCHEMES.has(scheme)) {
        if (mode === 'enforce') throw Object.assign(new Error(`[lootless] lockdown: loading code from ${scheme} URLs is refused`), { code: 'ERR_LOOTLESS_LOCKDOWN' });
        report(log, `code loaded from a ${scheme} URL`);
      }
      return next(specifier, context);
    },
  });
  // process.getBuiltinModule loads built-ins without going through resolve hooks
  const getBuiltin = process.getBuiltinModule;
  if (typeof getBuiltin === 'function') {
    Object.defineProperty(process, 'getBuiltinModule', {
      value: function getBuiltinModule(id) {
        const bare = String(id).replace(/^node:/, '');
        if (DENIED_MODULES.has(bare) && !allowModules.has(bare)) {
          if (mode === 'enforce') throw Object.assign(new Error(`[lootless] lockdown: loading ${bare} after startup is refused`), { code: 'ERR_LOOTLESS_LOCKDOWN' });
          report(log, `${bare} loaded after startup (getBuiltinModule)`);
        }
        return getBuiltin.call(process, id);
      },
      writable: false,
      configurable: false,
      enumerable: false,
    });
  }
}

function denyNative(mode, log) {
  for (const name of ['binding', '_linkedBinding', 'dlopen', '_debugProcess', '_debugEnd']) {
    const original = process[name];
    if (typeof original !== 'function') continue;
    const replacement = {
      [name](...args) {
        if (mode === 'enforce') throw new Error(`[lootless] lockdown: process.${name} is disabled`);
        report(log, `process.${name} called`);
        return original.apply(process, args);
      },
    }[name];
    Object.defineProperty(process, name, { value: replacement, writable: false, configurable: false, enumerable: false });
  }
  // SIGUSR1 starts the inspector (a debugger anyone reaching its port can drive)
  const kill = process.kill;
  Object.defineProperty(process, 'kill', {
    value: function kill(pid, signal) {
      if ((signal === 'SIGUSR1' || signal === 10) && Number(pid) === process.pid) {
        if (mode === 'enforce') throw new Error('[lootless] lockdown: activating the inspector is disabled');
        report(log, 'SIGUSR1 sent to this process');
      }
      return kill.call(process, pid, signal);
    },
    writable: false,
    configurable: false,
    enumerable: false,
  });
}

/**
 * Lock the process down. mode: 'enforce' (refuse) or 'report' (log what would be refused; for development).
 * Options: allowCodeGeneration (keep eval/Function, for libraries that compile templates or validators),
 * allowModules (module names to keep loadable after startup). Idempotent; a second call with other options throws.
 */
export function lockdown({ mode = 'enforce', allowCodeGeneration = false, allowModules = [], log = (line) => process.stderr.write(`${line}\n`) } = {}) {
  if (mode !== 'enforce' && mode !== 'report') throw new TypeError("[lootless] lockdown mode must be 'enforce' or 'report'");
  if (!Array.isArray(allowModules) || allowModules.some((m) => typeof m !== 'string')) throw new TypeError('[lootless] lockdown allowModules must be an array of module names');
  const wanted = { mode, allowCodeGeneration: allowCodeGeneration === true, allowModules: [...new Set(allowModules.map((m) => m.replace(/^node:/, '')))].sort() };
  if (state) {
    if (JSON.stringify(state) !== JSON.stringify(wanted)) throw new Error('[lootless] lockdown already applied with other options');
    return status();
  }
  state = wanted;
  if (!wanted.allowCodeGeneration) tameCodeGeneration(mode, log);
  denyLoads(new Set(wanted.allowModules), mode, log);
  denyNative(mode, log);
  // Prototype pollution is never legitimate: refused in both modes
  for (const o of intrinsics()) Object.preventExtensions(o);
  return status();
}

/** null if lockdown() has not run, else its options. */
export function status() {
  return state ? { ...state, allowModules: [...state.allowModules] } : null;
}
