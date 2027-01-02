'use strict';
// Loaded first in every worker of an app under lootless-start (--require): a worker starts from a file, or not at all.
//
// The thread that makes a worker sends it a message with what to run. src/worker-guard.js checks what new Worker() is
// given, and that message is made after it, by Node, with objects that code in the app can reach. So the worker looks
// for itself: Node runs a file, and only a file, by way of Module.runMain, in the same turn that loads this module.
// A string has other ways in, and src/preload.js would not be there for all of them (--import is not run for a string).
//
// What NODE_OPTIONS imports comes after this and before src/preload.js, and is looked up from the current folder, which
// the app may have changed: nothing loads from a folder it may write, here as later. The thread Node keeps for
// module.register() has no preload of its own, and would start workers without these guards: it starts none.
const workerThreads = require('node:worker_threads');
const { isMainThread, isInternalThread } = workerThreads;

const refusal = (what, fix) => Object.assign(new Error(`[lootless] lootless-start: ${what} is refused\n  fix: ${fix}`), { code: 'ERR_LOOTLESS_LOCKDOWN' });
/** Refuses to load files of the folders the app may write. */
function limitLoads(Module) {
  const path = require('node:path');
  const { realpathSync } = require('node:fs');
  const { fileURLToPath } = require('node:url');
  const canonical = (p) => {
    try {
      return realpathSync.native(p);
    } catch {
      return path.resolve(p);
    }
  };
  const writable = (process.env.LOOTLESS_WRITABLE || '').split(path.delimiter).filter(Boolean).map(canonical);
  if (!writable.length) return;
  const inside = (file, dir) => {
    const rel = path.relative(dir, file);
    return rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
  };
  Module.registerHooks({
    resolve(specifier, context, next) {
      const resolved = next(specifier, context);
      const url = String(resolved.url);
      if (url.startsWith('file:')) {
        const file = canonical(fileURLToPath(url));
        if (writable.some((dir) => inside(file, dir))) throw refusal(`loading code from a writable directory (${file})`, 'keep modules, and loaders in NODE_OPTIONS, out of the folders the app may write');
      }
      return resolved;
    },
  });
}

// isInternalThread: Node's own thread for module.register(), which Node's native side knows and a message cannot claim
if (isInternalThread) {
  const { Worker } = workerThreads;
  class None extends require('node:events') {
    constructor() {
      throw refusal('a worker from a module hook', 'start it from the app, or register the hook with module.registerHooks()');
    }
  }
  Object.setPrototypeOf(Worker, None);
  Object.preventExtensions(Worker);
} else if (!isMainThread) {
  const Module = require('node:module');
  const { apply, defineProperty } = Reflect;
  const refused = () => refusal('a worker that does not start from a file', "put the worker's code in a file and pass its path or file: URL");

  // Node 26's web workers (--experimental-web-worker) run their source in this turn, and not by runMain
  if ('DedicatedWorkerGlobalScope' in globalThis) throw refused();
  // Node defines this just before it runs a string as a script, which then fails: the worker ends
  defineProperty(process, '_eval', { __proto__: null, value: undefined, writable: false, configurable: false, enumerable: false });

  // the other ways (a module from a string or a URL, the loader's thread) load modules before they run anything, in a
  // later turn. The end of a thread does not stop what is in line there, so until a file starts nothing loads either.
  const hooks = Module.registerHooks({ resolve() { throw refused(); }, load() { throw refused(); } });
  const { runMain } = Module;
  let started = false;
  Module.runMain = function (...args) {
    started = true;
    hooks.deregister();
    Module.runMain = runMain;
    limitLoads(Module);
    return apply(runMain, this, args);
  };
  queueMicrotask(() => {
    if (!started) throw refused();
  });
}
