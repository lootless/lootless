'use strict';
// Loaded first in every worker of an app under lootless-start (--require): a worker starts from a file, or not at all.
//
// The thread that makes a worker sends it a message with what to run. src/worker-guard.js checks what new Worker() is
// given, and that message is made after it, by Node, with objects that code in the app can reach. So the worker looks
// for itself: Node runs a file, and only a file, by way of Module.runMain, in the same turn that loads this module.
// A string has other ways in, and src/preload.js would not be there for all of them (--import is not run for a string).
//
// Nothing else is loaded or changed here: what NODE_OPTIONS imports comes after this and before src/preload.js.
const { isMainThread, isInternalThread } = require('node:worker_threads');

// isInternalThread: Node's own thread for module.register(), which Node's native side knows and a message cannot claim
if (!isMainThread && !isInternalThread) {
  const Module = require('node:module');
  const { apply, defineProperty } = Reflect;
  const refused = () => Object.assign(new Error('[lootless] lootless-start: a worker that does not start from a file is refused\n  fix: put the worker\'s code in a file and pass its path or file: URL'), { code: 'ERR_LOOTLESS_LOCKDOWN' });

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
    return apply(runMain, this, args);
  };
  queueMicrotask(() => {
    if (!started) throw refused();
  });
}
