'use strict';
// Loaded first under lootless-start (--require) in an app that may start workers or processes: in its main thread, in
// every worker, in every process it forks, and in the thread Node keeps for module.register().
//
// What NODE_OPTIONS loads comes after this and before src/preload.js, and may look for more files itself: by the current
// folder, NODE_PATH, or HOME, which code in the app can set for a worker or a process it forks. So nothing loads from a
// folder the app may write, here as later. lootless-start puts the --require modules of NODE_OPTIONS after this one (on
// the command line: Node runs those of NODE_OPTIONS before them), and src/worker-file.cjs after those.
//
// The thread of module.register() gets no preload, and Node has no synchronous hooks there: it is kept from starting
// threads, by node:worker_threads and by Node's own modules, which have no limits for the asking.
const workerThreads = require('node:worker_threads');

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
if (workerThreads.isInternalThread) {
  const { Worker } = workerThreads;
  class None extends require('node:events') {
    constructor() {
      throw refusal('a worker from a module hook', 'start it from the app, or register the hook with module.registerHooks()');
    }
  }
  Object.setPrototypeOf(Worker, None);
  Object.preventExtensions(Worker);
  require('./loader-thread.cjs');
} else limitLoads(require('node:module'));
