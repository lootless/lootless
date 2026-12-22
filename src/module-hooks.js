// Module hooks: what Lootless registers, and what nothing else may register once the app runs.
//
// A load hook can return any source for any module: registered by app code, it turns strings into code in the main
// realm (which V8's refusal does not cover), reads the source the preload gave a package of allow.codeGeneration
// (with its token), or puts code into that package's files. Under lootless-start, hooks a loader needs are registered
// before the app (NODE_OPTIONS --import runs first); after the preload, module.registerHooks and module.register
// refuse. Lootless's own later hooks (lockdown's, at listen) go through the function captured here.
import { ObjectDefineProperty, ReflectApply, StringPrototypeSlice } from './primordials-core.js';
import { withHint, SEE, FIX_LINE } from './hints.js';
import { ffiSwitch } from './node-flags.js';

const nodeModule = process.getBuiltinModule('node:module');
const original = { registerHooks: nodeModule.registerHooks, register: nodeModule.register };
let sealed = false;

/** Register hooks with the function as it was when this module loaded. */
export function registerHooks(hooks) {
  return ReflectApply(original.registerHooks, nodeModule, [hooks]);
}

/** From now on, module.registerHooks and module.register refuse (lootless-start's preload calls this). */
export function sealHooks() {
  if (sealed) return;
  sealed = true;
  for (const name of ['registerHooks', 'register']) {
    if (typeof original[name] !== 'function') continue;
    ObjectDefineProperty(nodeModule, name, {
      value: function () {
        throw Object.assign(
          new Error(withHint(`[lootless] lootless-start: module.${name} from the app is refused (a module hook can turn any string into code)`, 'register loader hooks before the app: NODE_OPTIONS="--import your-loader" (it runs before lootless-start\'s preload)', SEE.inProcess)),
          { code: 'ERR_LOOTLESS_LOCKDOWN' },
        );
      },
      writable: false,
      configurable: false,
      enumerable: true,
    });
  }
  nodeModule.syncBuiltinESMExports();
}

/**
 * Refuse code from URLs other than file: and node: (data:, http:, https:, blob:), from the app's first line:
 * lootless-start's preload calls it (lockdown at listen() refused them only from then on). The URL as resolved, so
 * that a specifier the URL parser reads otherwise (' data:...') is seen as what it loads.
 */
export function refuseCodeUrls() {
  registerHooks({
    resolve(specifier, context, next) {
      // import resolves the name and fails later, require() fails here: said in both, with the reason
      if (specifier === 'node:sqlite' && !process.getBuiltinModule('node:sqlite')) {
        throw Object.assign(new Error(withHint('[lootless] lootless-start: node:sqlite is switched off', `it opens any file the app's user may, whatever allow.read and allow.write say (Node's permission model does not reach it)${FIX_LINE}if the app needs it: "allow": { "sqlite": { "reason": "..." } } in lootless.policy.json (--allow-sqlite without a policy)`, SEE.policy)), { code: 'ERR_UNKNOWN_BUILTIN_MODULE' });
      }
      if (specifier === 'node:ffi' && ffiSwitch() && !process.getBuiltinModule('node:ffi')) {
        throw Object.assign(new Error(withHint('[lootless] lootless-start: node:ffi is switched off', 'it calls any native code, which no policy entry allows; use a native addon, installed as a package and named in allow.addons', SEE.policy)), { code: 'ERR_UNKNOWN_BUILTIN_MODULE' });
      }
      const resolved = next(specifier, context);
      const url = resolved?.url;
      const ok = typeof url === 'string' && ((url.length > 5 && url[0] === 'f' && url[1] === 'i' && url[2] === 'l' && url[3] === 'e' && url[4] === ':') || (url.length > 5 && url[0] === 'n' && url[1] === 'o' && url[2] === 'd' && url[3] === 'e' && url[4] === ':'));
      if (!ok) {
        let scheme = 'a non-file';
        if (typeof url === 'string') {
          let end = 0;
          while (end < url.length && end < 16 && url[end] !== ':') end++;
          scheme = `a ${StringPrototypeSlice(url, 0, end + 1)}`;
        }
        throw Object.assign(new Error(withHint(`[lootless] lootless-start: loading code from ${scheme} URL is refused`, 'load code from files of the project; there is no exception for this', SEE.inProcess)), { code: 'ERR_LOOTLESS_LOCKDOWN' });
      }
      return resolved;
    },
  });
}

/**
 * Refuse loading a module from a folder the app may write, from now on: lootless-start's preload calls it before the
 * app's first line (lockdown at listen() adds its own hook; this one covers startup and every later load).
 */
export function refuseWritableLoads(dirs, inWritable, fileURLToPath) {
  if (!dirs.length) return;
  registerHooks({
    resolve(specifier, context, next) {
      const resolved = next(specifier, context);
      const url = resolved?.url;
      if (typeof url === 'string' && url.length > 5 && url[0] === 'f' && url[1] === 'i' && url[2] === 'l' && url[3] === 'e' && url[4] === ':') {
        let file = null;
        try {
          file = fileURLToPath(url);
        } catch {}
        if (file !== null && inWritable(file, dirs)) {
          throw Object.assign(new Error(withHint(`[lootless] lootless-start: loading code from a writable directory (${file}) is refused`, 'keep modules out of the folders in allow.write: the app writes data there, not code', SEE.policy)), { code: 'ERR_LOOTLESS_LOCKDOWN' });
        }
      }
      return resolved;
    },
  });
}
