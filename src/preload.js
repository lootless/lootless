// What lootless-start runs before the app when it has a lootless.policy.json (--import): native addons only from the
// packages in allow.addons, from the first line, and code generation for the packages in allow.codeGeneration only.
//
// Code generation: V8's --disallow-code-generation-from-strings stays on for the whole process. This module makes one
// realm (a vm context) whose Function may turn strings into code and, as each module of a named package loads, gives
// that module a Function of that realm in place of the global one. Every other module keeps the global Function, which
// V8 refuses.
//
// What runs in the realm sees the realm's globals, not Node's: no process, no require, no Buffer, and no import():
// code compiled there has no module loader: V8 resolves import() against the script that called the compiling
// function, so Function, eval, and the constructors of async and generator functions in the realm are wrappers
// compiled with a loader that refuses, whoever calls them. A template injection in an allowed engine reaches
// only objects passed in from the main context, whose Function V8 refuses. Error.prepareStackTrace, which V8 calls
// for errors of every realm, gets call sites without getThis() and getFunction(), so it cannot hand over a frame's
// receiver (the main global, in sloppy code). It is not a sandbox: code there can call what it is given, and from a
// sloppy function of the app it can walk .caller to that function and its arguments.
//
// How a module gets it: its source is rewritten as it loads. A CommonJS module is wrapped (on its first and after its
// last line, so line numbers do not move) as `(function (Function) { ... }).call(this, take("<token>"))`; an ES module
// gets `const Function = take("<token>")` on its first line. Tokens are random, issued per module, used once, and
// only by the file they were issued for: take() checks its caller. Only the identifier Function is replaced: a package
// that takes it from globalThis (lodash's _.template) or uses eval directly still meets V8's refusal; an ES module
// that declares its own Function does not load.
//
// Objects made by generated code belong to the realm: better-sqlite3's rows are plain objects whose prototype is the
// realm's Object.prototype (row instanceof Object is false; JSON, spread, and property access are unchanged).
import module from 'node:module';
import vm from 'node:vm';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { loadPolicy, packageOf, canonical } from './policy.js';
import { limitAddons } from './lockdown.js';

const SELF = import.meta.url;
const tokens = new Map(); // token → the file it was issued for, until used
let realmFunction = null;
let rawCallSites = false; // take() reads its caller's file

const refuseImport = () => {
  throw Object.assign(new Error('[lootless] import() is not available to generated code'), { code: 'ERR_LOOTLESS_IMPORT_REFUSED' });
};

/** The file calling the function that calls this (take's caller), from V8's call sites. */
function callerFile(fn) {
  const holder = {};
  rawCallSites = true;
  try {
    Error.captureStackTrace(holder, fn);
    const site = holder.stack?.[0];
    const name = site?.getFileName?.() ?? null;
    return name?.startsWith('file:') ? fileURLToPath(name) : name;
  } finally {
    rawCallSites = false;
  }
}

/** A Function of the code-generation realm, for the module whose rewritten source holds this token; once. */
export function take(token) {
  const file = typeof token === 'string' ? tokens.get(token) : undefined;
  const caller = (() => {
    try {
      return canonical(callerFile(take));
    } catch {
      return null;
    }
  })();
  if (!file || caller !== file) throw new EvalError('[lootless] code generation: not a module of a package in allow.codeGeneration');
  tokens.delete(token);
  return realmFunction;
}

/** Where a statement can go on the first line: after a hashbang and, for CommonJS, after the directive prologue. */
function insertAt(src, commonjs) {
  let at = src.charCodeAt(0) === 0xfeff ? 1 : 0;
  if (src.startsWith('#!', at)) {
    const nl = src.indexOf('\n', at);
    at = nl === -1 ? src.length : nl + 1;
  }
  if (commonjs) {
    // 'use strict' must stay the first statement of the module, or the module stops being strict
    const re = /\s*(?:\/\/[^\n]*\n|\/\*[\s\S]*?\*\/|(['"])use strict\1\s*;?)/y;
    re.lastIndex = at;
    let m;
    let end = at;
    while ((m = re.exec(src))) {
      end = re.lastIndex;
      if (m[1]) break;
    }
    if (/(['"])use strict\1/.test(src.slice(at, end))) at = end;
  }
  return at;
}

/** CommonJS unless it parses only as an ES module (a .js file without "type", which Node detects by its syntax). */
function looksCommonJS(src) {
  try {
    // lootless-ignore vm: compiled to check its syntax, never run
    vm.compileFunction(src, ['exports', 'require', 'module', '__filename', '__dirname']);
    return true;
  } catch {
    return false;
  }
}

/**
 * Error.prepareStackTrace, as V8 calls it for errors of any realm, without the frames' receivers and functions: a
 * sloppy frame's receiver is the main global. Libraries that read call sites (depd, source-map-support, callsites)
 * keep file names, lines, and function names.
 */
function guardStackTraces() {
  const METHODS = Object.getOwnPropertyNames(Object.getPrototypeOf(callSitesOf()[0] ?? {})).filter((n) => n !== 'constructor' && n !== 'getThis' && n !== 'getFunction');
  const wrappers = new WeakMap(); // wrapper → the function it wraps
  let user;
  const safeSite = (site) => {
    const out = { getThis: () => undefined, getFunction: () => undefined };
    for (const m of METHODS) if (typeof site[m] === 'function') out[m] = site[m].bind(site);
    out.toString = () => site.toString();
    return out;
  };
  const wrap = (fn) => {
    const w = function prepareStackTrace(error, sites) {
      return fn(error, sites.map(safeSite));
    };
    wrappers.set(w, fn);
    return w;
  };
  let current;
  Object.defineProperty(Error, 'prepareStackTrace', {
    configurable: false,
    enumerable: false,
    get() {
      if (rawCallSites) return (_, sites) => sites;
      return current;
    },
    set(v) {
      // a library restoring the value it read gets back exactly what it had
      user = wrappers.get(v) ?? v;
      current = wrappers.has(v) || typeof v !== 'function' ? v : wrap(v);
    },
  });
}

function callSitesOf() {
  const holder = {};
  const before = Error.prepareStackTrace;
  Error.prepareStackTrace = (_, sites) => sites;
  try {
    Error.captureStackTrace(holder);
    return holder.stack;
  } finally {
    Error.prepareStackTrace = before;
  }
}

function installRealm(packages, root) {
  const realm = vm.createContext({}, { codeGeneration: { strings: true, wasm: false }, importModuleDynamically: refuseImport });
  // lootless-ignore vm: fixed source, run once at startup in the realm this module makes
  const wrapper = new vm.Script(
    `(() => {
      const R = Reflect;
      const fixed = (o, k, value) => Object.defineProperty(o, k, { value, writable: false, configurable: false, enumerable: false });
      // Function, AsyncFunction, GeneratorFunction, AsyncGeneratorFunction: each reachable as the constructor of a
      // function of its kind, and called from anywhere (a template engine calls new AsyncFunction(...) itself)
      const natives = [Function, (async function () {}).constructor, (function* () {}).constructor, (async function* () {}).constructor];
      const wrapped = natives.map((F) => {
        const W = function (...args) { return new.target ? R.construct(F, args, new.target === W ? F : new.target) : R.apply(F, undefined, args); };
        fixed(W, 'name', F.name);
        fixed(W, 'prototype', F.prototype);
        fixed(F.prototype, 'constructor', W);
        return W;
      });
      fixed(globalThis, 'Function', wrapped[0]);
      // eval too (indirect from here: generated code's direct eval sees globals, not its own locals)
      const E = globalThis.eval;
      fixed(globalThis, 'eval', function eval(src) { return E(src); });
      for (const C of [Object, Function, Array, String, Number, Boolean, Symbol, BigInt, Date, RegExp, Error, Promise, Map, Set, WeakMap, WeakSet]) Object.preventExtensions(C.prototype);
      for (const W of wrapped) Object.preventExtensions(W.prototype);
      fixed(Error, 'prepareStackTrace', undefined);
      return wrapped[0];
    })()`,
    { importModuleDynamically: refuseImport },
  );
  realmFunction = wrapper.runInContext(realm);
  guardStackTraces();
  module.registerHooks({
    load(url, context, next) {
      const r = next(url, context);
      if (r.source == null || !url.startsWith('file:')) return r;
      let file = fileURLToPath(url);
      if (!file.includes('node_modules')) return r;
      try {
        file = canonical(file); // the form packageOf compares with the policy's (Windows short names)
      } catch {
        return r;
      }
      const pkg = packageOf(file, root);
      if (!pkg || !packages.has(pkg)) return r;
      const src = typeof r.source === 'string' ? r.source : Buffer.from(r.source).toString('utf8');
      const format = r.format ?? context.format;
      const commonjs = format === 'commonjs' || ((format == null || format === 'commonjs-typescript') && !url.endsWith('.mjs') && (url.endsWith('.cjs') || looksCommonJS(src)));
      if (!commonjs && format !== 'module' && format != null) return r;
      const token = randomBytes(24).toString('base64url');
      tokens.set(token, file);
      const at = insertAt(src, commonjs);
      if (commonjs) {
        const take = `require(${JSON.stringify(fileURLToPath(SELF))}).take(${JSON.stringify(token)})`;
        // the leading ; ends a directive written without one ("use strict" followed by a line break)
        return { ...r, source: `${src.slice(0, at)};(function (Function) {${src.slice(at)}\n}).call(this, ${take});` };
      }
      return { ...r, format: format ?? 'module', source: `${src.slice(0, at)}import { take as __lootlessTake } from ${JSON.stringify(SELF)}; const Function = __lootlessTake(${JSON.stringify(token)});${src.slice(at)}` };
    },
  });
}

// Installed only when lootless-start preloads this module (it sets the marker, which is removed here): imported later,
// by the app or by an import() of input, it installs nothing
const preloaded = process.env.LOOTLESS_PRELOAD === '1';
delete process.env.LOOTLESS_PRELOAD;
if (preloaded && process.env.LOOTLESS_POLICY) {
  const policy = loadPolicy(process.env.LOOTLESS_POLICY);
  limitAddons(policy.addons.map((a) => a.package), policy.dir);
  const packages = new Set(policy.codeGeneration.map((c) => c.package));
  if (packages.size && !policy.codeGenerationEverywhere) installRealm(packages, policy.dir);
}
