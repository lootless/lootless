// What lootless-start runs before the app when it has a lootless.policy.json (--import): native addons only from the
// packages in allow.addons, from the first line, and code generation for the packages in allow.codeGeneration only,
// and of known code only. V8's refusal for everything else gets a message that names the package (src/codegen-refusal.js,
// which lootless-start imports alone for an app without a policy).
//
// Code generation: V8's --disallow-code-generation-from-strings stays on for the whole process. This module makes one
// realm (a vm context) whose Function may turn strings into code and, as each module of a named package loads, gives
// that module a Function of that realm in place of the global one. Every other module keeps the global Function, which
// V8 refuses.
//
// Known code only: the realm compiles a string only when its hash is in lootless.codegen.lock (src/codegen-lock.js),
// which lootless-start --codegen record writes from what the app generates. A template engine, a schema compiler, or a
// router generates the same source for the same input; a template injection is a source never seen, and is refused
// before it becomes code. That is the guarantee. What follows limits what code in the realm can do; it holds only in
// part against code an attacker got there (under --codegen record or report, or a source recorded from an attack).
//
// What runs in the realm sees the realm's globals, not Node's: no process, no require, no Buffer, and no import():
// Function, eval, and the constructors of async and generator functions in the realm are wrappers compiled with a
// loader that refuses, whoever calls them. Its global bindings cannot be replaced (V8 reads Error.prepareStackTrace
// through the realm's Error) and its built-ins are frozen. Error.prepareStackTrace, which V8 calls for
// errors of every realm, gets call sites without getThis() and getFunction(). It is not a sandbox: objects the app
// passes in (a template's data and helpers) lead to the main realm's built-ins, and code there could change them.
// This module and the policy code use built-ins captured at startup (src/primordials.js), so their own checks do not
// change with them; the app's code and other libraries would. Untrusted templates belong in a separate isolate (the
// wasm transformer).
//
// How a module gets the realm's Function: its source is rewritten as it loads. A CommonJS module is wrapped (on its
// first and after its last line, so line numbers do not move) as `(function (Function) { ... }).call(this,
// take("<token>"))`; an ES module gets `const Function = take("<token>")` on its first line. Tokens are random, issued
// per module, used once, and only by the file they were issued for: take() checks its caller. Only the identifier
// Function is replaced: a package that takes it from globalThis (lodash's _.template) or uses eval directly still meets
// V8's refusal; an ES module that declares its own Function does not load.
//
// Objects made by generated code belong to the realm: better-sqlite3's rows are plain objects whose prototype is the
// realm's Object.prototype (row instanceof Object is false; JSON, spread, and property access are unchanged).
import module from 'node:module';
import vm from 'node:vm';
import { isMainThread, workerData } from 'node:worker_threads';
import { loadPolicy, packageOf, canonical } from './policy.js';
import { limitAddons } from './lockdown.js';
import { guardV8Flags } from './v8-flags.js';
import { guardWorkers, LAUNCH, writableDirs, inWritable } from './worker-guard.js';
import { guardFork } from './fork-guard.js';
import { guardWorkerEgress, guardPolicyEgress } from './egress.js';
import { installGate } from './start-gate.js';
import { registerHooks, sealHooks, refuseWritableLoads, refuseCodeUrls } from './module-hooks.js';
import { LOCK_FILE, readLock, rootForms, canonicalArgs, hashCanonical } from './codegen-lock.js';
import { closeInternals } from './isolation/seal-internals.js';
import { withHint, SEE, FIX_LINE } from './hints.js';
import { refuseCodeGeneration, stringsRefused, guardVm, guardModuleCompile } from './codegen-refusal.js';
import {
  ReflectApply,
  ReflectDefineProperty,
  ReflectGetOwnPropertyDescriptor,
  ReflectDeleteProperty,
  CryptoRandomBytes,
  FsRealpathSync,
  FsWriteSync,
  FileURLToPath,
  RegExpPrototypeExec as RegExpExec,
  ObjectDefineProperty,
  ObjectFreeze,
  ObjectGetPrototypeOf,
  ObjectGetOwnPropertyNames,
  ObjectSetPrototypeOf,
  JSONStringify,
  JSONParse,
  SymbolFor,
  ErrorCaptureStackTrace,
  MainError,
  StringPrototypeCharCodeAt,
  StringPrototypeEndsWith,
  StringPrototypeIncludes,
  StringPrototypeIndexOf,
  StringPrototypeSlice,
  StringPrototypeStartsWith,
  RegExpPrototypeExec,
  MapPrototypeGet,
  MapPrototypeSet,
  MapPrototypeHas,
  MapPrototypeDelete,
  SetPrototypeHas,
  SetPrototypeAdd,
  WeakMapPrototypeGet,
  WeakMapPrototypeSet,
  WeakMapPrototypeHas,
  BufferPrototypeToString,
  TextDecoderPrototypeDecode,
  SafeMap,
  SafeSet,
  SafeWeakMap,
  SafeTextDecoder,
  arrayOf,
} from './primordials.js';

const SELF = import.meta.url;
const tokens = new SafeMap(); // token → the file it was issued for, until used
const rewritten = new SafeMap(); // file → the source the loader got for it (lockdown's Module._compile check accepts it)
const decoder = new SafeTextDecoder();
let realmFunction = null;
let rawCallSites = false; // take() and the recorder read callers' files
let guarded = false; // Error.prepareStackTrace is guardStackTraces' accessor
const rawSites = (_, sites) => sites;

// vm as it was before guardVm (below) wrapped it: this module's own fixed sources and syntax checks
// lootless-ignore vm: captured for the realm's fixed setup source
const VmScript = vm.Script;
// lootless-ignore vm: captured for looksCommonJS, which compiles to check syntax and never runs
const VmCompileFunction = vm.compileFunction;
const IMPORT_REFUSED = withHint('[lootless] import() is not available to generated code', 'generated code cannot load modules: pass what it needs in as data (a template\'s data or helpers)', SEE.codegen);
const IMPORT_IN_SOURCE = withHint('[lootless] code generation: import() is not available to generated code', 'generated code cannot load modules: pass what it needs in as data (a template\'s data or helpers)', SEE.codegen);
const refuseImport = () => {
  throw ObjectDefineProperty(new MainError(IMPORT_REFUSED), 'code', { value: 'ERR_LOOTLESS_IMPORT_REFUSED' });
};

/** The call sites above fn (all of them when fn is undefined), at most `limit`, raw (past the guard). */
function callSitesAbove(fn, limit) {
  // Node asks globalThis.Error.prepareStackTrace first: a stand-in Error of the app's would hand back sites it chose
  // (taken where another package called): none then
  const g = ReflectGetOwnPropertyDescriptor(globalThis, 'Error');
  if (!g || g.value !== MainError) return [];
  const holder = {};
  // other code may have set stackTraceLimit to 0 (no frames: take() would refuse every module) or made it an
  // accessor (which would run while raw call sites are handed out): a plain value for the capture, then put back
  const before = ReflectGetOwnPropertyDescriptor(MainError, 'stackTraceLimit');
  if (!ReflectDefineProperty(MainError, 'stackTraceLimit', { value: limit, writable: true, enumerable: true, configurable: true })) return [];
  rawCallSites = true;
  try {
    ErrorCaptureStackTrace(holder, fn);
    return holder.stack;
  } finally {
    rawCallSites = false;
    if (before) ReflectDefineProperty(MainError, 'stackTraceLimit', before);
    else ReflectDeleteProperty(MainError, 'stackTraceLimit');
  }
}

let CallSiteGetFileName = null; // set by guardStackTraces, from V8's own CallSite prototype
const fileOf = (site) => {
  const name = site && CallSiteGetFileName ? ReflectApply(CallSiteGetFileName, site, []) : null;
  return typeof name === 'string' && StringPrototypeStartsWith(name, 'file:') ? FileURLToPath(name) : name;
};

/** A Function of the code-generation realm, for the module whose rewritten source holds this token; once. */
export function take(token) {
  const file = typeof token === 'string' ? MapPrototypeGet(tokens, token) : undefined;
  let caller = null;
  try {
    const sites = callSitesAbove(take, 1);
    caller = canonical(fileOf(sites[0]));
  } catch {
    caller = null;
  }
  if (!file || caller !== file) throw new EvalError('[lootless] code generation: not a module of a package in allow.codeGeneration');
  MapPrototypeDelete(tokens, token);
  return realmFunction;
}

/** Where a statement can go on the first line: after a hashbang and, for CommonJS, after the directive prologue. */
function insertAt(src, commonjs) {
  let at = StringPrototypeCharCodeAt(src, 0) === 0xfeff ? 1 : 0;
  if (StringPrototypeStartsWith(src, '#!', at)) {
    const nl = StringPrototypeIndexOf(src, '\n', at);
    at = nl === -1 ? src.length : nl + 1;
  }
  if (commonjs) {
    // 'use strict' must stay the first statement of the module, or the module stops being strict
    const re = /\s*(?:\/\/[^\n]*\n|\/\*[\s\S]*?\*\/|(['"])use strict\1\s*;?)/y;
    re.lastIndex = at;
    let m;
    let end = at;
    let strict = false;
    while ((m = RegExpPrototypeExec(re, src))) {
      end = re.lastIndex;
      if (m[1]) {
        strict = true;
        break;
      }
    }
    if (strict) at = end;
  }
  return at;
}

/** CommonJS unless it parses only as an ES module (a .js file without "type", which Node detects by its syntax). */
function looksCommonJS(src) {
  try {
    // lootless-ignore vm: compiled to check its syntax, never run
    ReflectApply(VmCompileFunction, vm, [src, ['exports', 'require', 'module', '__filename', '__dirname']]);
    return true;
  } catch {
    return false;
  }
}

/**
 * Error.prepareStackTrace, as V8 calls it for errors of any realm, without the frames' receivers and functions: a
 * sloppy frame's receiver is the main global. Libraries that read call sites (depd, source-map-support, callsites)
 * keep file names, lines, and function names. Built from captured functions only: it runs for every error.
 */
function guardStackTraces() {
  const sample = callSitesOf()[0];
  const proto = sample ? ObjectGetPrototypeOf(sample) : null;
  CallSiteGetFileName = proto?.getFileName ?? null;
  const names = proto ? ObjectGetOwnPropertyNames(proto) : [];
  const siteOf = new SafeWeakMap(); // our call site → V8's
  // a class, not a plain object: libraries copy a call site's methods from its prototype (source-map-support), and a
  // plain object's prototype is Object.prototype, whose __proto__ throws under --disable-proto=throw
  class CallSite {}
  const methods = CallSite.prototype;
  const method = (name, fn) => ObjectDefineProperty(methods, name, { value: fn, writable: true, configurable: true });
  for (let i = 0; i < names.length; i++) {
    const name = names[i];
    const original = proto[name];
    if (name === 'constructor' || name === 'getThis' || name === 'getFunction' || typeof original !== 'function') continue;
    method(name, {
      [name]() {
        return ReflectApply(original, WeakMapPrototypeGet(siteOf, this), []);
      },
    }[name]);
  }
  method('getThis', function getThis() {});
  method('getFunction', function getFunction() {});
  const wrappers = new SafeWeakMap(); // wrapper → the function it wraps
  const wrap = (fn) => {
    const w = function prepareStackTrace(error, sites) {
      const safe = arrayOf(sites.length, (i) => {
        const s = new CallSite();
        WeakMapPrototypeSet(siteOf, s, sites[i]);
        return s;
      });
      return ReflectApply(fn, this, [error, safe]);
    };
    WeakMapPrototypeSet(wrappers, w, fn);
    return w;
  };
  let current;
  guarded = true;
  ObjectDefineProperty(MainError, 'prepareStackTrace', {
    configurable: false,
    enumerable: false,
    get() {
      return rawCallSites ? rawSites : current;
    },
    set(v) {
      // a library restoring the value it read gets back exactly what it had
      current = typeof v !== 'function' || WeakMapPrototypeHas(wrappers, v) ? v : wrap(v);
    },
  });
}

function callSitesOf() {
  const holder = {};
  const before = MainError.prepareStackTrace;
  MainError.prepareStackTrace = rawSites;
  try {
    ErrorCaptureStackTrace(holder);
    return holder.stack;
  } finally {
    MainError.prepareStackTrace = before;
  }
}

/**
 * What the realm asks before it compiles a string: '' to go ahead, or why not. Never throws and returns only strings:
 * a main-realm object or error handed to the realm would lead to the main realm's built-ins.
 */
// import(…), with any whitespace or comments before the parenthesis: in code that was not recorded it is refused before
// it compiles, since Node rejects it with an error made in the main realm, whose prototypes lead to the main built-ins
// (a block comment written so that each character matches one way: linear time on any source)
const IMPORT = /\bimport(?:\s|\/\*[^*]*\*+(?:[^/*][^*]*\*+)*\/|\/\/[^\n]*\n)*\(/;
function makeCheck({ mode, known, forms, packages, root, record }) {
  const seen = new SafeSet();
  const packageOfCaller = () => {
    try {
      const sites = callSitesAbove(undefined, 40);
      for (let i = 0; i < sites.length; i++) {
        const f = fileOf(sites[i]);
        if (typeof f !== 'string' || !StringPrototypeIncludes(f, 'node_modules')) continue;
        const pkg = packageOf(canonical(f), root);
        if (pkg && SetPrototypeHas(packages, pkg)) return pkg;
      }
    } catch {}
    return 'unknown';
  };
  // who: for vm (src/codegen-refusal.js guardVm), the calling package (or "the app"), and a refusal that says vm
  return function check(kind, source, who) {
    try {
      const canonical = canonicalArgs(source, forms);
      const h = hashCanonical(kind, canonical);
      if (MapPrototypeHas(known, h)) return '';
      const args = JSONParse(source);
      for (let i = 0; i < args.length; i++) if (RegExpExec(IMPORT, args[i])) return IMPORT_IN_SOURCE;
      if (mode === 'enforce' && who !== undefined) {
        return withHint(
          `[lootless] vm: ${who} compiled a string with ${kind} that is not in ${LOCK_FILE} (sha256 ${StringPrototypeSlice(h, 0, 12)}); vm runs it with all of Node, so it is refused`,
          `if the app generated it: npx lootless-start --codegen record app.js, then review the change to ${LOCK_FILE}${FIX_LINE}a package that must compile what it cannot record (jsdom runs a page's scripts): "allow": { "vm": [{ "package": "${who === 'the app' ? '<package>' : who}", "reason": "..." }] }${FIX_LINE}if it was built from input, it is an injection: do not record it; run such input in iso.transformer()`,
          SEE.codegen,
        );
      }
      if (mode === 'enforce') {
        return withHint(
          `[lootless] code generation: this source is not in ${LOCK_FILE} (sha256 ${StringPrototypeSlice(h, 0, 12)})`,
          `if the app generated it (a new template, schema, or route): npx lootless-start --codegen record app.js, then review the change to ${LOCK_FILE}${FIX_LINE}if it was built from input (a template a user wrote), it is an injection: do not record it; run such input in iso.transformer()`,
          SEE.codegen,
        );
      }
      if (!SetPrototypeHas(seen, h)) {
        SetPrototypeAdd(seen, h);
        const pkg = who ?? packageOfCaller();
        // the source goes with its hash, as JSON (one line: JSON has no raw line breaks), for lootless-start to write
        // lootless.codegen.sources/<hash>.txt
        if (mode === 'record') {
          // without a prototype, as canonical is: an Array.prototype.toJSON of the app's would write another source
          const line = [kind, canonical];
          ObjectSetPrototypeOf(line, null);
          record(`${h}\t${pkg}\t${JSONStringify(line)}\n`);
        }
        else FsWriteSync(2, `${withHint(`[lootless] code generation (report): a source from ${pkg} is not in ${LOCK_FILE} (sha256 ${StringPrototypeSlice(h, 0, 12)}); enforced, it would be refused`, `record what the app generates: npx lootless-start --codegen record app.js`, SEE.codegen)}\n`);
      }
      return '';
    } catch {
      return '[lootless] code generation: refused';
    }
  };
}

function installRealm(packages, root, check) {
  // DONT_CONTEXTIFY: an ordinary global object, not one backed by a main-realm object (whose prototype chain led to
  // the main Object)
  const realm = vm.createContext(vm.constants.DONT_CONTEXTIFY, { codeGeneration: { strings: true, wasm: false }, importModuleDynamically: refuseImport });
  // lootless-ignore vm: fixed source, run once at startup in the realm this module makes
  const setup = new VmScript(
    `(function setup(check) {
      'use strict';
      const R = Reflect;
      const construct = R.construct, apply = R.apply, define = R.defineProperty, ownKeys = R.ownKeys, describe = R.getOwnPropertyDescriptor;
      const preventExtensions = Object.preventExtensions;
      const Refusal = EvalError;
      const fixed = (o, k, value) => define(o, k, { value, writable: false, configurable: false, enumerable: false });
      // each argument becomes a string once, here: what is checked is what compiles
      const stringify = JSON.stringify;
      const strings = (args) => {
        const list = [];
        for (let i = 0; i < args.length; i++) {
          const s = '' + args[i];
          define(list, i, { value: s, writable: true, enumerable: true, configurable: true });
        }
        return { list, joined: stringify(list) };
      };
      // Function, AsyncFunction, GeneratorFunction, AsyncGeneratorFunction: each reachable as the constructor of a
      // function of its kind, and called from anywhere (a template engine calls new AsyncFunction(...) itself)
      const natives = [Function, (async function () {}).constructor, (function* () {}).constructor, (async function* () {}).constructor];
      const kinds = ['Function', 'AsyncFunction', 'GeneratorFunction', 'AsyncGeneratorFunction'];
      const wrapped = [];
      for (let k = 0; k < natives.length; k++) {
        const F = natives[k], kind = kinds[k];
        const W = function (...args) {
          const s = strings(args);
          const refused = check(kind, s.joined);
          if (refused !== '') throw new Refusal(refused);
          return new.target ? construct(F, s.list, new.target === W ? F : new.target) : apply(F, undefined, s.list);
        };
        fixed(W, 'name', F.name);
        fixed(W, 'prototype', F.prototype);
        fixed(F.prototype, 'constructor', W);
        define(wrapped, k, { value: W, writable: false, enumerable: true, configurable: false });
      }
      // eval too (indirect from here: generated code's direct eval sees globals, not its own locals)
      const E = globalThis.eval;
      const evalWrapper = function (src) {
        if (typeof src !== 'string') return src;
        const refused = check('eval', stringify([src]));
        if (refused !== '') throw new Refusal(refused);
        return E(src);
      };
      fixed(evalWrapper, 'name', 'eval');
      fixed(globalThis, 'Function', wrapped[0]);
      fixed(globalThis, 'eval', evalWrapper);
      const protos = [Object, Function, Array, String, Number, Boolean, Symbol, BigInt, Date, RegExp, Error, Promise, Map, Set, WeakMap, WeakSet];
      for (let i = 0; i < protos.length; i++) preventExtensions(protos[i].prototype);
      for (let i = 0; i < wrapped.length; i++) preventExtensions(wrapped[i].prototype);
      fixed(Error, 'prepareStackTrace', undefined);
      // every global binding stays what it is: V8 reads Error.prepareStackTrace through the realm's Error, and code
      // compiled later reads JSON, Object, Array from here
      const keys = ownKeys(globalThis);
      for (let i = 0; i < keys.length; i++) {
        const d = describe(globalThis, keys[i]);
        if (!d.configurable) continue;
        if ('value' in d) define(globalThis, keys[i], { value: d.value, writable: false, enumerable: d.enumerable, configurable: false });
        else define(globalThis, keys[i], { get: d.get, set: d.set, enumerable: d.enumerable, configurable: false });
      }
      const seen = new WeakSet();
      const freeze = (o) => {
        if ((typeof o !== 'object' && typeof o !== 'function') || o === null || seen.has(o)) return;
        seen.add(o);
        const ks = ownKeys(o);
        for (let i = 0; i < ks.length; i++) {
          const d = describe(o, ks[i]);
          if ('value' in d) freeze(d.value);
          else {
            freeze(d.get);
            freeze(d.set);
          }
        }
        freeze(Object.getPrototypeOf(o));
        Object.freeze(o);
      };
      for (let i = 0; i < keys.length; i++) {
        const v = globalThis[keys[i]];
        if (typeof v === 'function' || (typeof v === 'object' && v !== null)) freeze(v);
      }
      for (let i = 0; i < natives.length; i++) freeze(natives[i]);
      return wrapped[0];
    })`,
    { importModuleDynamically: refuseImport },
  );
  realmFunction = setup.runInContext(realm)(check);
  // for the CommonJS modules it rewrites; take() checks the token and its caller, as it does when imported
  ObjectDefineProperty(globalThis, SymbolFor('lootless.take'), { value: take, writable: false, enumerable: false, configurable: false });
  guardStackTraces();
  registerHooks({
    load(url, context, next) {
      const r = next(url, context);
      if (r.source == null || typeof url !== 'string' || !StringPrototypeStartsWith(url, 'file:')) return r;
      const loaded = FileURLToPath(url);
      if (!StringPrototypeIncludes(loaded, 'node_modules')) return r;
      let file;
      try {
        file = canonical(loaded); // the form packageOf compares with the policy's (Windows short names)
      } catch {
        return r;
      }
      const pkg = packageOf(file, root);
      if (!pkg || !SetPrototypeHas(packages, pkg)) return r;
      const src = typeof r.source === 'string' ? r.source : TextDecoderPrototypeDecode(decoder, r.source);
      const format = r.format ?? context.format;
      const commonjs =
        format === 'commonjs' ||
        ((format == null || format === 'commonjs-typescript') && !StringPrototypeEndsWith(url, '.mjs') && (StringPrototypeEndsWith(url, '.cjs') || looksCommonJS(src)));
      if (!commonjs && format !== 'module' && format != null) return r;
      const token = BufferPrototypeToString(CryptoRandomBytes(24), 'base64url');
      MapPrototypeSet(tokens, token, file);
      const at = insertAt(src, commonjs);
      const head = StringPrototypeSlice(src, 0, at);
      const rest = StringPrototypeSlice(src, at);
      if (commonjs) {
        // take through the global this module defined first, not require(): on Node 22.19 a CommonJS module required
        // by CommonJS gets a require() that fails on an ES module ("reading 'exports'")
        const takeCall = `globalThis[Symbol.for("lootless.take")](${JSONStringify(token)})`;
        // the leading ; ends a directive written without one ("use strict" followed by a line break); the body runs with
        // the arguments Node gave the module, as it would unwrapped
        const source = `${head};(function (Function, args) { return (function () {${rest}\n}).apply(this, args); }).call(this, ${takeCall}, arguments);`;
        MapPrototypeSet(rewritten, loaded, source);
        return { ...r, source };
      }
      const source = `${head}import { take as __lootlessTake } from ${JSONStringify(SELF)}; const Function = __lootlessTake(${JSONStringify(token)});${rest}`;
      MapPrototypeSet(rewritten, loaded, source);
      return { ...r, format: format ?? 'module', source };
    },
  });
}

// Installed only when lootless-start preloads this module (it sets the marker, which is removed here): imported later,
// by the app or by an import() of input, it installs nothing. In a worker thread, and in a process the app forks (cluster,
// child_process.fork), the marker is gone (the first process removed it), but both run the same --import first
const preloaded = process.env.LOOTLESS_PRELOAD === '1' || (process.execArgv.includes(`--import=${SELF}`));
// a worker is enforced, whatever its environment says: new Worker(file, { env }) sets that environment
// and so is a process the app starts: only lootless-start's own child has the marker
const mode = isMainThread && process.env.LOOTLESS_PRELOAD === '1' ? process.env.LOOTLESS_CODEGEN || 'enforce' : 'enforce';
const recordFd = isMainThread ? Number(process.env.LOOTLESS_CODEGEN_FD) : NaN;
// record lines carry this run's key: the app can write to the pipe too, and lootless-start takes only keyed lines
const recordKey = isMainThread ? process.env.LOOTLESS_CODEGEN_KEY || '' : '';
delete process.env.LOOTLESS_PRELOAD;
delete process.env.LOOTLESS_CODEGEN;
delete process.env.LOOTLESS_CODEGEN_FD;
delete process.env.LOOTLESS_CODEGEN_KEY;
// in a worker: the egress options its creator's guard carried (src/worker-guard.js sets them; the app's env cannot)
const carriedEgress = isMainThread ? '' : process.env.LOOTLESS_EGRESS || '';
delete process.env.LOOTLESS_EGRESS;
// asked for by its --import and not told which policy (a process started with these options and an environment of its
// own): going on would look guarded and be open
if (process.execArgv.includes(`--import=${SELF}`) && !LAUNCH.policy) throw new Error(withHint('[lootless] lootless-start: this process was started with the options of an app under a policy, without LOOTLESS_POLICY in its environment', 'start it with child_process.fork, which passes both, or keep process.env in the env option', SEE.policy));
if (preloaded && LAUNCH.policy) {
  // lockdown refuses Module.prototype._compile on anything but the file's own content; a CommonJS module of an allowed
  // package required after lockdown (lazily, by a route) compiles its rewritten source. Defined here first, always
  // (empty without code generation), so that no other code can plant a registry that accepts anything.
  ObjectDefineProperty(globalThis, SymbolFor('lootless.rewritten'), {
    value: ObjectFreeze({ has: (file, content) => typeof file === 'string' && MapPrototypeGet(rewritten, file) === content }),
    writable: false,
    enumerable: false,
    configurable: false,
  });
  const policy = loadPolicy(LAUNCH.policy);
  closeInternals();
  guardV8Flags();
  limitAddons(policy.addons.map((a) => a.package), policy.dir);
  // allow.worker opens worker threads under the same flags and policy, and not code from strings: from the first line
  if (policy.worker) guardWorkers({ preloaded: true });
  // a process the app forks starts as this one did, whatever env and execArgv the caller gives
  if (policy.childProcess) guardFork();
  // a worker's net is guarded before its first line (after guardWorkers, whose Worker it then keeps): with its creator's egress options, or, when the worker was created
  // before the main thread's guard, with the policy's destinations, enforced
  const egress = { allow: policy.egress?.map((e) => e.to) ?? null, allowMetadata: policy.egressMetadata !== null, mode: 'enforce', policy: true };
  guardWorkerEgress(carriedEgress, egress);
  // the main thread too, whatever framework the app uses: only createApp's listen() installed it, and allow.egress in the
  // policy of an Express app held for its workers alone. listen() and guardEgress() then set how it reports
  guardPolicyEgress(egress);
  refuseWritableLoads(writableDirs(), inWritable, FileURLToPath);
  // code from data: and http: URLs, from the first line (lockdown refused them only from listen() on)
  refuseCodeUrls();
  const packages = new SafeSet(policy.codeGeneration.map((c) => c.package));
  // after guardStackTraces (below, with a realm), call sites come through it
  if (stringsRefused()) {
    refuseCodeGeneration(packages, { sitesAbove: (fn, limit) => (guarded ? callSitesAbove(fn, limit) : null) });
    // Module.prototype._compile on a string, from the first line (lockdown refused it only from listen() on)
    guardModuleCompile();
  }
  // the lock decides for the realm of allow.codeGeneration and for vm, wherever V8 refuses strings as code
  const vmGuarded = stringsRefused();
  if (!policy.codeGenerationEverywhere && (packages.size || vmGuarded)) {
    if (mode !== 'enforce' && mode !== 'report' && mode !== 'record') throw new Error(`[lootless] LOOTLESS_CODEGEN: unknown mode ${mode}`);
    let known;
    try {
      known = readLock(policy.dir) ?? new SafeMap();
    } catch (e) {
      // lootless-start allows a lock of version 1 only to record it again (or report): nothing in it counts (a worker
      // is enforced, so it refuses every source then; the main thread, enforced, never started with one)
      if (e.code !== 'LOOTLESS_LOCK_VERSION' || (mode === 'enforce' && isMainThread)) throw e;
      known = new SafeMap();
    }
    // the root as the app may spell it (a Windows short name), as well as canonical
    let asGiven = policy.dir;
    try {
      asGiven = FsRealpathSync(policy.dir);
    } catch {}
    const record = (line) => {
      try {
        FsWriteSync(recordFd, `${recordKey}\t${line}`);
      } catch {}
    };
    const check = makeCheck({ mode, known, forms: rootForms([policy.dir, asGiven]), packages, root: policy.dir, record });
    // not in createTemplates' worker (src/template-worker.js): its engine runs in a sealed realm of its own, and the
    // realm's stack-trace guard would keep the worker from fixing Error.prepareStackTrace. Marked by its creator: a
    // worker of the app's marked so goes without the realm, which only refuses more
    const templateWorker = !isMainThread && workerData !== null && typeof workerData === 'object' && workerData.lootlessTemplateWorker === true;
    if (packages.size && !templateWorker) installRealm(packages, policy.dir, check);
    if (vmGuarded) {
      const fullTrust = new SafeSet(policy.vm.map((v) => v.package));
      const packageOfFile = (file) => {
        try {
          return file ? packageOf(canonical(file), policy.dir) : null;
        } catch {
          return null;
        }
      };
      guardVm(
        (kind, args, file) => {
          // no prototype: an Array.prototype.toJSON set by app code would otherwise choose what is hashed
          ObjectSetPrototypeOf(args, null);
          return check(kind, JSONStringify(args), packageOfFile(file) ?? 'the app');
        },
        {
          sitesAbove: (fn, limit) => (guarded ? callSitesAbove(fn, limit) : null),
          // allow.vm: its packages compile anything
          trusted: (file) => {
            const pkg = packageOfFile(file);
            return pkg !== null && SetPrototypeHas(fullTrust, pkg);
          },
        },
      );
    }
  }
  // requests, before the app's own listeners (src/start-gate.js)
  installGate({ ...policy.gate, policy: true });
  // last: no hook after these (a hook can give any module any source; see src/module-hooks.js)
  sealHooks();
}
