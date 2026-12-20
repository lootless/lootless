// What lootless-start runs before the app (--import). Always: V8's refusal of strings as code gets a message that names
// the calling package and the fix (refuseCodeGeneration). With a lootless.policy.json: native addons only from the
// packages in allow.addons, from the first line, and code generation for the packages in allow.codeGeneration only,
// and of known code only.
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
import { isMainThread } from 'node:worker_threads';
import { withHint, SEE, FIX_LINE } from './hints.js';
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
  ObjectSetPrototypeOf,
  ObjectGetOwnPropertyNames,
  JSONStringify,
  JSONParse,
  SymbolFor,
  ErrorCaptureStackTrace,
  MainError,
  StringPrototypeCharCodeAt,
  StringPrototypeEndsWith,
  StringPrototypeIncludes,
  StringPrototypeIndexOf,
  StringPrototypeReplaceAll,
  StringPrototypeSlice,
  StringPrototypeSplit,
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

// With a policy only, imported below: lockdown.js loads http, tls, and stream, which an app without one would wait for
// at every start (and in every worker)
let loadPolicy, packageOf, canonical, limitAddons, tameWorkers, LOCK_FILE, readLock, rootForms, sourceHash;

const SELF = import.meta.url;
const SELF_PATH = FileURLToPath(SELF);
const SRC_DIR = StringPrototypeSlice(SELF_PATH, 0, SELF_PATH.length - 'preload.js'.length); // Lootless's own frames
const NativeFunction = Function;
const CWD = `${process.cwd()}${process.platform === 'win32' ? '\\' : '/'}`; // shortens the app's own files in messages
const relative = (file) => (StringPrototypeStartsWith(file, CWD) ? StringPrototypeSlice(file, CWD.length) : file);
// the app's entry, for the record command in messages
const ENTRY = typeof process.argv[1] === 'string' && process.argv[1] !== '' ? relative(process.argv[1]) : 'app.js';
const NativeEvalError = EvalError;
const tokens = new SafeMap(); // token → the file it was issued for, until used
const rewritten = new SafeMap(); // file → the source the loader got for it (lockdown's Module._compile check accepts it)
const decoder = new SafeTextDecoder();
let realmFunction = null;
let rawCallSites = false; // take() and the recorder read callers' files
let guarded = false; // Error.prepareStackTrace is guardStackTraces' accessor
const rawSites = (_, sites) => sites;

const IMPORT_REFUSED = withHint('[lootless] import() is not available to generated code', 'generated code cannot load modules: pass what it needs in as data (a template\'s data or helpers)', SEE.codegen);
const IMPORT_IN_SOURCE = withHint('[lootless] code generation: import() is not available to generated code', 'generated code cannot load modules: pass what it needs in as data (a template\'s data or helpers)', SEE.codegen);
const refuseImport = () => {
  throw ObjectDefineProperty(new MainError(IMPORT_REFUSED), 'code', { value: 'ERR_LOOTLESS_IMPORT_REFUSED' });
};

/** The call sites above fn (all of them when fn is undefined), at most `limit`, raw (past the guard). */
function callSitesAbove(fn, limit) {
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
    vm.compileFunction(src, ['exports', 'require', 'module', '__filename', '__dirname']);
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

/** Raw call sites above fn, at most `limit`, whether or not guardStackTraces ran; [] when they cannot be had. */
function rawSitesAbove(fn, limit) {
  if (guarded) return callSitesAbove(fn, limit);
  const holder = {};
  const trace = ReflectGetOwnPropertyDescriptor(MainError, 'prepareStackTrace');
  const depth = ReflectGetOwnPropertyDescriptor(MainError, 'stackTraceLimit');
  const restore = (name, d) => (d ? ReflectDefineProperty(MainError, name, d) : ReflectDeleteProperty(MainError, name));
  if (!ReflectDefineProperty(MainError, 'stackTraceLimit', { value: limit, writable: true, enumerable: true, configurable: true })) return [];
  if (!ReflectDefineProperty(MainError, 'prepareStackTrace', { value: rawSites, writable: true, enumerable: false, configurable: true })) {
    restore('stackTraceLimit', depth);
    return [];
  }
  try {
    ErrorCaptureStackTrace(holder, fn);
    return holder.stack;
  } finally {
    restore('prepareStackTrace', trace);
    restore('stackTraceLimit', depth);
  }
}

/**
 * The file that called fn: the first frame above it outside Lootless and Node, or null. Only for the message: a
 * package can name any file it likes in a stack, so nothing is allowed or refused by it.
 */
function callerFile(fn) {
  try {
    const sites = rawSitesAbove(fn, 16);
    for (let i = 0; i < sites.length; i++) {
      const f = fileOf(sites[i]);
      if (typeof f !== 'string' || !(StringPrototypeIncludes(f, '/') || StringPrototypeIncludes(f, '\\'))) continue;
      if (StringPrototypeStartsWith(f, 'node:') || StringPrototypeStartsWith(f, SRC_DIR)) continue;
      if (packageOfFile(f) === 'lootless') continue; // another copy of Lootless (the app's, under a global lootless-start)
      return f;
    }
  } catch {}
  return null;
}

/** packageFromPath (src/hints.js) with built-ins captured at startup: app code may have changed split and startsWith. */
function packageOfFile(f) {
  try {
    const parts = StringPrototypeSplit(StringPrototypeReplaceAll(f, '\\', '/'), '/');
    let at = -1;
    for (let i = parts.length - 1; i >= 0; i--) {
      if (parts[i] === 'node_modules') {
        at = i;
        break;
      }
    }
    if (at === -1 || at + 2 >= parts.length) return null;
    if (!StringPrototypeStartsWith(parts[at + 1], '@')) return parts[at + 1];
    return at + 3 < parts.length ? `${parts[at + 1]}/${parts[at + 2]}` : null;
  } catch {
    return null;
  }
}

const POLICY_FILE = 'lootless.policy.json';

/** Why code generation was refused here, and what to change: V8's own message names neither. */
function codegenMessage(kind, file, packages) {
  const pkg = file ? packageOfFile(file) : null;
  const who = pkg ?? (file ? relative(file) : null);
  const head = `[lootless] code generation from strings is refused${who ? `: ${who} called ${kind}` : ` (${kind})`}`;
  const everywhere = `or "allow": { "codeGenerationEverywhere": { "reason": "..." } } in ${POLICY_FILE}, which allows it for the whole process`;
  const injection = `if the string came from a request, this refusal is the injection defense working: do not allow it`;
  if (pkg && kind === 'Function' && !(packages && SetPrototypeHas(packages, pkg))) {
    return withHint(
      head,
      `if ${pkg} compiles templates, schemas, or routes, name it in ${POLICY_FILE}: "allow": { "codeGeneration": [{ "package": "${pkg}", "reason": "..." }] }${FIX_LINE}then record what it generates: npx lootless-start --codegen record ${ENTRY}${FIX_LINE}that works where it calls Function by name; through globalThis.Function or a function's constructor (lodash's _.template), only allow.codeGenerationEverywhere does${FIX_LINE}${injection}`,
      SEE.codegen,
    );
  }
  if (pkg) {
    // allow.codeGeneration replaces the identifier Function in the package's modules, nothing else
    const via = kind === 'eval' ? 'eval' : kind === 'Function' ? 'globalThis.Function or a function\'s constructor' : `the ${kind} constructor`;
    const named = packages && SetPrototypeHas(packages, pkg) ? `${pkg} is in allow.codeGeneration, but` : 'allow.codeGeneration would not help:';
    return withHint(
      head,
      `${named} it reaches ${via}, which only allow.codeGenerationEverywhere opens (lodash's _.template is one such)${FIX_LINE}compile its templates ahead of time, or use a package that calls Function by name${FIX_LINE}${everywhere}${FIX_LINE}${injection}`,
      SEE.codegen,
    );
  }
  return withHint(
    head,
    `the app's own code cannot turn strings into code under lootless-start: write the function in code${FIX_LINE}for templates, createTemplates() compiles them in a sealed realm${FIX_LINE}${everywhere}`,
    SEE.templates,
  );
}

/**
 * Under V8's --disallow-code-generation-from-strings, from the first line: Function, eval, and the constructors of
 * async and generator functions refuse with a message that names the caller's package and the fix. V8 still refuses
 * what gets past them (a reference taken some other way), so they change the message, not what is allowed: they
 * refuse every call, as V8 would (eval of a non-string too). Writable and configurable, as the originals are, so that
 * lockdown() can replace them with its own; replaced by anything else, the refusal is V8's again.
 */
function refuseCodeGeneration(packages) {
  if (!CallSiteGetFileName) {
    const sample = callSitesOf()[0];
    CallSiteGetFileName = sample ? ObjectGetPrototypeOf(sample).getFileName ?? null : null;
  }
  const natives = [NativeFunction, ObjectGetPrototypeOf(async function () {}).constructor, ObjectGetPrototypeOf(function* () {}).constructor, ObjectGetPrototypeOf(async function* () {}).constructor];
  const kinds = ['Function', 'AsyncFunction', 'GeneratorFunction', 'AsyncGeneratorFunction'];
  const refusal = (kind, stub) => {
    const e = new NativeEvalError(codegenMessage(kind, callerFile(stub), packages));
    ErrorCaptureStackTrace(e, stub);
    return ObjectDefineProperty(e, 'code', { value: 'ERR_LOOTLESS_CODEGEN', writable: true, enumerable: false, configurable: true });
  };
  const loose = (value) => ({ value, writable: true, enumerable: false, configurable: true });
  const stubs = [];
  for (let i = 0; i < natives.length; i++) {
    const C = natives[i];
    const kind = kinds[i];
    // a function expression: new Function(...) must reach it (and be refused) as a constructor
    const stub = function (...args) {
      throw refusal(kind, stub);
    };
    ObjectDefineProperty(stub, 'name', { value: C.name });
    ObjectDefineProperty(stub, 'length', { value: 1 });
    // same prototype: instanceof Function and fn.constructor.name keep working
    ObjectDefineProperty(stub, 'prototype', { value: C.prototype, writable: false, enumerable: false, configurable: false });
    // AsyncFunction and the others inherit from Function, as the natives do
    if (i > 0) ObjectSetPrototypeOf(stub, stubs[0]);
    stubs[i] = stub;
    // the attributes the native's had (AsyncFunction.prototype.constructor is not writable)
    const d = ReflectGetOwnPropertyDescriptor(C.prototype, 'constructor');
    ObjectDefineProperty(C.prototype, 'constructor', { value: stub, writable: d.writable, enumerable: d.enumerable, configurable: d.configurable });
    if (i === 0) ObjectDefineProperty(globalThis, 'Function', loose(stub));
  }
  const evalStub = {
    eval(x) {
      throw refusal('eval', evalStub);
    },
  }.eval;
  ObjectDefineProperty(globalThis, 'eval', loose(evalStub));
}

/** Whether V8 refuses strings as code in this process (lootless-start's flag, unless the policy lifted it). */
function stringsRefused() {
  try {
    ReflectApply(NativeFunction, undefined, ['']);
    return false;
  } catch {
    return true;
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
  return function check(kind, source) {
    try {
      const h = sourceHash(kind, source, forms);
      if (MapPrototypeHas(known, h)) return '';
      const args = JSONParse(source);
      for (let i = 0; i < args.length; i++) if (RegExpExec(IMPORT, args[i])) return IMPORT_IN_SOURCE;
      if (mode === 'enforce') {
        return withHint(
          `[lootless] code generation: this source is not in ${LOCK_FILE} (sha256 ${StringPrototypeSlice(h, 0, 12)})`,
          `if the app generated it (a new template, schema, or route): npx lootless-start --codegen record app.js, then review the change to ${LOCK_FILE}${FIX_LINE}if it was built from input (a template a user wrote), it is an injection: do not record it; run such input in iso.transformer()`,
          SEE.codegen,
        );
      }
      if (!SetPrototypeHas(seen, h)) {
        SetPrototypeAdd(seen, h);
        const pkg = packageOfCaller();
        if (mode === 'record') record(`${h}\t${pkg}\n`);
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
  const setup = new vm.Script(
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
  guardStackTraces();
  module.registerHooks({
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
        const takeCall = `require(${JSONStringify(SELF_PATH)}).take(${JSONStringify(token)})`;
        // the leading ; ends a directive written without one ("use strict" followed by a line break); the body runs with
        // the arguments Node gave the module, as it would unwrapped
        const source = `${head};(function (Function, args) { return (function () {${rest}\n}).apply(this, args); }).call(this, ${takeCall}, arguments);`;
        MapPrototypeSet(rewritten, loaded, source);
        return { ...r, source };
      }
      return { ...r, format: format ?? 'module', source: `${head}import { take as __lootlessTake } from ${JSONStringify(SELF)}; const Function = __lootlessTake(${JSONStringify(token)});${rest}` };
    },
  });
}

// Installed only when lootless-start preloads this module (it sets the marker, which is removed here): imported later,
// by the app or by an import() of input, it installs nothing. In a worker thread the marker is gone (the main thread removed it), but the worker runs the same --import first
const preloaded = process.env.LOOTLESS_PRELOAD === '1' || (!isMainThread && process.execArgv.includes(`--import=${SELF}`));
const mode = process.env.LOOTLESS_CODEGEN || 'enforce';
const recordFd = Number(process.env.LOOTLESS_CODEGEN_FD);
delete process.env.LOOTLESS_PRELOAD;
delete process.env.LOOTLESS_CODEGEN;
delete process.env.LOOTLESS_CODEGEN_FD;
if (preloaded && process.env.LOOTLESS_POLICY) {
  // lockdown refuses Module.prototype._compile on anything but the file's own content; a CommonJS module of an allowed
  // package required after lockdown (lazily, by a route) compiles its rewritten source. Defined here first, always
  // (empty without code generation), so that no other code can plant a registry that accepts anything.
  ObjectDefineProperty(globalThis, SymbolFor('lootless.rewritten'), {
    value: ObjectFreeze({ has: (file, content) => typeof file === 'string' && MapPrototypeGet(rewritten, file) === content }),
    writable: false,
    enumerable: false,
    configurable: false,
  });
  // require, not await import(): this module is required by the CommonJS modules it rewrites (take), and require()
  // refuses a module with top-level await
  const load = module.createRequire(SELF);
  ({ loadPolicy, packageOf, canonical } = load('./policy.js'));
  ({ limitAddons, tameWorkers } = load('./lockdown.js'));
  ({ LOCK_FILE, readLock, rootForms, sourceHash } = load('./codegen-lock.js'));
  const policy = loadPolicy(process.env.LOOTLESS_POLICY);
  limitAddons(policy.addons.map((a) => a.package), policy.dir);
  // allow.worker opens worker threads, not code from strings: from the first line, as lockdown would later
  if (policy.worker) tameWorkers();
  const packages = new SafeSet(policy.codeGeneration.map((c) => c.package));
  if (stringsRefused()) refuseCodeGeneration(packages);
  if (packages.size && !policy.codeGenerationEverywhere) {
    if (mode !== 'enforce' && mode !== 'report' && mode !== 'record') throw new Error(`[lootless] LOOTLESS_CODEGEN: unknown mode ${mode}`);
    const known = readLock(policy.dir) ?? new SafeMap();
    // the root as the app may spell it (a Windows short name), as well as canonical
    let asGiven = policy.dir;
    try {
      asGiven = FsRealpathSync(policy.dir);
    } catch {}
    const record = (line) => {
      try {
        FsWriteSync(recordFd, line);
      } catch {}
    };
    installRealm(packages, policy.dir, makeCheck({ mode, known, forms: rootForms([policy.dir, asGiven]), packages, root: policy.dir, record }));
  }
} else if (preloaded && stringsRefused()) {
  // without a policy, lootless-start preloads this module for the message alone
  refuseCodeGeneration(null);
}
