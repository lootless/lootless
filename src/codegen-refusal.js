// V8's --disallow-code-generation-from-strings refuses with "Code generation from strings disallowed for this context":
// no package, no fix. Under lootless-start this module refuses first, from the first line, with a message that names
// the calling package and what to change. V8's flag still does the refusing; this changes the message only.
//
// lootless-start imports it (--import) when the app has no policy; with one, src/preload.js imports it and calls
// refuseCodeGeneration with the packages of allow.codeGeneration. Small on purpose: an app without a policy loads only
// this, src/primordials.js, and src/hints.js before it starts (and every worker does too).
import { guardWorkers, LAUNCH, writableDirs, inWritable } from './worker-guard.js';
import { isMainThread } from 'node:worker_threads';
import { guardFork } from './fork-guard.js';
import { guardV8Flags } from './v8-flags.js';
import { guardWorkerEgress } from './egress.js';
import { installGate } from './start-gate.js';
import { registerHooks, sealHooks, refuseWritableLoads, refuseCodeUrls } from './module-hooks.js';
import { closeInternals } from './isolation/seal-internals.js';
import { withHint, SEE, FIX_LINE } from './hints.js';
import {
  ArrayIsArray,
  ReflectOwnKeys,
  ReflectApply,
  ReflectConstruct,
  ReflectDefineProperty,
  ReflectGetOwnPropertyDescriptor,
  ReflectDeleteProperty,
  FileURLToPath,
  FsReadFileSync,
  FsRealpathSyncNative,
  SymbolFor,
  ObjectDefineProperty,
  ObjectGetPrototypeOf,
  ObjectSetPrototypeOf,
  ErrorCaptureStackTrace,
  MainError,
  StringPrototypeCharCodeAt,
  StringPrototypeIncludes,
  StringPrototypeReplaceAll,
  StringPrototypeSlice,
  StringPrototypeSplit,
  StringPrototypeStartsWith,
  RegExpPrototypeExec,
  SetPrototypeHas,
  SafeTextDecoder,
  TextDecoderPrototypeDecode,
} from './primordials-core.js';

const SELF = import.meta.url;
const SELF_PATH = FileURLToPath(SELF);
const SRC_DIR = StringPrototypeSlice(SELF_PATH, 0, SELF_PATH.length - 'codegen-refusal.js'.length); // Lootless's own frames
const NativeFunction = Function;
const NativeEvalError = EvalError;
const NativeTypeError = TypeError;
const ArrayBufferIsView = ArrayBuffer.isView;
const SEP = process.platform === 'win32' ? '\\' : '/';
// where the app runs, as given and canonical (a Windows short name, C:\\Users\\RUNNER~1, is another spelling)
const CWDS = [];
for (const dir of [process.cwd(), (() => { try { return FsRealpathSyncNative(process.cwd()); } catch { return null; } })()]) {
  if (dir) CWDS[CWDS.length] = `${dir}${SEP}`;
}
/** A file of the app, relative to where it runs: shorter in messages. */
function relative(file) {
  let canonical = null;
  try {
    canonical = FsRealpathSyncNative(file);
  } catch {}
  for (let i = 0; i < CWDS.length; i++) {
    if (StringPrototypeStartsWith(file, CWDS[i])) return StringPrototypeSlice(file, CWDS[i].length);
    if (canonical && StringPrototypeStartsWith(canonical, CWDS[i])) return StringPrototypeSlice(canonical, CWDS[i].length);
  }
  return file;
}
// the app's entry, for the record command in messages
const ENTRY = typeof process.argv[1] === 'string' && process.argv[1] !== '' ? relative(process.argv[1]) : 'app.js';
const rawSites = (_, sites) => sites;
let CallSiteGetFileName = null;
let sitesAbove = () => null; // src/preload.js passes its own once it guards Error.prepareStackTrace
const fileOf = (site) => {
  const name = site && CallSiteGetFileName ? ReflectApply(CallSiteGetFileName, site, []) : null;
  return typeof name === 'string' && StringPrototypeStartsWith(name, 'file:') ? FileURLToPath(name) : name;
};

/** Raw call sites above fn, at most `limit`, whether or not guardStackTraces ran; [] when they cannot be had. */
function rawSitesAbove(fn, limit) {
  // Node asks globalThis.Error.prepareStackTrace first: a stand-in Error of the app's would hand back sites it chose
  const g = ReflectGetOwnPropertyDescriptor(globalThis, 'Error');
  if (!g || g.value !== MainError) return [];
  const custom = sitesAbove(fn, limit);
  if (custom) return custom;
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
export function refuseCodeGeneration(packages, options = {}) {
  if (options.sitesAbove) sitesAbove = options.sitesAbove;
  const sample = rawSitesAbove(undefined, 1)[0];
  CallSiteGetFileName = sample ? ObjectGetPrototypeOf(sample).getFileName ?? null : null;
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

// ── vm: V8's flag does not reach it. vm.Script, vm.runInThisContext and the others compile a string in the main context
// (process and all) whatever the flag says, so a template injection in a library that compiles with vm would pass
// the lock by. Each one that compiles is guarded: allowed when the source is in lootless.codegen.lock (any caller: the
// lock, not who calls, decides, as for allow.codeGeneration), when the calling package is in allow.vm, or when the
// caller is Lootless's own code that compiles fixed sources (the sealed realm's boot script, lootless-build's syntax
// check). Without a policy there is no lock: every string is refused. Who calls is read from the stack: a frame
// can be given any file name only by code that could already compile.

// Lootless files whose vm calls compile only their own fixed sources or files from disk; other Lootless frames (the
// wrappers of src/lockdown.js) pass a caller's string on, so the frame above them decides
const VM_OWN = ['sealed-realm.js', 'build.js'];
const isOwn = (f, dir) => {
  for (let i = 0; i < VM_OWN.length; i++) if (f === `${dir}${VM_OWN[i]}`) return true;
  return false;
};

/** The folder of a file, with its separator. */
function dirOf(f) {
  let end = f.length;
  while (end > 0 && f[end - 1] !== '/' && f[end - 1] !== '\\') end--;
  return StringPrototypeSlice(f, 0, end);
}

/** An array of the arguments from `from` on, without an iterator (app code may have replaced Array's). */
function argsFrom(args, from, first) {
  const out = [first];
  for (let i = from; i < args.length; i++) out[out.length] = args[i];
  return out;
}

// a frame of V8's own stack text: "at name (file:line:column)" or "at file:line:column"
const FRAME = /^\s+at (?:.*\((.+):\d+:\d+\)|(.+):\d+:\d+)$/;

/**
 * The files of the frames above fn from V8's stack text, for where call sites cannot be had: a thread that froze
 * Error (the template worker). Only when Error.prepareStackTrace is a plain undefined, so that the text is V8's own
 * and no function of the app's wrote it; otherwise [] (and vm is refused).
 */
function filesFromText(fn) {
  const d = ReflectGetOwnPropertyDescriptor(MainError, 'prepareStackTrace');
  if (d && (!('value' in d) || d.value !== undefined)) return [];
  const holder = {};
  ErrorCaptureStackTrace(holder, fn);
  const text = holder.stack;
  if (typeof text !== 'string') return [];
  const lines = StringPrototypeSplit(text, '\n');
  const files = [];
  for (let i = 1; i < lines.length; i++) {
    const m = RegExpPrototypeExec(FRAME, lines[i]);
    if (!m) continue;
    const f = m[1] ?? m[2];
    files[files.length] = StringPrototypeStartsWith(f, 'file:') ? FileURLToPath(f) : f;
  }
  return files;
}

/**
 * Who called a vm function: { own: true } for Lootless's fixed sources, else { file } (null: no file found), and
 * whether node:repl is on the way (a REPL evaluates what it reads through Node's internals, past this guard: starting
 * one is what is checked).
 */
function vmCaller(fn) {
  let repl = false;
  let node = null; // the Node module that called vm, when the call came from Node itself
  try {
    const sites = rawSitesAbove(fn, 24);
    const files = [];
    for (let i = 0; i < sites.length; i++) files[i] = fileOf(sites[i]);
    if (sites.length === 0) {
      const fromText = filesFromText(fn);
      for (let i = 0; i < fromText.length; i++) files[i] = fromText[i];
    }
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      if (typeof f === 'string' && (StringPrototypeStartsWith(f, 'node:repl') || StringPrototypeStartsWith(f, 'node:internal/repl'))) repl = true;
      if (typeof f === 'string' && StringPrototypeStartsWith(f, 'node:')) {
        if (node === null) node = f;
        continue;
      }
      if (typeof f !== 'string' || !(StringPrototypeIncludes(f, '/') || StringPrototypeIncludes(f, '\\'))) continue;
      if (StringPrototypeStartsWith(f, SRC_DIR)) {
        if (isOwn(f, SRC_DIR)) return { own: true, file: f, repl };
        continue;
      }
      // another copy of Lootless (the app's, under a global lootless-start): its own files, as they are on disk
      if (packageOfFile(f) === 'lootless') {
        if (isOwn(f, dirOf(f)) && realOwn(f)) return { own: true, file: f, repl };
        continue;
      }
      return { own: false, file: f, repl, node };
    }
  } catch {}
  return { own: false, file: null, repl, node };
}

/** A file of another copy of Lootless that is there, under the name the stack gives (src/<name> of the package). */
function realOwn(f) {
  try {
    return FsRealpathSyncNative(f) === f && StringPrototypeIncludes(StringPrototypeReplaceAll(f, '\\', '/'), '/node_modules/lootless/src/');
  } catch {
    return false;
  }
}

/** Why vm was refused, without a policy (with one, src/preload.js says it). */
function vmMessage(kind, file) {
  const pkg = file ? packageOfFile(file) : null;
  const who = pkg ?? (file ? relative(file) : 'the app');
  return withHint(
    `[lootless] vm: ${who} compiled a string with ${kind}, which runs it as code with all of Node; refused`,
    `with a lootless.policy.json, code that is recorded in lootless.codegen.lock may be compiled: npx lootless-start --codegen record ${ENTRY}${FIX_LINE}a package that must compile what it cannot record (jsdom runs a page's scripts): "allow": { "vm": [{ "package": "${pkg ?? '<package>'}", "reason": "..." }] }${FIX_LINE}code that is not the app's runs in an isolate: iso.transformer(), not vm${FIX_LINE}if the string came from a request, this refusal is the injection defense working: do not allow it`,
    SEE.codegen,
  );
}

const REPL_REFUSED = withHint('[lootless] vm: a REPL (node:repl) evaluates what it reads as code with all of Node; refused', 'a package that starts one on purpose goes in allow.vm: "allow": { "vm": [{ "package": "<package>", "reason": "..." }] }', SEE.codegen);

// Node's own calls of vm with a fixed source: Node 22's internal/util takes another realm's global with
// runInNewContext('this') (web streams use it). Only these, from that module, are passed; a REPL is not one of them
const NODE_FIXED = [['node:internal/util', 'this']];
const nodeFixed = (node, args) => {
  if (node === null || args.length !== 1) return false;
  for (let i = 0; i < NODE_FIXED.length; i++) if (node === NODE_FIXED[i][0] && args[0] === NODE_FIXED[i][1]) return true;
  return false;
};

// "//# sourceURL=name" (or //@) in a source names its frames: a source checked against the lock may not take the name of
// a file whose frames are trusted
const SOURCE_URL = /[#@]\s*sourceURL\s*=\s*(\S+)/g;

/**
 * Guard vm's compiling functions. decide(kind, args, file) returns '' to allow or the refusal's message; without
 * decide (no policy), every string is refused. options.trusted(file): whether a file's package may compile anything
 * (allow.vm). args: the strings compiled (compileFunction's parameters, then its body). The string given is coerced
 * once and that string is what vm compiles, and the options vm reads (cachedData, filename) are read once and passed
 * as read, so that what was checked runs. A caller that is not trusted may not pass cachedData (V8 checks a code cache
 * against the source's length only: other code of that length would run), nor name its code after a trusted file.
 */
export function guardVm(decide = null, options = {}) {
  if (options.sitesAbove) sitesAbove = options.sitesAbove;
  const trustedFile = typeof options.trusted === 'function' ? options.trusted : () => false;
  if (!CallSiteGetFileName) {
    const sample = rawSitesAbove(undefined, 1)[0];
    CallSiteGetFileName = sample ? ObjectGetPrototypeOf(sample).getFileName ?? null : null;
  }
  const vm = process.getBuiltinModule('node:vm');
  // A new context may turn strings into code whatever the main one may (Node's default for each), and its Function works
  // from anywhere: refused in every context but those of Lootless's own fixed sources and of packages in allow.vm
  const noStrings = (opts, key, fn, filenameForm = false) => {
    const caller = vmCaller(fn);
    if (caller.own || (!caller.repl && caller.file !== null && trustedFile(caller.file) === true)) return opts;
    const given = filenameForm && typeof opts === 'string' ? { filename: opts } : opts === undefined ? {} : opts;
    if (given === null || typeof given !== 'object' || ArrayIsArray(given)) return opts; // vm refuses it with its own error
    const cg = given[key];
    if (cg !== undefined && (cg === null || typeof cg !== 'object')) return opts;
    const strings = cg === undefined ? undefined : cg.strings;
    if (strings === true) throw refuse(withHint(`[lootless] vm: a context with code generation from strings (${key}.strings) is refused`, `code that is not the app's runs in an isolate: iso.transformer(), not a vm context${FIX_LINE}a package that needs one (jsdom) goes in allow.vm: "allow": { "vm": [{ "package": "<package>", "reason": "..." }] }`, SEE.codegen), fn);
    const wasm = cg === undefined ? undefined : cg.wasm;
    const out = {};
    const keys = ReflectOwnKeys(given);
    for (let i = 0; i < keys.length; i++) {
      const d = ReflectGetOwnPropertyDescriptor(given, keys[i]);
      if (keys[i] !== key && d && d.enumerable) ObjectDefineProperty(out, keys[i], { value: given[keys[i]], writable: true, enumerable: true, configurable: true });
    }
    const kept = { strings: false };
    if (wasm !== undefined) kept.wasm = wasm;
    ObjectDefineProperty(out, key, { value: kept, writable: true, enumerable: true, configurable: true });
    ObjectSetPrototypeOf(out, ObjectGetPrototypeOf(given));
    return out;
  };
  const refuse = (why, fn) => {
    const e = new NativeEvalError(why);
    ErrorCaptureStackTrace(e, fn);
    return ObjectDefineProperty(e, 'code', { value: 'ERR_LOOTLESS_CODEGEN', writable: true, enumerable: false, configurable: true });
  };
  // a name whose frames would be trusted: Lootless's own files (any copy), or a file of a package in allow.vm
  const trustedName = (name) => {
    if (typeof name !== 'string') return false;
    let f = name;
    try {
      if (StringPrototypeStartsWith(f, 'file:')) f = FileURLToPath(f);
    } catch {}
    if (StringPrototypeStartsWith(f, SRC_DIR) || packageOfFile(f) === 'lootless') return true;
    try {
      return trustedFile(f) === true;
    } catch {
      return false;
    }
  };
  const named = (source) => {
    SOURCE_URL.lastIndex = 0;
    let m;
    while ((m = RegExpPrototypeExec(SOURCE_URL, source)) !== null) if (trustedName(m[1])) return true;
    return false;
  };
  /** Check a call; returns the options to pass on (read once), or throws the refusal. */
  const gate = (kind, args, opts, fn) => {
    const caller = vmCaller(fn);
    if (caller.own || (!caller.repl && nodeFixed(caller.node, args))) return opts;
    const trusted = caller.file !== null && trustedName(caller.file) && !(StringPrototypeStartsWith(caller.file, SRC_DIR) || packageOfFile(caller.file) === 'lootless');
    // options vm reads, read once: a getter answers only here
    let pass = opts;
    let cachedData;
    let filename;
    if (typeof opts === 'string') filename = opts;
    else if (opts !== null && (typeof opts === 'object' || typeof opts === 'function')) {
      cachedData = opts.cachedData;
      filename = opts.filename;
      // a plain object of its own properties, each read once, and the two read above; inherited ones stay inherited
      // (vm reads some through the prototype, and runInNewContext copies only own ones). An array or a function goes
      // on as it is, for vm to refuse with its own error
      if (!ArrayIsArray(opts) && typeof opts === 'object') {
        pass = {};
        const keys = ReflectOwnKeys(opts);
        for (let i = 0; i < keys.length; i++) {
          const k = keys[i];
          if (k === 'cachedData' || k === 'filename') continue;
          const d = ReflectGetOwnPropertyDescriptor(opts, k);
          if (d && d.enumerable) ObjectDefineProperty(pass, k, { value: opts[k], writable: true, enumerable: true, configurable: true });
        }
        ObjectDefineProperty(pass, 'cachedData', { value: cachedData, writable: true, enumerable: true, configurable: true });
        ObjectDefineProperty(pass, 'filename', { value: filename, writable: true, enumerable: true, configurable: true });
        ObjectSetPrototypeOf(pass, ObjectGetPrototypeOf(opts));
      }
    }
    if (trusted) return pass;
    if (caller.repl) throw refuse(REPL_REFUSED, fn);
    // what vm would take as a cache (a Buffer, a typed array, a DataView); anything else, vm refuses with its own error
    if (ArrayBufferIsView(cachedData)) throw refuse(withHint(`[lootless] vm: ${kind} with cachedData runs the code that cache was made from, which need not be the source checked; refused`, `compile without cachedData, or name the package in allow.vm`, SEE.codegen), fn);
    let spoof = trustedName(filename);
    for (let i = 0; i < args.length && !spoof; i++) spoof = named(args[i]);
    if (spoof) throw refuse(withHint(`[lootless] vm: ${kind} names its code after a file of Lootless or of a package in allow.vm (filename or sourceURL); refused`, `name it after a file of its own`, SEE.codegen), fn);
    let why;
    try {
      why = decide ? decide(kind, args, caller.file) : vmMessage(kind, caller.file);
    } catch {
      why = vmMessage(kind, caller.file);
    }
    if (why !== '') throw refuse(why, fn);
    return pass;
  };
  // Loading node:repl is what is checked, by name: until Node 24 it called vm as it loaded, and Node 26 no longer does,
  // so the check above sees one only when it makes a context
  const mayRepl = (file) => typeof file === 'string' && trustedFile(file) === true;
  const isRepl = (id) => id === 'node:repl' || id === 'repl';
  registerHooks({
    resolve(specifier, context, next) {
      // the name as written, or what it leads to: a package's "imports" can call it #anything
      const resolved = isRepl(specifier) ? null : next(specifier, context);
      if (resolved === null || isRepl(resolved?.url)) {
        // require: who calls, from the stack (createRequire and Module._load take any file name as the parent). An
        // import: the module that holds it, as the loader knows it
        let required = false;
        const conditions = context.conditions;
        for (let i = 0; conditions && i < conditions.length; i++) if (conditions[i] === 'require') required = true;
        let file = null;
        try {
          file = required ? vmCaller(undefined).file : FileURLToPath(context.parentURL);
        } catch {}
        if (!mayRepl(file)) throw refuse(REPL_REFUSED, undefined);
      }
      return resolved ?? next(specifier, context);
    },
  });
  const getBuiltin = process.getBuiltinModule;
  const getBuiltinModule_ = {
    getBuiltinModule(id) {
      if (isRepl(id) && !mayRepl(vmCaller(getBuiltinModule_).file)) throw refuse(REPL_REFUSED, getBuiltinModule_);
      return ReflectApply(getBuiltin, process, [id]);
    },
  }.getBuiltinModule;
  ObjectDefineProperty(process, 'getBuiltinModule', { value: getBuiltinModule_, writable: true, enumerable: true, configurable: true });
  const loose = (value) => ({ value, writable: true, enumerable: true, configurable: true });
  const text = (code) => (code === undefined ? '' : `${code}`);
  // the functions that take a string and compile it as a script; where their options are
  const at = { runInThisContext: 1, runInNewContext: 2, runInContext: 2 };
  for (const name of ['runInThisContext', 'runInNewContext', 'runInContext']) {
    const original = vm[name];
    if (typeof original !== 'function') continue;
    const wrapped = {
      [name](code) {
        const c = text(code);
        const call = argsFrom(arguments, 1, c);
        const i = at[name];
        const pass = gate(`vm.${name}`, [c], call[i], wrapped);
        if (call.length > i) call[i] = pass;
        if (name === 'runInNewContext') {
          if (call.length < 2) call[1] = undefined;
          call[2] = noStrings(call[2], 'contextCodeGeneration', wrapped, true);
        }
        return ReflectApply(original, this, call);
      },
    }[name];
    ObjectDefineProperty(wrapped, 'length', { value: original.length });
    ObjectDefineProperty(vm, name, loose(wrapped));
  }
  const originalCreate = vm.createContext;
  const createContext_ = function createContext(contextObject, opts) {
    const pass = noStrings(opts, 'codeGeneration', createContext_);
    // called with no argument at all, vm makes the object itself
    return arguments.length === 0 ? ReflectApply(originalCreate, this, [undefined, pass]) : ReflectApply(originalCreate, this, [contextObject, pass]);
  };
  ObjectDefineProperty(createContext_, 'length', { value: originalCreate.length });
  ObjectDefineProperty(vm, 'createContext', loose(createContext_));
  // lootless-ignore vm: wraps the method of scripts, whose source was checked when they were made
  const scriptPrototype = vm.Script.prototype;
  const scriptRun = scriptPrototype.runInNewContext;
  const scriptRun_ = function runInNewContext(contextObject, opts) {
    return ReflectApply(scriptRun, this, [contextObject, noStrings(opts, 'contextCodeGeneration', scriptRun_)]);
  };
  ObjectDefineProperty(scriptRun_, 'length', { value: scriptRun.length });
  ObjectDefineProperty(scriptPrototype, 'runInNewContext', { value: scriptRun_, writable: true, enumerable: false, configurable: true });
  // compileFunction validates its arguments (strings only); what is not a string goes to it as given, to be refused
  // with its own error, in a fresh array (a proxy could answer otherwise the second time)
  // lootless-ignore vm: the guard's own reference, called only after the check
  const compileFunction = vm.compileFunction;
  const compileFunction_ = {
    compileFunction(code, params) {
      let copy = params;
      let strings = typeof code === 'string';
      if (ArrayIsArray(params)) {
        copy = [];
        for (let i = 0; i < params.length; i++) {
          const p = params[i];
          if (typeof p !== 'string') strings = false;
          copy[i] = p;
        }
      } else if (params !== undefined) strings = false;
      const call = argsFrom(arguments, 1, code);
      call[1] = copy;
      if (strings) {
        const checked = [];
        if (copy !== undefined) for (let i = 0; i < copy.length; i++) checked[i] = copy[i];
        checked[checked.length] = code;
        const pass = gate('vm.compileFunction', checked, call[2], compileFunction_);
        if (call.length > 2) call[2] = pass;
      }
      return ReflectApply(compileFunction, this, call);
    },
  }.compileFunction;
  ObjectDefineProperty(compileFunction_, 'length', { value: compileFunction.length });
  ObjectDefineProperty(vm, 'compileFunction', loose(compileFunction_));
  // the classes: a class whose instances are the original's, made through it; the original is not reachable from it
  // (its prototype is Function.prototype, and the original prototype's constructor is the guarded class)
  for (const name of ['Script', 'SourceTextModule']) {
    const Original = vm[name];
    if (typeof Original !== 'function') continue;
    const coerce = name === 'Script' ? text : (s) => s; // SourceTextModule validates its own: a string only
    // a function, not a class: a class's prototype property cannot be made the original's
    const Guarded = {
      [name]: function (source) {
        if (new.target === undefined) throw new NativeTypeError(`Class constructor ${name} cannot be invoked without 'new'`);
        const c = coerce(source);
        const call = argsFrom(arguments, 1, c);
        if (typeof c === 'string') {
          const pass = gate(`vm.${name}`, [c], call[1], Guarded);
          if (call.length > 1) call[1] = pass;
        }
        return ReflectConstruct(Original, call, new.target === Guarded ? Original : new.target);
      },
    }[name];
    ObjectDefineProperty(Guarded, 'length', { value: Original.length });
    ObjectDefineProperty(Guarded, 'prototype', { value: Original.prototype, writable: false, enumerable: false, configurable: false });
    const d = ReflectGetOwnPropertyDescriptor(Original.prototype, 'constructor');
    ObjectDefineProperty(Original.prototype, 'constructor', { value: Guarded, writable: d ? d.writable : true, enumerable: false, configurable: d ? d.configurable : true });
    ObjectDefineProperty(vm, name, loose(Guarded));
  }
  // import { Script } from 'node:vm' reads the module's live bindings: they follow the properties
  process.getBuiltinModule('node:module').syncBuiltinESMExports();
}

/**
 * Module.prototype._compile turns a string into a CommonJS module: Node's loader passes it what it read from the
 * module's file, and anything else (new Module()._compile(input), what require-from-string does) is code from a
 * string, which V8's flag does not stop. From the first line, a call goes on when it is the loader's: the module
 * Module.prototype.load is loading, once (whatever extension loads it, so a require hook that transforms a file, as
 * pirates or node-hook do, keeps working). Any other call is compared with the file on disk (and, under a policy, the
 * realm's sources for packages in allow.codeGeneration), and refused when it differs. Node compiles the module's
 * source inside Module.wrap's text when that was replaced: then every call is refused. lockdown() at listen() wraps
 * it again.
 */
export function guardModuleCompile() {
  const Module = process.getBuiltinModule('node:module').Module;
  const compile = Module.prototype._compile;
  const originalLoad = Module.prototype.load;
  const wrap = Module.wrap;
  const wrapper = Module.wrapper;
  // its two texts as well: they can be set in place, which leaves the array the same (a proxy of Node's, so read as
  // descriptors: an accessor put there could answer the check with one text and the compiler with another)
  const wrapperText = (i) => ReflectGetOwnPropertyDescriptor(wrapper, i)?.value;
  const before = wrapperText(0);
  const after = wrapperText(1);
  const wrapped = () => Module.wrap !== wrap || Module.wrapper !== wrapper || wrapperText(0) !== before || wrapperText(1) !== after;
  // the realm's registry, as the preload defined it (non-configurable) before any other code ran; without a policy
  // there is none, and a registry app code plants later is not looked up
  const rewritten = LAUNCH.policy ? ReflectGetOwnPropertyDescriptor(globalThis, SymbolFor('lootless.rewritten'))?.value : undefined;
  let loading = null; // the module load() is loading, until its _compile starts
  // the hook that refuses modules in folders the app may write sees what require() and import resolve; a path handed to
  // these functions directly (new Module().load('./data/x.js')) comes past it
  const dirs = writableDirs();
  // a file of the compile cache runs in place of the module it is for, checked by length and checksum only (see
  // bin/lootless-start.js, which turns the cache off): asking for it answers that it is off
  if (LAUNCH.started && typeof Module.enableCompileCache === 'function') {
    const off = { status: Module.constants.compileCacheStatus.DISABLED };
    ObjectDefineProperty(Module, 'enableCompileCache', { value: () => ({ ...off }), writable: false, configurable: false, enumerable: true });
    Module.syncBuiltinESMExports();
  }
  const fromWritable = (file, fn) => {
    if (dirs.length && typeof file === 'string' && inWritable(file, dirs)) throw refused('from a directory the app may write', fn);
  };
  for (const ext of ['.js', '.node']) {
    const original = Module._extensions[ext];
    if (!dirs.length || typeof original !== 'function') continue;
    const guarded = function (mod, filename) {
      fromWritable(filename, guarded);
      return ReflectApply(original, this, arguments);
    };
    Module._extensions[ext] = guarded;
  }
  // native code: under a policy limitAddons (src/lockdown.js) names the packages; without one, not from these folders
  if (dirs.length && !LAUNCH.policy && typeof process.dlopen === 'function') {
    const dlopen = process.dlopen;
    const dlopen_ = function (mod, filename) {
      let file = `${filename}`; // read once
      // what cannot be resolved (a name without its extension, which Windows adds) is not known to be elsewhere
      try {
        file = FsRealpathSyncNative(file);
      } catch {
        throw refused('from a native library whose path does not resolve', dlopen_);
      }
      fromWritable(file, dlopen_);
      const args = [mod, file];
      for (let i = 2; i < arguments.length; i++) args[i] = arguments[i];
      return ReflectApply(dlopen, process, args);
    };
    ObjectDefineProperty(process, 'dlopen', { value: dlopen_, writable: true, enumerable: true, configurable: true });
  }
  // the loader reads files with fs.readFileSync, as it is then: replaced, it can say anything is in the file
  const nodeFs = process.getBuiltinModule('node:fs');
  const readsFiles = () => ReflectGetOwnPropertyDescriptor(nodeFs, 'readFileSync')?.value === FsReadFileSync;
  // import reads with either
  const promises = nodeFs.promises;
  const readFile = ReflectGetOwnPropertyDescriptor(promises, 'readFile')?.value;
  guardImports(() => readsFiles() && ReflectGetOwnPropertyDescriptor(promises, 'readFile')?.value === readFile, rewritten);
  let read = true; // whether it was Node's own when the load began
  const load_ = function load(filename) {
    fromWritable(filename, load_);
    const readBefore = read;
    read = readsFiles();
    const before = loading;
    loading = this;
    try {
      return ReflectApply(originalLoad, this, arguments);
    } finally {
      loading = before;
      read = readBefore;
    }
  };
  ObjectDefineProperty(load_, 'length', { value: originalLoad.length });
  ObjectDefineProperty(Module.prototype, 'load', { value: load_, writable: true, enumerable: false, configurable: true });
  const refused = (why, fn) => {
    const e = new NativeEvalError(withHint(`[lootless] lootless-start: compiling a module ${why} is refused (Module.prototype._compile)`, 'load the module from its file (require or import), or bundle it ahead of time; there is no exception for this', SEE.inProcess));
    ErrorCaptureStackTrace(e, fn);
    return ObjectDefineProperty(e, 'code', { value: 'ERR_LOOTLESS_LOCKDOWN', writable: true, enumerable: false, configurable: true });
  };
  const _compile = function _compile(content, filename) {
    if (wrapped()) throw refused('inside a replaced Module.wrap', _compile);
    fromWritable(filename, _compile);
    if (loading !== null && this === loading && read && readsFiles()) {
      loading = null; // once: the module's own code may not compile another string as itself
      return ReflectApply(compile, this, arguments);
    }
    let same = false;
    try {
      same = typeof filename === 'string' && typeof content === 'string' && (FsReadFileSync(filename, 'utf8') === content || (rewritten !== undefined && rewritten.has(filename, content) === true));
    } catch {}
    if (!same) throw refused('from a string', _compile);
    return ReflectApply(compile, this, arguments);
  };
  ObjectDefineProperty(_compile, 'length', { value: compile.length });
  // as Node defines it: lockdown() replaces it with its own wrapper (which calls this one)
  ObjectDefineProperty(Module.prototype, '_compile', { value: _compile, writable: true, enumerable: false, configurable: true });
}

/**
 * import compiles what the loader read: with fs.readFileSync replaced, what that said, decoded by TextDecoder. The
 * decoder's method is fixed in place. Once readFileSync is not Node's (tracing tools wrap it), each file imported is
 * compared with what is on disk, as Module.prototype._compile does for require: a load hook, added when first needed,
 * since any load hook makes Node load CommonJS another way.
 */
function guardImports(readsFiles, rewritten) {
  const decode = ReflectGetOwnPropertyDescriptor(TextDecoder.prototype, 'decode');
  if (decode?.configurable) {
    // an accessor: an instance may still be given its own; to assign to the prototype does nothing, and does not throw
    const proto = TextDecoder.prototype;
    ObjectDefineProperty(proto, 'decode', {
      get() { return decode.value; },
      set(value) { if (this !== proto) ObjectDefineProperty(this, 'decode', { value, writable: true, enumerable: true, configurable: true }); },
      enumerable: decode.enumerable,
      configurable: false,
    });
  }
  // a loader registered before the app (NODE_OPTIONS) may change sources, which then differ from the file by design
  const loaders = RegExpPrototypeExec(/--(?:import|require|loader|experimental-loader)\b|(?:^|\s)-r\b/, LAUNCH.nodeOptions) !== null;
  let hooked = false;
  const load = (url, context, next) => {
    const r = next(url, context);
    if (r?.source === null || r?.source === undefined || typeof url !== 'string' || !StringPrototypeStartsWith(url, 'file:')) return r;
    if (r.format === 'wasm' || r.format === 'addon') return r;
    const file = FileURLToPath(url);
    const noBom = (s) => (StringPrototypeCharCodeAt(s, 0) === 0xfeff ? StringPrototypeSlice(s, 1) : s);
    const text = noBom(typeof r.source === 'string' ? r.source : TextDecoderPrototypeDecode(new SafeTextDecoder(), r.source));
    let same = false;
    try {
      same = noBom(FsReadFileSync(file, 'utf8')) === text || (rewritten !== undefined && rewritten.has(file, text) === true);
    } catch {}
    if (same) return { ...r, source: text };
    if (loaders) return r;
    throw ObjectDefineProperty(new NativeEvalError(withHint(`[lootless] lootless-start: ${file} was not loaded: fs.readFileSync was replaced, and what it gave is not what is in the file`, 'load the module from its file; a loader that changes sources goes in NODE_OPTIONS="--import your-loader", before the app', SEE.inProcess)), 'code', { value: 'ERR_LOOTLESS_LOCKDOWN' });
  };
  registerHooks({
    resolve(specifier, context, next) {
      if (!hooked && !readsFiles()) {
        hooked = true;
        registerHooks({ load });
      }
      return next(specifier, context);
    },
  });
}

/** Whether V8 refuses strings as code in this process (lootless-start's flag, unless the policy lifted it). */
export function stringsRefused() {
  try {
    ReflectApply(NativeFunction, undefined, ['']);
    return false;
  } catch {
    return true;
  }
}

// Imported by lootless-start for an app without a policy (it sets the marker; src/preload.js removes it when there is
// a policy, and calls refuseCodeGeneration itself). A worker runs the same --import, without the marker. A module is
// evaluated once per thread, so with that --import this evaluation is the one lootless-start asked for.
const preloaded = process.env.LOOTLESS_PRELOAD === '1' || process.execArgv.includes(`--import=${SELF}`);
// lootless-start always says how the gate runs: without it, this process was started with the app's options and an
// environment of its own, and would not know the folders the app may write
if (process.execArgv.includes(`--import=${SELF}`) && !LAUNCH.policy && !LAUNCH.gate) throw new Error(withHint('[lootless] lootless-start: this process was started with the options of an app under lootless-start, without the LOOTLESS_ variables of its environment', 'start it with child_process.fork, which passes both, or keep process.env in the env option', SEE.inProcess));
if (preloaded && !LAUNCH.policy) {
  delete process.env.LOOTLESS_PRELOAD;
  closeInternals();
  guardV8Flags();
  if (stringsRefused()) {
    refuseCodeGeneration(null);
    guardVm(null);
    guardModuleCompile();
  }
  refuseCodeUrls();
  // --allow-worker: workers under the same flags, from the first line (src/worker-guard.js)
  if (process.execArgv.includes('--allow-worker')) guardWorkers({ preloaded: true });
  if (process.execArgv.includes('--allow-child-process')) guardFork();
  // in a worker created after the main thread's egress guard: the same guard, before the worker's first line
  if (!isMainThread) guardWorkerEgress(process.env.LOOTLESS_EGRESS || '');
  delete process.env.LOOTLESS_EGRESS;
  refuseWritableLoads(writableDirs(), inWritable, FileURLToPath);
  installGate({ mode: LAUNCH.gate || 'report' });
  sealHooks();
}
