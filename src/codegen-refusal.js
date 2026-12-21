// V8's --disallow-code-generation-from-strings refuses with "Code generation from strings disallowed for this context":
// no package, no fix. Under lootless-start this module refuses first, from the first line, with a message that names
// the calling package and what to change. V8's flag still does the refusing; this changes the message only.
//
// lootless-start imports it (--import) when the app has no policy; with one, src/preload.js imports it and calls
// refuseCodeGeneration with the packages of allow.codeGeneration. Small on purpose: an app without a policy loads only
// this, src/primordials.js, and src/hints.js before it starts (and every worker does too).
import { guardWorkers, LAUNCH, writableDirs, inWritable } from './worker-guard.js';
import { isMainThread } from 'node:worker_threads';
import { guardWorkerEgress } from './egress.js';
import { sealHooks, refuseWritableLoads } from './module-hooks.js';
import { withHint, SEE, FIX_LINE } from './hints.js';
import {
  ReflectApply,
  ReflectDefineProperty,
  ReflectGetOwnPropertyDescriptor,
  ReflectDeleteProperty,
  FileURLToPath,
  FsRealpathSyncNative,
  ObjectDefineProperty,
  ObjectGetPrototypeOf,
  ObjectSetPrototypeOf,
  ErrorCaptureStackTrace,
  MainError,
  StringPrototypeIncludes,
  StringPrototypeReplaceAll,
  StringPrototypeSlice,
  StringPrototypeSplit,
  StringPrototypeStartsWith,
  SetPrototypeHas,
} from './primordials-core.js';

const SELF = import.meta.url;
const SELF_PATH = FileURLToPath(SELF);
const SRC_DIR = StringPrototypeSlice(SELF_PATH, 0, SELF_PATH.length - 'codegen-refusal.js'.length); // Lootless's own frames
const NativeFunction = Function;
const NativeEvalError = EvalError;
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
if (preloaded && !LAUNCH.policy) {
  delete process.env.LOOTLESS_PRELOAD;
  if (stringsRefused()) refuseCodeGeneration(null);
  // --allow-worker: workers under the same flags, from the first line (src/worker-guard.js)
  if (process.execArgv.includes('--allow-worker')) guardWorkers({ preloaded: true });
  // in a worker created after the main thread's egress guard: the same guard, before the worker's first line
  if (!isMainThread) guardWorkerEgress(process.env.LOOTLESS_EGRESS || '');
  delete process.env.LOOTLESS_EGRESS;
  refuseWritableLoads(writableDirs(), inWritable, FileURLToPath);
  sealHooks();
}
