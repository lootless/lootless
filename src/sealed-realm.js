// A sealed realm for a template engine: the engine and its dependencies are loaded into a vm context file by file,
// with Node's built-ins replaced by small shims written in the realm, and only strings cross between it and the
// thread that made it (src/template-worker.js runs it in a worker, so not even that thread is the app's).
//
// What a template there can reach: the realm's own globals (no process, require, Buffer, or import(); a stand-in
// process with an empty env), the engine, and the views folder read-only. Templates come only from that folder: a template given as a string is
// a user's, and those run in a language that cannot run code (src/user-templates.js) or on the wasm tier. Host
// functions (resolve a module, read a module or a view) are captured in closures of the realm's loader, take and
// return strings, and never throw, so no object of another realm ever reaches template code. After the engine
// loads, the realm's built-ins and global bindings are frozen: a template cannot change what later renders see
// through them. Data arrives as JSON text (dates tagged) and is parsed in the realm; the result must be a string.
import { readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { builtinModules, createRequire } from 'node:module';
import path from 'node:path';
import vm from 'node:vm';

export const DATE_TAG = '\u0000lootless:date';

const refuseImport = () => {
  // a string, not an Error of this realm: whatever is thrown here reaches template code
  throw 'import() is not available to templates';
};

/**
 * Make a sealed realm holding `engine`, installed in `projectRoot`'s node_modules. With `views`, templates can read
 * files below it (as /views/...); without, they can read no file.
 */
export function sealedRealm({ projectRoot, engine, views = null }) {
  const realm = vm.createContext(vm.constants.DONT_CONTEXTIFY, { codeGeneration: { strings: true, wasm: false }, importModuleDynamically: refuseImport });
  const nodeModules = path.join(realpathSync(projectRoot), 'node_modules') + path.sep;
  const viewsRoot = views ? realpathSync(views) + path.sep : null;

  // host side: strings in, a string (or '' / null) out, never throws
  const hostResolve = (from, request) => {
    try {
      const base = from === '' ? path.join(nodeModules, 'noop.js') : String(from);
      if (!base.startsWith(nodeModules)) return '';
      const file = realpathSync(createRequire(base).resolve(String(request)));
      return file.startsWith(nodeModules) && /\.(c?js|json)$/.test(file) ? file : '';
    } catch {
      return '';
    }
  };
  const hostReadModule = (file) => {
    try {
      const f = String(file);
      return f.startsWith(nodeModules) ? readFileSync(f, 'utf8') : null;
    } catch {
      return null;
    }
  };
  const toView = (p) => {
    if (!viewsRoot) return null;
    const s = String(p);
    if (s !== '/views' && !s.startsWith('/views/')) return null;
    const parts = s.slice('/views'.length).split('/').filter(Boolean);
    if (parts.includes('..')) return null;
    const f = path.join(viewsRoot, ...parts);
    try {
      const real = realpathSync(f);
      return real === viewsRoot.slice(0, -1) || real.startsWith(viewsRoot) ? real : null;
    } catch {
      return null;
    }
  };
  const hostReadView = (p) => {
    try {
      const f = toView(p);
      return f && statSync(f).isFile() ? readFileSync(f, 'utf8') : null;
    } catch {
      return null;
    }
  };
  const hostViewKind = (p) => {
    try {
      const f = toView(p);
      if (!f) return '';
      const s = statSync(f);
      return s.isFile() ? 'file' : s.isDirectory() ? 'dir' : '';
    } catch {
      return '';
    }
  };
  // the files below the views folder, as /views/... joined by newlines
  const hostListViews = () => {
    if (!viewsRoot) return '';
    const out = [];
    const walk = (d, rel) => {
      for (const e of readdirSync(d, { withFileTypes: true })) {
        if (e.isDirectory()) walk(path.join(d, e.name), `${rel}/${e.name}`);
        else if (e.isFile()) out.push(`${rel}/${e.name}`);
      }
    };
    try {
      walk(viewsRoot, '/views');
    } catch {}
    return out.sort().join('\n');
  };

  // lootless-ignore vm: fixed source, run once in the realm this module makes
  const boot = new vm.Script(BOOT, { filename: 'lootless:sealed-realm', importModuleDynamically: refuseImport }).runInContext(realm);
  const api = boot(hostResolve, hostReadModule, hostReadView, hostViewKind, hostListViews, builtinModules.join('\n'), engine, DATE_TAG);
  if (typeof api !== 'function') throw new Error('[lootless] templates: the realm did not start');
  /** Run one call in the realm: ('file', '/views/page.ejs', json, optionsJson). */
  return (kind, target, json, optionsJson) => {
    const r = api(String(kind), String(target), String(json), String(optionsJson));
    if (typeof r !== 'string') throw new Error('[lootless] templates: the realm returned something other than a string');
    return r;
  };
}

// Runs in the realm. Its result: a function of strings that returns a string ('\u0001' + error text for an error).
const BOOT = `(function boot(resolve, readModule, readView, viewKind, listViews, builtinList, engineName, DATE_TAG) {
  'use strict';
  const builtins = new Set(builtinList.split('\\n'));
  const norm = (p) => {
    const out = [];
    for (const s of String(p).split('/')) {
      if (!s || s === '.') continue;
      if (s === '..') out.pop();
      else out.push(s);
    }
    return '/' + out.join('/');
  };
  const path = {
    sep: '/',
    delimiter: ':',
    normalize: norm,
    isAbsolute: (p) => String(p).startsWith('/'),
    join: (...a) => norm(a.join('/')),
    resolve: (...a) => {
      let r = '/';
      for (const p of a) r = String(p).startsWith('/') ? p : r + '/' + p;
      return norm(r);
    },
    relative: (from, to) => {
      const f = norm(from).split('/').filter(Boolean);
      const t = norm(to).split('/').filter(Boolean);
      let i = 0;
      while (i < f.length && f[i] === t[i]) i++;
      return [...f.slice(i).map(() => '..'), ...t.slice(i)].join('/');
    },
    dirname: (p) => {
      const n = norm(p);
      return n.slice(0, n.lastIndexOf('/')) || '/';
    },
    basename: (p, ext) => {
      const b = String(p).split('/').pop();
      return ext && b.endsWith(ext) ? b.slice(0, -ext.length) : b;
    },
    extname: (p) => {
      const b = String(p).split('/').pop();
      const i = b.lastIndexOf('.');
      return i > 0 ? b.slice(i) : '';
    },
  };
  path.posix = path;
  const enoent = (p) => Object.assign(new Error("ENOENT: no such file or directory, open '" + p + "'"), { code: 'ENOENT' });
  const stat = (p) => {
    const k = viewKind(String(p));
    if (!k) throw enoent(p);
    return { isFile: () => k === 'file', isDirectory: () => k === 'dir', mtime: new Date(0), mtimeMs: 0 };
  };
  const fs = {
    readFileSync(p) {
      const s = readView(String(p));
      if (typeof s !== 'string') throw enoent(p);
      return s;
    },
    existsSync: (p) => viewKind(String(p)) !== '',
    statSync: stat,
    lstatSync: stat,
    readFile(p, o, cb) {
      cb = typeof o === 'function' ? o : cb;
      let r;
      let e = null;
      try {
        r = fs.readFileSync(p);
      } catch (x) {
        e = x;
      }
      Promise.resolve().then(() => cb(e, r));
    },
  };
  // a function, not a class: libraries call EventEmitter.call(this)
  function EventEmitter() {}
  Object.assign(EventEmitter.prototype, {
    on(n, f) { ((this._events ??= {})[n] ??= []).push(f); return this; },
    addListener(n, f) { return this.on(n, f); },
    once(n, f) { const w = (...a) => { this.off(n, w); f(...a); }; return this.on(n, w); },
    off(n, f) { const l = this._events?.[n]; if (l) this._events[n] = l.filter((x) => x !== f); return this; },
    removeListener(n, f) { return this.off(n, f); },
    emit(n, ...a) { const l = this._events?.[n]; if (!l || !l.length) return false; for (const f of [...l]) f.apply(this, a); return true; },
  });
  EventEmitter.EventEmitter = EventEmitter;
  const util = {
    inherits(c, p) { Object.setPrototypeOf(c.prototype, p.prototype); Object.setPrototypeOf(c, p); c.super_ = p; },
    deprecate: (f) => f,
    format: (...a) => a.map(String).join(' '),
    inspect: (v) => { try { return JSON.stringify(v); } catch { return String(v); } },
    isArray: Array.isArray,
  };
  const assert = (v, m) => { if (!v) throw new Error(m || 'assertion failed'); };
  assert.ok = assert;
  assert.equal = (a, b, m) => assert(a == b, m);
  assert.strictEqual = (a, b, m) => assert(a === b, m);
  assert.deepEqual = () => {};
  const os = { EOL: '\\n', platform: () => 'linux', homedir: () => '/', tmpdir: () => '/tmp' };
  const shims = { fs, path, events: EventEmitter, util, assert, os };
  const queueMicrotask = (f) => { Promise.resolve().then(() => f()); };
  globalThis.queueMicrotask = queueMicrotask;
  const process = { env: { NODE_ENV: 'production' }, platform: 'linux', version: 'v24.0.0', versions: { node: '24.0.0' }, argv: [], nextTick: (f, ...a) => queueMicrotask(() => f(...a)), cwd: () => '/', emitWarning() {} };
  globalThis.process = process;
  globalThis.global = globalThis;
  // no binary data and no timers here: files are read as text, and "later" is a microtask
  globalThis.Buffer = { isBuffer: () => false };
  globalThis.setImmediate = (f, ...a) => { queueMicrotask(() => f(...a)); return 0; };
  globalThis.setTimeout = (f, ms, ...a) => { queueMicrotask(() => f(...a)); return 0; };
  globalThis.clearTimeout = () => {};
  globalThis.clearImmediate = () => {};

  const cache = new Map();
  const load = (file) => {
    if (cache.has(file)) return cache.get(file).exports;
    const src = readModule(file);
    if (typeof src !== 'string') throw new Error('cannot load ' + file);
    const module = { exports: {}, id: file, filename: file, loaded: false };
    cache.set(file, module);
    if (file.endsWith('.json')) {
      module.exports = JSON.parse(src);
      return module.exports;
    }
    const req = (r) => {
      const name = String(r).replace(/^node:/, '');
      if (builtins.has(name) || builtins.has(name.split('/')[0])) {
        if (Object.prototype.hasOwnProperty.call(shims, name)) return shims[name];
        throw new Error("templates run without Node: no module '" + name + "'");
      }
      const f = resolve(file, name);
      if (!f) throw Object.assign(new Error("Cannot find module '" + name + "'"), { code: 'MODULE_NOT_FOUND' });
      return load(f);
    };
    req.resolve = (r) => {
      const f = resolve(file, String(r));
      if (!f) throw Object.assign(new Error("Cannot find module '" + r + "'"), { code: 'MODULE_NOT_FOUND' });
      return f;
    };
    const dir = file.slice(0, Math.max(file.lastIndexOf('/'), file.lastIndexOf('\\\\')));
    Function('exports', 'require', 'module', '__filename', '__dirname', src.replace(/^#!.*/, ''))(module.exports, req, module, file, dir);
    module.loaded = true;
    return module.exports;
  };
  const engineFile = resolve('', engineName);
  if (!engineFile) throw new Error('templates: ' + engineName + ' is not installed');
  const lib = load(engineFile);

  // per engine: render a file of the views folder
  const extOf = { ejs: '.ejs', pug: '.pug', handlebars: '.hbs', nunjucks: '.njk' };
  let hbs = null;
  let nunjucksFiles = null;
  const engines = {
    ejs: {
      file: (file, data, o) => {
        let out;
        let err = null;
        lib.renderFile(file, data, { root: '/views', views: ['/views'], cache: true, ...o }, (e, s) => { err = e; out = s; });
        if (err) throw err;
        return out;
      },
    },
    pug: {
      // the runtime inlined in each template: shared, it is one object every render uses (escape included), which a
      // template that ran code could change for the renders after it
      file: (file, data, o) => lib.compileFile(file, { ...o, basedir: '/views', cache: true, inlineRuntimeFunctions: true })(data),
    },
    handlebars: {
      file: (file, data, o) => {
        if (!hbs) {
          // every template is a partial too, by its name without the extension (as lootless-build registers them)
          hbs = { env: lib.create(), compiled: new Map() };
          for (const f of listViews().split('\\n')) {
            if (!/\\.(hbs|handlebars)$/.test(f)) continue;
            hbs.env.registerPartial(f.slice('/views/'.length).replace(/\\.[^./]+$/, ''), fs.readFileSync(f));
          }
        }
        if (!hbs.compiled.has(file)) hbs.compiled.set(file, hbs.env.compile(fs.readFileSync(file), o));
        return hbs.compiled.get(file)(data);
      },
    },
    nunjucks: {
      file: (file, data, o) => {
        nunjucksFiles ??= new lib.Environment(new lib.FileSystemLoader('/views'), o);
        return nunjucksFiles.render(file.slice('/views/'.length), data);
      },
    },
  };
  const run = engines[engineName];
  if (!run) throw new Error('templates: unknown engine ' + engineName);

  // freeze what the engine has not made its own: built-ins and global bindings
  const seen = new WeakSet();
  const freeze = (o) => {
    if ((typeof o !== 'object' && typeof o !== 'function') || o === null || seen.has(o)) return;
    seen.add(o);
    for (const k of Reflect.ownKeys(o)) {
      const d = Reflect.getOwnPropertyDescriptor(o, k);
      if ('value' in d) freeze(d.value);
      else {
        freeze(d.get);
        freeze(d.set);
      }
    }
    freeze(Object.getPrototypeOf(o));
    Object.freeze(o);
  };
  // A frozen prototype makes its properties read-only for every object below it too: data with a key named
  // constructor, or an engine setting err.name, would fail. These become accessors that, assigned through another
  // object, give that object a property of its own, and leave the prototype as it was (as SES does).
  const tame = (proto, keys) => {
    for (const k of keys) {
      const d = Reflect.getOwnPropertyDescriptor(proto, k);
      if (!d || !('value' in d) || !d.configurable) continue;
      const value = d.value;
      Object.defineProperty(proto, k, {
        get() {
          return value;
        },
        set(v) {
          if (this === proto) throw new TypeError("Cannot assign to read only property '" + String(k) + "'");
          Object.defineProperty(this, k, { value: v, writable: true, enumerable: true, configurable: true });
        },
        enumerable: d.enumerable,
        configurable: false,
      });
    }
  };
  tame(Object.prototype, ['constructor', 'toString', 'toLocaleString', 'valueOf', 'hasOwnProperty', 'isPrototypeOf', 'propertyIsEnumerable']);
  tame(Function.prototype, ['constructor', 'name', 'toString']);
  tame(Array.prototype, ['constructor', 'toString', 'push', 'join', 'length']);
  for (const E of [Error, EvalError, RangeError, ReferenceError, SyntaxError, TypeError, URIError, AggregateError]) tame(E.prototype, ['constructor', 'name', 'message', 'toString']);
  tame(Promise.prototype, ['constructor', 'then']);
  Object.defineProperty(Error, 'prepareStackTrace', { value: undefined, writable: false, configurable: false });
  Error.stackTraceLimit = 0;
  // What one render could leave for the next: RegExp's legacy statics (RegExp.input, $1, lastMatch) hold the last
  // match in this realm, which is another render's data; Atomics.waitAsync with a timeout is a timer, which keeps code
  // running between renders; shared memory and finalizers hold values outside any render. Removed.
  for (const k of Reflect.ownKeys(RegExp)) {
    const d = Reflect.getOwnPropertyDescriptor(RegExp, k);
    if (d && d.get && d.configurable && k !== Symbol.species) delete RegExp[k];
  }
  delete Atomics.waitAsync;
  delete Atomics.wait;
  for (const k of ['SharedArrayBuffer', 'FinalizationRegistry', 'WeakRef']) delete globalThis[k];
  // prototypes reached only from instances: freezing the constructors above does not reach them
  const fromInstances = [Object.getPrototypeOf(new Map().entries()), Object.getPrototypeOf(new Set().values()), Object.getPrototypeOf(''.matchAll(/a/g))];
  if (typeof Iterator === 'function') {
    if (typeof Iterator.from === 'function') fromInstances.push(Object.getPrototypeOf(Iterator.from({ next: () => ({ done: true }) })));
    if (typeof Iterator.prototype.map === 'function') fromInstances.push(Object.getPrototypeOf([].values().map((x) => x)));
  }
  if (typeof Intl.Segmenter === 'function') {
    const segments = new Intl.Segmenter().segment('a');
    fromInstances.push(Object.getPrototypeOf(segments), Object.getPrototypeOf(segments[Symbol.iterator]()));
  }
  const intrinsics = [Object, Function, Array, String, Number, Boolean, Symbol, BigInt, Date, RegExp, Error, EvalError, RangeError, ReferenceError, SyntaxError, TypeError, URIError, AggregateError, Promise, Map, Set, WeakMap, WeakSet, Proxy, Reflect, JSON, Math, Atomics, ArrayBuffer, DataView, Intl,
    (async function () {}).constructor, (function* () {}).constructor, (async function* () {}).constructor, Object.getPrototypeOf(Int8Array), Object.getPrototypeOf([][Symbol.iterator]()), Object.getPrototypeOf(''[Symbol.iterator]()), ...fromInstances];
  for (const k of Reflect.ownKeys(globalThis)) {
    const v = globalThis[k];
    if (typeof v === 'function' && /^[A-Z]/.test(String(k))) intrinsics.push(v);
  }
  for (const i of intrinsics) freeze(i);
  freeze(process);
  freeze(shims);
  // the engine's modules: their exports, and the functions on them (ejs's escape function, shared by every render),
  // can hold or change what later renders use. Objects an engine keeps state in (its caches) stay writable.
  // A class's prototype is frozen with its members tamed (as the built-ins' above), so that an instance can still set
  // a member of its own (pug's Lexer does).
  const sealFunction = (f) => {
    if (typeof f !== 'function' || Object.isFrozen(f)) return;
    const p = f.prototype;
    if (p && typeof p === 'object' && !Object.isFrozen(p)) {
      tame(p, Reflect.ownKeys(p));
      Object.freeze(p);
    }
    Object.freeze(f);
  };
  // modules whose exports an engine keeps state in (handlebars sets parser.yy for each parse): left writable
  const STATEFUL = [/[\\\\/]handlebars[\\\\/]dist[\\\\/]cjs[\\\\/]handlebars[\\\\/]compiler[\\\\/]parser\\.js$/];
  for (const [file, m] of cache) {
    const e = m.exports;
    if ((typeof e !== 'object' && typeof e !== 'function') || e === null) continue;
    if (STATEFUL.some((re) => re.test(file))) continue;
    sealFunction(e);
    for (const k of Reflect.ownKeys(e)) {
      const d = Reflect.getOwnPropertyDescriptor(e, k);
      if (d && typeof d.value === 'function') sealFunction(d.value);
    }
    Object.freeze(e);
  }
  for (const k of Reflect.ownKeys(globalThis)) {
    const d = Reflect.getOwnPropertyDescriptor(globalThis, k);
    if (!d.configurable) continue;
    if ('value' in d) Object.defineProperty(globalThis, k, { value: d.value, writable: false, enumerable: d.enumerable, configurable: false });
    else Object.defineProperty(globalThis, k, { get: d.get, set: d.set, enumerable: d.enumerable, configurable: false });
  }
  Object.preventExtensions(globalThis);

  const revive = (k, v) => (v !== null && typeof v === 'object' && Object.keys(v).length === 1 && typeof v[DATE_TAG] === 'string' ? new Date(v[DATE_TAG]) : v);
  const message = (e) => {
    try {
      return String((e && e.message) || e).slice(0, 4000);
    } catch {
      return 'template error';
    }
  };
  return function call(kind, target, json, optionsJson) {
    try {
      const data = JSON.parse(json, revive);
      const o = JSON.parse(optionsJson);
      if (kind !== 'file') return '\\u0001templates: only files of the views folder';
      const out = run.file(target, data, o);
      if (typeof out !== 'string') return '\\u0001the template rendered ' + typeof out + ', not a string';
      return out;
    } catch (e) {
      return '\\u0001' + message(e);
    }
  };
})`;
