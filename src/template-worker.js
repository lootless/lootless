// The thread behind createTemplates() (src/templates.js): a sealed realm (src/sealed-realm.js) holding the engine, for
// the views folder; and the interpreter of templates users write (src/user-templates.js), which compiles nothing and
// so needs no realm. Messages in and out are strings; the app's objects never reach this thread, and this thread's
// never reach the realm.
//
// Engine templates come only from files: a string is a user's template, and an engine template is a program. That
// matters beyond the realm: this thread's memory limit (resourceLimits) does not stop every way of allocating (an
// array grown fast reaches V8's heap limit before Node stops the thread, and that ends the process), so code a user
// wrote must not run here at all (AUDITS #25).
import { parentPort, workerData } from 'node:worker_threads';
import { sealedRealm, DATE_TAG } from './sealed-realm.js';
import { parseTemplate, renderTemplate, TemplateError } from './user-templates.js';
import { filterHtml } from './html-filter.js';

// This thread assumes a template can get out of its realm (an audit did, through a stack overflow inside V8's stack
// formatting, which handed template code an error of this realm). What it would find here: nothing that turns a
// string into code, and frozen built-ins, so it can neither run code of its own nor change what this thread's code
// calls (the replies, the messages). Done once the modules are loaded, before any template runs.
function harden() {
  const fixed = (o, k, value) => Object.defineProperty(o, k, { value, writable: false, enumerable: false, configurable: false });
  // first, before anything is replaced: a failure here is reported as any error is (later, with Function replaced, a
  // worker that throws could not report it, and the render waited)
  fixed(Error, 'prepareStackTrace', undefined);
  const refuse = function () {
    throw new EvalError('[lootless] templates: no code generation in the template worker');
  };
  // Function, AsyncFunction, GeneratorFunction, AsyncGeneratorFunction: each a refusing stand-in that keeps the
  // original prototype (instanceof Function still works)
  const natives = [Function, (async function () {}).constructor, (function* () {}).constructor, (async function* () {}).constructor];
  for (const F of natives) {
    const W = function () {
      return refuse();
    };
    Object.defineProperty(W, 'prototype', { value: F.prototype, writable: false });
    fixed(F.prototype, 'constructor', W);
    if (F === Function) fixed(globalThis, 'Function', W);
  }
  fixed(globalThis, 'eval', refuse);
  // RegExp's legacy statics hold the last match of this thread (renderString's escaping runs on users' data), and
  // Atomics.waitAsync with a timeout is a timer: nothing that got here would find the last render's data or keep running
  for (const k of Reflect.ownKeys(RegExp)) {
    const d = Reflect.getOwnPropertyDescriptor(RegExp, k);
    if (d && d.get && d.configurable && k !== Symbol.species) delete RegExp[k];
  }
  delete Atomics.waitAsync;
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
  for (const v of [Object, Function, Array, String, Number, Boolean, Symbol, BigInt, Date, RegExp, Error, EvalError, RangeError, ReferenceError, SyntaxError, TypeError, URIError, AggregateError, Promise, Map, Set, WeakMap, WeakSet, WeakRef, FinalizationRegistry, Proxy, Reflect, JSON, Math, Atomics, ArrayBuffer, SharedArrayBuffer, DataView, Intl, Object.getPrototypeOf(Int8Array), ...natives, Object.getPrototypeOf([][Symbol.iterator]()), Object.getPrototypeOf(''[Symbol.iterator]())]) freeze(v);
}

const { projectRoot, engine, views, limits } = workerData;

// templates users write: parsed once, the most recently used kept, up to 256KB of templates in all (a tree takes
// about 40 times its source: kept small next to memoryMb); dates arrive tagged and are given as ISO strings
const parsed = new Map();
let parsedChars = 0;
const PARSED_CHARS = 256 * 1024;
let allowedJson = 'null'; // the last list used: most apps have one
let allowed = null;
function renderUser(source, json, list) {
  let tree = parsed.get(source);
  if (tree) parsed.delete(source);
  else {
    tree = parseTemplate(source, limits);
    parsedChars += source.length;
  }
  parsed.set(source, tree);
  while (parsedChars > PARSED_CHARS && parsed.size > 1) {
    const oldest = parsed.keys().next().value;
    parsed.delete(oldest);
    parsedChars -= oldest.length;
  }
  const data = JSON.parse(json, (k, v) => (v !== null && typeof v === 'object' && !Array.isArray(v) && typeof v[DATE_TAG] === 'string' ? v[DATE_TAG] : v));
  const html = renderTemplate(tree, data, limits);
  if (list !== allowedJson) {
    allowed = JSON.parse(list);
    allowedJson = list;
  }
  if (allowed === null) return html; // html: 'any'
  const maxLength = limits.outputBytes ?? 1024 * 1024;
  try {
    return filterHtml(html, allowed, { maxLength });
  } catch (e) {
    if (e instanceof RangeError) throw new TemplateError(`the HTML is longer than ${maxLength} characters (limits.outputBytes)`);
    throw e;
  }
}
let viewsRealm = null;

parentPort.on('message', async ({ id, kind, target, json, options, allowed }) => {
  let reply;
  try {
    if (kind === 'user') reply = { id, html: renderUser(target, json, allowed) };
    else {
      viewsRealm ??= sealedRealm({ projectRoot, engine, views });
      const out = viewsRealm('file', target, json, options);
      reply = out.startsWith('\u0001') ? { id, error: out.slice(1) } : { id, html: out };
    }
  } catch (e) {
    reply = { id, error: String(e?.message ?? e), ...(e instanceof TemplateError ? { code: e.code } : {}) };
  }
  await new Promise((resolve) => setImmediate(resolve));
  parentPort.postMessage(reply);
});
// before the handlers below: they would swallow its failure, and a worker that never says ready leaves every render
// waiting
harden();
// template code can queue microtasks (a rejected promise, a throwing callback): they stay in this thread, and the
// handlers here read nothing from them (their values are the realm's)
process.on('unhandledRejection', () => {});
process.on('uncaughtException', () => {});
parentPort.postMessage({ ready: true });
