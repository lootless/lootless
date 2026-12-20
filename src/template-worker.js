// The thread behind createTemplates() (src/templates.js): sealed realms (src/sealed-realm.js) holding the engine, one
// for the views folder and one per engine template given as a string, most recently used kept; and the interpreter of
// templates users write (src/user-templates.js), which compiles nothing and so needs no realm. Messages in and out
// are strings; the app's objects never reach this thread, and this thread's never reach the realms.
import { parentPort, workerData } from 'node:worker_threads';
import { hash } from 'node:crypto';
import { sealedRealm, DATE_TAG } from './sealed-realm.js';
import { parseTemplate, renderTemplate, TemplateError } from './user-templates.js';

// This thread assumes a template can get out of its realm (an audit did, through a stack overflow inside V8's stack
// formatting, which handed template code an error of this realm). What it would find here: nothing that turns a
// string into code, and frozen built-ins, so it can neither run code of its own nor change what this thread's code
// calls (the replies, the messages). Done once the modules are loaded, before any template runs.
function harden() {
  const refuse = function () {
    throw new EvalError('[lootless] templates: no code generation in the template worker');
  };
  const fixed = (o, k, value) => Object.defineProperty(o, k, { value, writable: false, enumerable: false, configurable: false });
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
  fixed(Error, 'prepareStackTrace', undefined);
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

const { projectRoot, engine, views, maxStrings, limits } = workerData;

// templates users write: parsed once, the most recently used kept, up to 256KB of templates in all (a tree takes
// about 40 times its source: kept small next to memoryMb); dates arrive tagged and are given as ISO strings
const parsed = new Map();
let parsedChars = 0;
const PARSED_CHARS = 256 * 1024;
function renderUser(source, json) {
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
  return renderTemplate(tree, data, limits);
}
let viewsRealm = null;
const strings = new Map(); // hash of a template source → its realm (insertion order: least recently used first)

function realmFor(kind, target) {
  if (kind === 'file') {
    viewsRealm ??= sealedRealm({ projectRoot, engine, views });
    return viewsRealm;
  }
  // a template from a string gets a realm of its own: what one template does there, no other template sees
  const key = hash('sha256', target, 'hex');
  let realm = strings.get(key);
  if (realm) strings.delete(key);
  else realm = sealedRealm({ projectRoot, engine });
  strings.set(key, realm);
  if (strings.size > maxStrings) strings.delete(strings.keys().next().value);
  return realm;
}

parentPort.on('message', async ({ id, kind, target, json, options }) => {
  let reply;
  try {
    if (kind === 'user') reply = { id, html: renderUser(target, json) };
    else {
      const out = realmFor(kind, target)(kind, target, json, options);
      reply = out.startsWith('\u0001') ? { id, error: out.slice(1) } : { id, html: out };
    }
  } catch (e) {
    reply = { id, error: String(e?.message ?? e), ...(e instanceof TemplateError ? { code: e.code } : {}) };
  }
  await new Promise((resolve) => setImmediate(resolve));
  parentPort.postMessage(reply);
});
// template code can queue microtasks (a rejected promise, a throwing callback): they stay in this thread, and the
// handlers here read nothing from them (their values are the realm's)
process.on('unhandledRejection', () => {});
process.on('uncaughtException', () => {});
harden();
parentPort.postMessage({ ready: true });
