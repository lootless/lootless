// createTemplates: a template engine that compiles templates at run time, in a worker of its own, inside a sealed
// realm (src/sealed-realm.js): the app's process generates no code, and a template, even one an attacker wrote,
// reaches neither the app's objects nor Node.
//
//   const templates = createTemplates({ engine: 'ejs', views: './views' });
//   app.engine('ejs', templates.express);                     // Express: res.render as before
//   await templates.render('page', data);                     // a file in the views folder
//   await templates.renderString(userTemplate, data);         // a template a user wrote: a subset of Liquid, no code
//
// renderString renders the language of src/user-templates.js whatever the engine: users write templates in a language
// that cannot run code. renderEngineString renders a string in the engine's own language (ejs, pug, ...), each in a
// realm of its own, for the app's own templates; a template in such a language is a program, so one a user wrote runs
// on the wasm tier (iso.transformer), not here.
//
// Rendering is asynchronous (a message to the worker and back, ~0.1ms), takes JSON-like data (dates kept; functions,
// class instances' methods, and circular data are not), and returns a string. A render that runs longer than
// timeoutMs, or a worker that runs out of memoryMb, fails that render and the worker is replaced. Engines: ejs (sync
// templates), pug, handlebars, nunjucks; helpers and filters written as functions in the app do not reach the realm.
//
// Templates known when the app is built need none of this: lootless-build compiles them ahead of time. This is for
// templates compiled at run time: a views folder without a build step, or templates that users write.
import { Worker } from 'node:worker_threads';
import path from 'node:path';
import { projectRoot } from './project.js';
import { DATE_TAG } from './sealed-realm.js';

const EXT = { ejs: '.ejs', pug: '.pug', handlebars: '.hbs', nunjucks: '.njk' };

/** The data as JSON text: dates tagged (JSON would make them strings), functions and undefined dropped. */
function serialize(data) {
  return JSON.stringify(data ?? {}, function (key, value) {
    const raw = this[key];
    if (raw instanceof Date) return Number.isNaN(raw.getTime()) ? null : { [DATE_TAG]: raw.toISOString() };
    return value;
  });
}

// A realm holds a copy of its engine (pug's is about 3MB): a realm for every 8MB of the worker's memory, so that the
// realms kept never fill it. Renders wait one at a time; past maxQueue waiting, a render fails at once instead of
// holding memory for a queue that grows as fast as requests come in.
const LIMIT_KEYS = ['templateBytes', 'depth', 'steps', 'outputBytes'];

export function createTemplates({ engine, views = null, root, timeoutMs = 1000, memoryMb = 64, maxStrings = Math.max(1, Math.floor(memoryMb / 8)), maxQueue = 256, options = {}, limits = {} } = {}) {
  if (engine !== undefined && !Object.hasOwn(EXT, engine)) throw new TypeError(`[lootless] createTemplates: engine must be one of ${Object.keys(EXT).join(', ')} (or none, for renderString only)`);
  if (views && engine === undefined) throw new TypeError('[lootless] createTemplates: a views folder needs an engine');
  if (limits === null || typeof limits !== 'object') throw new TypeError(`[lootless] createTemplates: limits must be an object ({ ${LIMIT_KEYS.join(', ')} })`);
  for (const k of Object.keys(limits)) {
    if (!LIMIT_KEYS.includes(k)) throw new TypeError(`[lootless] createTemplates: unknown limit "${k}" (known: ${LIMIT_KEYS.join(', ')})`);
    if (!Number.isSafeInteger(limits[k]) || limits[k] < 1) throw new TypeError(`[lootless] createTemplates: limits.${k} must be a positive integer`);
  }
  const viewsDir = views ? path.resolve(views) : null;
  const projectDir = root ? path.resolve(root) : projectRoot(path.join(viewsDir ?? process.cwd(), '_'));
  const optionsJson = JSON.stringify(options);
  const queue = [];
  let worker = null;
  let ready = null;
  let current = null;
  let timer = null;
  let nextId = 1;
  let closed = false;

  const start = () => {
    let w;
    try {
      w = new Worker(new URL('./template-worker.js', import.meta.url), {
        workerData: { projectRoot: projectDir, engine, views: viewsDir, maxStrings, limits: { ...limits } },
        env: {},
        stdin: false,
        resourceLimits: { maxOldGenerationSizeMb: memoryMb, maxYoungGenerationSizeMb: Math.max(4, Math.floor(memoryMb / 8)), stackSizeMb: 4 },
      });
    } catch (e) {
      const hint = e.code === 'ERR_ACCESS_DENIED' ? ' (under lootless-start, declare allow.worker in lootless.policy.json)' : '';
      throw new Error(`[lootless] templates: cannot start the worker${hint}: ${e.message}`);
    }
    worker = w;
    ready = new Promise((resolve, reject) => {
      w.once('message', (m) => (m?.ready ? resolve() : reject(new Error('[lootless] templates: the worker did not start'))));
      w.once('error', reject);
    });
    ready.catch(() => {});
    w.on('message', (m) => {
      if (!current || m?.id !== current.id) return;
      const done = current;
      clearTimeout(timer);
      current = null;
      if (typeof m.html === 'string') done.resolve(m.html);
      else done.reject(Object.assign(new Error(`[lootless] template ${done.label}: ${m.error}`), m.code ? { code: m.code } : {}));
      pump();
    });
    w.on('error', (e) => stop(w, `the worker failed (${e.code === 'ERR_WORKER_OUT_OF_MEMORY' ? `over ${memoryMb}MB` : e.message})`));
    w.on('exit', () => stop(w, 'the worker exited'));
  };
  // the worker is gone (or is being replaced): fail the render in flight, start again for the rest
  const stop = (w, why) => {
    if (w !== worker) return;
    worker = null;
    clearTimeout(timer);
    if (current) {
      current.reject(new Error(`[lootless] template ${current.label}: ${why}`));
      current = null;
    }
    w.terminate().catch(() => {});
    pump();
  };
  const pump = async () => {
    if (current || !queue.length || closed) return;
    current = queue.shift();
    try {
      if (!worker) start();
      await ready;
    } catch (e) {
      const failed = current;
      current = null;
      failed.reject(e);
      worker = null;
      return pump();
    }
    const w = worker;
    timer = setTimeout(() => stop(w, `stopped after ${timeoutMs}ms`), timeoutMs);
    w.postMessage(current.message);
  };
  const send = (kind, target, data, label) =>
    new Promise((resolve, reject) => {
      if (closed) return reject(new Error('[lootless] templates: closed'));
      let json;
      try {
        json = serialize(data);
      } catch (e) {
        return reject(new TypeError(`[lootless] template ${label}: the data is not JSON-like (${e.message})`));
      }
      if (queue.length >= maxQueue) return reject(new Error(`[lootless] template ${label}: ${maxQueue} renders are already waiting (maxQueue)`));
      const id = nextId++;
      queue.push({ id, label, resolve, reject, message: { id, kind, target, json, options: optionsJson } });
      pump();
    });

  /** Render a template of the views folder by its name ('page', 'page.ejs', 'emails/welcome'). */
  const render = (name, data) => {
    if (!viewsDir) return Promise.reject(new Error('[lootless] templates: no views folder (createTemplates({ views }))'));
    let n = String(name).replace(/\\/g, '/').replace(/^\/+/, '');
    if (!path.posix.extname(n)) n += EXT[engine];
    return send('file', `/views/${n}`, data, JSON.stringify(n));
  };
  /**
   * Render a template a user wrote, in the code-free language of src/user-templates.js (a subset of Liquid): it reads
   * only the data's own values, escapes every output, and is bounded by limits. A mistake in it is an error with
   * code ERR_LOOTLESS_TEMPLATE, naming the line.
   */
  const renderString = (source, data) => send('user', String(source), data, '(string)');
  /**
   * Render a string in the engine's own language, in a realm of its own (one per distinct template, maxStrings kept).
   * For the app's own templates: ejs and pug templates are programs, so a template a user wrote runs with renderString,
   * or on the wasm tier (iso.transformer).
   */
  const renderEngineString = (source, data) => (engine === undefined ? Promise.reject(new Error('[lootless] templates: renderEngineString needs an engine (createTemplates({ engine }))')) : send('string', String(source), data, '(string)'));
  /** An Express view engine: app.engine('ejs', templates.express). */
  const express = (file, data, callback) => {
    if (!viewsDir) return callback(new Error('[lootless] templates: no views folder'));
    const rel = path.relative(viewsDir, file);
    if (rel.startsWith('..') || path.isAbsolute(rel)) return callback(new Error(`[lootless] templates: ${file} is outside the views folder`));
    render(rel, data).then((html) => callback(null, html), callback);
  };
  const close = async () => {
    closed = true;
    const w = worker;
    worker = null;
    clearTimeout(timer);
    for (const p of [current, ...queue.splice(0)]) p?.reject(new Error('[lootless] templates: closed'));
    current = null;
    if (w) await w.terminate();
  };
  return { engine, render, renderString, renderEngineString, express, close };
}
