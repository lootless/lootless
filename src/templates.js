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
// that cannot run code. Engine templates come only from the views folder: a template in ejs or pug is a program, so
// one a user wrote runs on the wasm tier (iso.transformer), never in this worker, whose memory limit does not hold
// against every allocation (src/template-worker.js).
//
// Rendering is asynchronous (a message to the worker and back, ~0.1ms), takes JSON-like data (dates kept; functions,
// class instances' methods, and circular data are not), and returns a string. A render that runs longer than
// timeoutMs, or a worker that runs out of memoryMb, fails that render and the worker is replaced. Engines: ejs (sync
// templates), pug, handlebars, nunjucks; helpers and filters written as functions in the app do not reach the realm.
//
// Templates known when the app is built need none of this: lootless-build compiles them ahead of time. This is for
// templates compiled at run time: a views folder without a build step, or templates that users write.
import { leaves } from './paths.js';
import { Worker } from 'node:worker_threads';
import path from 'node:path';
import { projectRoot } from './project.js';
import { DATE_TAG } from './sealed-realm.js';
import { htmlOption, USER_HTML } from './html-filter.js';

export { USER_HTML };

const EXT = { ejs: '.ejs', pug: '.pug', handlebars: '.hbs', nunjucks: '.njk' };

/** The data as JSON text: dates tagged (JSON would make them strings), functions and undefined dropped. */
function serialize(data) {
  return JSON.stringify(data ?? {}, function (key, value) {
    const raw = this[key];
    if (raw instanceof Date) return Number.isNaN(raw.getTime()) ? null : { [DATE_TAG]: raw.toISOString() };
    return value;
  });
}

// Renders wait one at a time; past maxQueue waiting, a render fails at once instead of holding memory for a queue
// that grows as fast as requests come in.
const LIMIT_KEYS = ['templateBytes', 'depth', 'steps', 'outputBytes'];

export function createTemplates(given = {}) {
  const { engine, views = null, root, timeoutMs = 1000, memoryMb = 64, maxQueue = 256, options = {}, limits = {} } = given;
  const html = Object.hasOwn(given, 'html') ? given.html : undefined; // own: a polluted prototype does not turn the filter off
  if (engine !== undefined && !Object.hasOwn(EXT, engine)) throw new TypeError(`[lootless] createTemplates: engine must be one of ${Object.keys(EXT).join(', ')} (or none, for renderString only)`);
  if (views && engine === undefined) throw new TypeError('[lootless] createTemplates: a views folder needs an engine');
  if (limits === null || typeof limits !== 'object') throw new TypeError(`[lootless] createTemplates: limits must be an object ({ ${LIMIT_KEYS.join(', ')} })`);
  for (const k of Object.keys(limits)) {
    if (!LIMIT_KEYS.includes(k)) throw new TypeError(`[lootless] createTemplates: unknown limit "${k}" (known: ${LIMIT_KEYS.join(', ')})`);
    if (!Number.isSafeInteger(limits[k]) || limits[k] < 1) throw new TypeError(`[lootless] createTemplates: limits.${k} must be a positive integer`);
  }
  const userHtml = JSON.stringify(htmlOption(html, 'createTemplates'));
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
        workerData: { projectRoot: projectDir, engine, views: viewsDir, limits: { ...limits }, lootlessTemplateWorker: true },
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
      // a worker that ends before it is ready (no error event: it exited) would leave every render waiting
      w.once('exit', (code) => reject(new Error(`[lootless] templates: the worker exited before it started (code ${code})`)));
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
      // the worker's error handler (stop) may have failed this render already
      const failed = current;
      current = null;
      failed?.reject(e);
      worker = null;
      return pump();
    }
    const w = worker;
    timer = setTimeout(() => stop(w, `stopped after ${timeoutMs}ms`), timeoutMs);
    w.postMessage(current.message);
  };
  const send = (kind, target, data, label, allowed) =>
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
      queue.push({ id, label, resolve, reject, message: { id, kind, target, json, options: optionsJson, allowed } });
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
   * code ERR_LOOTLESS_TEMPLATE, naming the line. The result keeps only the tags and attributes that `html` allows
   * (createTemplates' by default, which is USER_HTML unless given; src/html-filter.js).
   */
  const renderString = (source, data, renderOptions = {}) => {
    let allowed = userHtml;
    try {
      if (renderOptions === null || typeof renderOptions !== 'object') throw new TypeError('[lootless] renderString: options must be an object ({ html })');
      for (const k of Object.keys(renderOptions)) if (k !== 'html') throw new TypeError(`[lootless] renderString: unknown option "${k}" (known: html)`);
      const own = { ...renderOptions }.html; // read once
      if (Object.hasOwn(renderOptions, 'html') && own !== undefined) allowed = JSON.stringify(htmlOption(own, 'renderString'));
    } catch (e) {
      return Promise.reject(e);
    }
    return send('user', String(source), data, '(string)', allowed);
  };
  /** An Express view engine: app.engine('ejs', templates.express). */
  const express = (file, data, callback) => {
    if (!viewsDir) return callback(new Error('[lootless] templates: no views folder'));
    const rel = path.relative(viewsDir, file);
    if (leaves(rel)) return callback(new Error(`[lootless] templates: ${file} is outside the views folder`));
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
  return { engine, render, renderString, express, close };
}
