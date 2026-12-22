// lootless-build: compile an app's templates ahead of time, so that the app generates no code at run time.
//
// A template engine turns a template into JavaScript with Function at run time, which V8's flag in lootless-start
// refuses: the policy can allow it for the engine (allow.codeGeneration, with a lock of the code it may generate), or
// the templates can be compiled when the app is built. This does the second: one CommonJS module holds every template
// of a folder as a function, and renders them without the engine's compiler (ejs and pug: without the engine at all;
// handlebars and nunjucks: with their runtimes, which generate no code). The engine then needs no exception at all.
//
//   const views = require('./views.compiled.cjs');
//   views.render('page', { title });                    // or, with Express:
//   app.engine('ejs', views.express); app.set('view engine', 'ejs');
//
// The output is deterministic (sorted, no paths of the build machine), so CI can rebuild and compare (--check).
import { readdirSync, readFileSync, realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { leaves } from './paths.js';

export const ENGINES = {
  ejs: ['.ejs'],
  pug: ['.pug'],
  handlebars: ['.hbs', '.handlebars'],
  nunjucks: ['.njk', '.nunjucks'],
};

const posix = (p) => p.split(path.sep).join('/');
const SKIP = new Set(['node_modules', '.git']);

/** Template files below dir with the engine's extensions, as posix paths relative to dir, sorted. */
function templatesIn(dir, exts) {
  const out = [];
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      if (e.isDirectory()) {
        if (!SKIP.has(e.name)) walk(path.join(d, e.name));
      } else if (e.isFile() && exts.includes(path.extname(e.name).toLowerCase())) out.push(posix(path.relative(dir, path.join(d, e.name))));
    }
  };
  walk(dir);
  return out.sort();
}

/** The engine whose extension most templates in dir have. */
export function detectEngine(dir) {
  let best = null;
  let most = 0;
  for (const [name, exts] of Object.entries(ENGINES)) {
    const n = templatesIn(dir, exts).length;
    if (n > most) [best, most] = [name, n];
  }
  return best;
}

/**
 * Run compile() with Function (and the async-function constructor ejs gets through it) recording what it would
 * build: [params, body, async]. Build time only: this process may generate code.
 */
function captureFunction(compile) {
  const Real = globalThis.Function;
  const AsyncReal = (async function () {}).constructor;
  let recorded = null;
  const record = (async) =>
    function (...args) {
      recorded = { params: args.slice(0, -1).join(', '), body: args[args.length - 1] ?? '', async };
      return Reflect.construct(async ? AsyncReal : Real, args);
    };
  const FakeAsync = record(true);
  const Fake = function (...args) {
    // ejs: new Function('return (async function(){}).constructor;')() to get AsyncFunction
    if (args.length === 1 && /^\s*return \(async function\s*\(\)\s*\{\s*\}\)\.constructor;?\s*$/.test(args[0])) return () => FakeAsync;
    return record(false)(...args);
  };
  globalThis.Function = Fake;
  try {
    compile();
  } finally {
    globalThis.Function = Real;
  }
  if (!recorded) throw new Error('[lootless-build] the engine compiled nothing (is this the engine version lootless-build supports?)');
  return recorded;
}

const js = (v) => JSON.stringify(v);

/** Forms of the views folder inside generated code (pug puts file names there), to make them relative. */
// pug writes / as \u002F in its string literals (code meant for a <script> element); this module is not HTML, so /
// is written as is, and the paths in it can be seen. An escaped backslash before u002F (text that spells it) stays.
const unescapeSlashes = (code) => code.replace(/(?<!\\)((?:\\\\)*)\\u002F/gi, '$1/');

function relativize(source, dir) {
  let s = unescapeSlashes(source);
  for (const form of [js(dir + path.sep).slice(1, -1), dir + path.sep, posix(dir) + '/']) s = s.split(form).join('');
  // a template's file name in a string literal, with / on every OS (the output is the same on Windows and Linux)
  return s.replace(/"((?:[^"\\\n]|\\.)*?\.pug)"/gi, (m, name) => `"${name.replace(/\\\\/g, '/')}"`);
}

// nunjucks puts a symbol (a variable, filter, or macro name) into a string literal of the code it generates without
// escaping it, and its lexer accepts quotes and backslashes in symbols: a symbol such as a\ ends that literal early
// and turns the rest of the line into code. Only identifiers are let through.
const IDENTIFIER = /^[A-Za-z_$][\w$]*$/;
function checkNunjucksSymbols(lib, src, name, options) {
  const lexer = lib.lexer.lex(src, options);
  for (let t = lexer.nextToken(); t; t = lexer.nextToken()) {
    if (t.type === lib.lexer.TOKEN_SYMBOL && !IDENTIFIER.test(t.value)) {
      throw new Error(`[lootless-build] ${name}:${t.lineno + 1}: ${JSON.stringify(t.value)} is not a valid name (nunjucks would put it into the generated code unescaped)`);
    }
  }
}

// a name that would land on Object.prototype of a registry (handlebars partials) or shadow one of its members
const RESERVED = new Set(['__proto__', 'constructor', 'prototype']);

/** The forms the folders around the build may take in generated text: none may remain in the output. */
function machinePaths(views) {
  const out = new Set();
  let canonicalParent = null;
  try {
    canonicalParent = realpathSync.native(path.dirname(views));
  } catch {}
  for (const p of [path.dirname(views), canonicalParent, os.homedir()]) {
    if (!p || p.length < 4) continue;
    for (const f of [p, js(p).slice(1, -1), posix(p)]) out.add(f);
  }
  return [...out];
}

// Windows paths are the same whatever their case: compared in one case there
const holdsPath = (text, p) => (process.platform === 'win32' ? text.toLowerCase().includes(p.toLowerCase()) : text.includes(p));

const RUNTIME = {
  ejs: `
const ENCODE = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&#34;', "'": '&#39;' };
const escapeXML = (m) => (m == undefined ? '' : String(m).replace(/[&<>'"]/g, (c) => ENCODE[c] || c));
const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
// as ejs's utils.shallowCopy
const copy = (to, from) => {
  from = from || {};
  for (const p in from) {
    if (!hasOwn(from, p) || p === '__proto__' || p === 'constructor') continue;
    to[p] = from[p];
  }
  return to;
};
// as ejs's rethrow (compileDebug): the template's lines around the error
function rethrow(err, str, flnm, lineno, esc) {
  const lines = str.split('\\n');
  const start = Math.max(lineno - 3, 0);
  const end = Math.min(lines.length, lineno + 3);
  const filename = esc(flnm);
  const context = lines.slice(start, end).map((line, i) => ((i + start + 1 == lineno ? ' >> ' : '    ') + (i + start + 1) + '| ' + line)).join('\\n');
  err.path = filename;
  err.message = (filename || 'ejs') + ':' + lineno + '\\n' + context + '\\n\\n' + err.message;
  throw err;
}
// include(path): relative to the including template, then to the views folder; absolute paths from the views folder
function resolveInclude(name, from) {
  const tries = [];
  const s = String(name).replace(/\\\\/g, '/');
  if (/^[A-Za-z]+:\\/|^\\//.test(s)) tries.push(s.replace(/^[A-Za-z]+:\\/|^\\/*/, ''));
  else tries.push(path.posix.join(path.posix.dirname(from), s), s);
  for (let t of tries) {
    t = path.posix.normalize(t);
    if (!path.posix.extname(t)) t += '.ejs';
    if (hasOwn(templates, t)) return t;
  }
  throw new Error('Could not find the include file "' + escapeXML(name) + '"');
}
function run(name, data) {
  const include = (p, includeData) => {
    let d = copy(Object.create(null), data);
    if (includeData) d = copy(d, includeData);
    return run(resolveInclude(p, name), d);
  };
  return templates[name].call(options.context, copy(Object.create(null), data), escapeXML, include, rethrow);
}`,
  pug: `
const run = (name, data) => templates[name](data);`,
  handlebars: `
const handlebars = require('handlebars/runtime').default.create();
const compiled = {};
for (const name of Object.keys(templates)) {
  compiled[name] = handlebars.template(templates[name]);
  handlebars.registerPartial(name.replace(/\\.[^./]+$/, ''), compiled[name]);
}
const run = (name, data) => compiled[name](data);`,
  nunjucks: `
const nunjucks = require('nunjucks');
const loader = new nunjucks.PrecompiledLoader(templates);
// "./x.njk" from "a/b.njk" is "a/x.njk" (by default it resolves against the working folder, and is not found)
loader.resolve = (from, to) => path.posix.join(path.posix.dirname(from), to);
const env = new nunjucks.Environment(loader, options);
const run = (name, data) => env.render(name, data);`,
};

const EXPORTS = {
  ejs: '',
  pug: '',
  handlebars: ' handlebars /* registerHelper, registerPartial */,',
  nunjucks: ' env /* addFilter, addGlobal */,',
};

/**
 * The module text for the templates in dir. `options` go to the engine's compiler (ejs: delimiter, async, strict,
 * ...; pug: pretty, ...) and, where the engine reads them at render time, to its runtime. Returns the module's text
 * and the templates' names.
 */
export function buildViews({ dir, out, engine = detectEngine(dir), options = {} }) {
  if (!engine) throw new Error(`[lootless-build] no templates in ${dir} (${Object.values(ENGINES).flat().join(', ')})`);
  if (!ENGINES[engine]) throw new Error(`[lootless-build] unknown engine ${engine} (${Object.keys(ENGINES).join(', ')})`);
  const views = path.resolve(dir);
  const names = templatesIn(views, ENGINES[engine]);
  if (!names.length) throw new Error(`[lootless-build] no ${engine} templates in ${views}`);
  // the engine the app has installed, as the app would load it
  const inViews = (p) => !leaves(path.relative(views, p));
  // (from outside the views folder, unless that is the project itself: a change to templates only must not bring the
  // engine that is run on them)
  const project = inViews(process.cwd());
  const require = createRequire(path.join(project ? views : path.dirname(views), 'noop.js'));
  if (!project && inViews(require.resolve(engine))) throw new Error(`[lootless-build] ${engine} is installed inside ${views}: install it in the project`);
  // lootless-ignore dynamic-load: one of the ENGINES names, checked above
  const lib = require(engine);
  const read = (name) => readFileSync(path.join(views, name), 'utf8');
  for (const key of ['escape', 'escapeFunction', 'self']) {
    if (Object.hasOwn(options, key)) throw new Error(`[lootless-build] --options: "${key}" is not supported (${key === 'self' ? 'pug skips its checks on templates with it' : 'a function cannot be compiled ahead of time'})`);
  }
  const given = js(options);
  const entries = [];
  for (const name of names) {
    if (name.split('/').some((part) => RESERVED.has(part.replace(/\.[^.]*$/, '')))) throw new Error(`[lootless-build] ${name}: a template may not be named ${[...RESERVED].join(', ')}`);
    options = JSON.parse(given);
    let fn;
    if (engine === 'ejs') {
      // the file name is the template's name: it shows in errors, and no path of the build machine gets in
      const c = captureFunction(() => lib.compile(read(name), { compileDebug: true, ...options, filename: name, root: views, views: [views], client: false }));
      fn = `${c.async ? 'async ' : ''}function (${c.params}) {\n${c.body}\n}`;
    } else if (engine === 'pug') {
      const src = lib.compileClient(read(name), { ...options, filename: path.join(views, name), basedir: views, name: 'template', inlineRuntimeFunctions: true });
      fn = `(function () {\n${relativize(src, views)}\nreturn template;\n})()`;
    } else if (engine === 'handlebars') {
      fn = lib.precompile(read(name), options);
    } else {
      checkNunjucksSymbols(lib, read(name), name, options);
      fn = lib.precompileString(read(name), { ...options, name, wrapper: (ts) => `(function () {\n${ts[0].template}\n})()` });
    }
    if (typeof fn !== 'string') throw new Error(`[lootless-build] ${name}: the engine returned ${typeof fn}, not code (an option such as srcName changes what it returns)`);
    entries.push(`  ${js(name)}: ${fn},`);
  }
  const ext = ENGINES[engine][0];
  const viewsFromOut = out ? posix(path.relative(path.dirname(path.resolve(out)), views)) || '.' : '.';
  // The templates are made in a function of their own whose parameters hide this module's names (require, module,
  // and the like): template code sees what it would see under the engine, globals only. The rendering code is in
  // another function, out of the templates' reach, and the set of templates is frozen.
  const text = `// Generated by lootless-build from ${engine} templates: do not edit; rebuild when a template changes.
// The templates are functions here: rendering them generates no code.
/* eslint-disable */
const templates = Object.freeze((function (require, module, exports, __filename, __dirname, templates) {
return {
${entries.join('\n')}
};
})());
module.exports = (function (templates) {
const path = require('node:path');
const options = JSON.parse(${js(given)});
const VIEWS = path.resolve(__dirname, ${js(viewsFromOut)});
${RUNTIME[engine]}

/** Render a template by its name in the views folder ('page', 'page${ext}', 'emails/welcome'). */
function render(name, data) {
  let n = String(name).replace(/\\\\/g, '/');
  if (!Object.prototype.hasOwnProperty.call(templates, n) && Object.prototype.hasOwnProperty.call(templates, n + ${js(ext)})) n += ${js(ext)};
  if (!Object.prototype.hasOwnProperty.call(templates, n)) throw new Error('[lootless-build] no compiled template ' + JSON.stringify(String(name)) + ': rebuild after adding templates');
  return run(n, data || {});
}

/** An Express view engine: app.engine(${js(ext.slice(1))}, views.express). */
function express(file, data, callback) {
  let out;
  try {
    out = render(path.relative(VIEWS, file), data);
  } catch (e) {
    return callback(e);
  }
  Promise.resolve(out).then((html) => callback(null, html), callback);
}

return Object.freeze({ engine: ${js(engine)}, names: Object.keys(templates), render, express,${EXPORTS[engine]} });
})(templates);
`;
  // the module must parse as written (an engine that emits broken code fails the build, not the app)
  try {
    // lootless-ignore vm: compiled to check its syntax, never run
    vm.compileFunction(text, ['exports', 'require', 'module', '__filename', '__dirname']);
  } catch (e) {
    throw new Error(`[lootless-build] the generated module does not parse (${e.message}): an engine option or a template produced broken code`);
  }
  // nothing of the build machine: a template that includes a file outside the views folder brings in its path
  for (const p of machinePaths(views)) {
    if (holdsPath(text, p)) throw new Error(`[lootless-build] the output holds a path of this machine (${p}): a template includes a file outside ${views}`);
  }
  return { text, names };
}
