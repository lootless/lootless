// lootless-build: templates compiled ahead of time render as their engine renders them, in a process where V8 refuses
// code generation (lootless-start without a policy), so the engines need no exception
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, appendFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const START = here('../../bin/lootless-start.js');
const BUILD = here('../../bin/lootless-build.js');
const ENGINES = ['ejs', 'pug', 'handlebars', 'nunjucks'];

function run(args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, args, { cwd: here('.'), stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (code) => resolve({ code, out, err }));
  });
}
const json = async (args) => {
  const r = await run(args);
  try {
    return JSON.parse(r.out.trim().split('\n').pop());
  } catch {
    throw new Error(`exit ${r.code}: ${r.err.slice(-2000)}`);
  }
};
// compiled modules live in this folder (they load the engines' runtimes from its node_modules), one per test run
const out = (name) => here(`./views/${name}.compiled.cjs`);

test('each engine, compiled ahead of time, renders exactly as the engine does, where code generation is refused', { timeout: 120_000 }, async () => {
  try {
    for (const e of ENGINES) {
      const r = await run([BUILD, `views/${e}`, '--out', out(e)]);
      assert.equal(r.code, 0, r.err);
    }
    const direct = await json(['render-direct.mjs']);
    const compiled = await json([START, 'render-compiled.cjs', ...ENGINES.map(out)]);
    assert.equal(compiled.codeGenerationRefused, true);
    for (const e of ENGINES) assert.deepEqual(compiled[e], { page: direct[e].page, guest: direct[e].guest }, e);
    // escaping happened (the data holds markup in text and attributes)
    assert.match(compiled.ejs.page, /&lt;img src=x onerror=alert\(1\)&gt;/);
    // no path of the build machine in the output, in any spelling (pug wrote / as \u002F, which hid it on Linux)
    const machine = path.dirname(here('.'));
    for (const e of ENGINES) {
      const text = readFileSync(out(e), 'utf8').replace(/\\u002F/gi, '/').replace(/\\\\/g, '\\');
      for (const form of [machine, machine.split(path.sep).join('/')]) assert.ok(!text.includes(form), `${e}: ${form} in the output`);
    }
  } finally {
    for (const e of ENGINES) rmSync(out(e), { force: true });
  }
});

test('Express renders compiled ejs views with res.render under lootless-start', { timeout: 60_000 }, async () => {
  try {
    assert.equal((await run([BUILD, 'views/ejs', '--out', out('ejs')])).code, 0);
    const direct = await json(['render-direct.mjs']);
    const r = await json([START, 'express-views.cjs', out('ejs')]);
    assert.equal(r.page, direct.ejs.page);
    assert.equal(r.missing, 500, 'a template that was not compiled is an error, not a compile at run time');
  } finally {
    rmSync(out('ejs'), { force: true });
  }
});

test('ejs: async templates, and errors that name the template and line', { timeout: 60_000 }, async () => {
  const opts = here('./views/async.options.json');
  try {
    writeFileSync(opts, '{"async": true}');
    assert.equal((await run([BUILD, 'views/ejs-async', '--out', out('ejs-async'), '--options', opts])).code, 0);
    assert.equal((await run([BUILD, 'views/ejs-errors', '--out', out('ejs-errors')])).code, 0);
    const r = await json([START, 'render-checks.cjs', out('ejs-async'), out('ejs-errors')]);
    r.asyncDirect = (await json(['render-checks.cjs', out('ejs-async'), out('ejs-errors'), 'direct'])).asyncDirect;
    assert.equal(r.asyncIsPromise, true);
    assert.equal(r.asyncPage, r.asyncDirect);
    assert.match(r.asyncPage, /^<p>2 items<\/p>\n<h1>Tom &amp;/);
    assert.match(r.error, /^broken\.ejs:2\n {4}1\| <p>ok<\/p>\n >> 2\| <p><%= missing\.name %><\/p>/);
  } finally {
    rmSync(opts, { force: true });
    rmSync(out('ejs-async'), { force: true });
    rmSync(out('ejs-errors'), { force: true });
  }
});

test('--check fails when a template changed after the build', { timeout: 60_000 }, async () => {
  const dir = mkdtempSync(path.join(here('./views'), 'check-'));
  try {
    cpSync(here('./views/ejs'), dir, { recursive: true });
    const file = path.join(dir, 'out.compiled.cjs');
    assert.equal((await run([BUILD, dir, '--out', file])).code, 0);
    assert.equal((await run([BUILD, dir, '--out', file, '--check'])).code, 0);
    appendFileSync(path.join(dir, 'partials', 'foot.ejs'), '<p>changed</p>\n');
    const r = await run([BUILD, dir, '--out', file, '--check']);
    assert.equal(r.code, 1);
    assert.match(r.err, /out of date/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Findings of an audit of lootless-build (2026-12-20); each test fails on the code before the fix.
const views = (files) => {
  const dir = mkdtempSync(path.join(here('.'), 'views-audit-'));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), text);
  }
  return dir;
};
const build = (dir, ...args) => run([BUILD, dir, '--out', path.join(dir, 'out.compiled.cjs'), ...args]);
const renderAll = (dir, cases) => new Promise((resolve, reject) => {
  const child = spawn(process.execPath, ['--disallow-code-generation-from-strings', '-e', `const v = require(${JSON.stringify(path.join(dir, 'out.compiled.cjs'))}); const r = {}; for (const [k, a] of Object.entries(${JSON.stringify(cases)})) { try { r[k] = String(v.render(...a)); } catch (e) { r[k] = 'ERROR ' + e.message.split('\\n').pop(); } } console.log(JSON.stringify(r));`], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  let err = '';
  child.stdout.on('data', (c) => { out += c; });
  child.stderr.on('data', (c) => { err += c; });
  child.on('exit', () => { try { resolve(JSON.parse(out)); } catch { reject(new Error(err || out)); } });
});

test('audit: a nunjucks symbol that is not a name (a\\) is refused: it ended a string literal and ran as code when the module loaded', { timeout: 60_000 }, async () => {
  const dir = views({ 'load.njk': `{{ [a\\, ")])} catch (e) {} } globalThis.pwned = 1; function zz() { try { //"] }}` });
  try {
    const r = await build(dir);
    assert.equal(r.code, 2, r.err);
    assert.match(r.err, /load\.njk:1: "a\\\\" is not a valid name/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("audit: templates see neither this module's names (require, module, the other templates) nor can they replace one", { timeout: 60_000 }, async () => {
  const dir = views({
    'scope.ejs': '<%= typeof require %>/<%= typeof module %>/<%= typeof templates %>/<%= typeof render %>/<%= typeof options %>',
    'hijack.ejs': '<% try { templates["x.ejs"] = () => "HIJACKED" } catch (e) {} %>tried',
    'x.ejs': 'x',
  });
  try {
    assert.equal((await build(dir)).code, 0);
    const r = await renderAll(dir, { scope: ['scope'], hijack: ['hijack'], after: ['x'] });
    assert.deepEqual(r, { scope: 'undefined/undefined/undefined/undefined/undefined', hijack: 'tried', after: 'x' });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('audit: nunjucks relative includes ("./x.njk") resolve as the engine resolves them', { timeout: 60_000 }, async () => {
  const dir = views({ 'sub/page.njk': '{% include "./part.njk" %}|{% include "./none.njk" ignore missing %}|ok', 'sub/part.njk': 'part' });
  try {
    assert.equal((await build(dir, '--engine', 'nunjucks')).code, 0);
    assert.deepEqual(await renderAll(dir, { page: ['sub/page.njk'] }), { page: 'part||ok' });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('audit: a pug include outside the views folder fails the build (it brought in a path of the build machine); file names use /', { timeout: 60_000 }, async () => {
  const outer = views({ 'secret.pug': 'p outside\n', 'views/page.pug': 'include ../secret.pug\n', 'views/sub/a.pug': 'p a\n', 'views/ok.pug': 'include sub/a.pug\n' });
  const ok = views({ 'sub/a.pug': 'p= missing.x\n', 'page.pug': 'include sub/a.pug\n' });
  try {
    const r = await build(path.join(outer, 'views'));
    assert.equal(r.code, 2);
    assert.match(r.err, /holds a path of this machine/);
    assert.equal((await build(ok)).code, 0);
    const text = readFileSync(path.join(ok, 'out.compiled.cjs'), 'utf8');
    assert.ok(text.includes('"sub/a.pug"') && !text.includes('sub\\\\a.pug'), 'file names with / on every OS');
  } finally {
    rmSync(outer, { recursive: true, force: true });
    rmSync(ok, { recursive: true, force: true });
  }
});

test('release-candidate audit: an include outside the views folder fails the build when the folder is given in another case (Windows)', { timeout: 60_000, skip: process.platform !== 'win32' && 'paths are case-sensitive elsewhere' }, async () => {
  const outer = views({ 'secret.pug': 'p outside\n', 'a/b/views/page.pug': 'include ../../../secret.pug\n' });
  try {
    const r = await build(path.join(outer, 'a', 'b', 'views').toLowerCase());
    assert.equal(r.code, 2, r.err);
    assert.match(r.err, /holds a path of this machine/);
  } finally {
    rmSync(outer, { recursive: true, force: true });
  }
});

test('audit: --options is data: "__proto__" stays a key (it set a prototype and turned autoescape off), and unsupported options are refused', { timeout: 60_000 }, async () => {
  const dir = views({ 'plain.njk': '{{ x }}', 'opts.json': '{"__proto__":{"autoescape":false}}', 'self.json': '{"self":true}', 'src.json': '{"srcName":"a.hbs"}' });
  const hbs = views({ 'a.hbs': '{{x}}', 'src.json': '{"srcName":"a.hbs"}', '__proto__.hbs': 'x' });
  try {
    assert.equal((await build(dir, '--options', path.join(dir, 'opts.json'))).code, 0);
    assert.deepEqual(await renderAll(dir, { plain: ['plain.njk', { x: '<a>' }] }), { plain: '&lt;a&gt;' });
    assert.match((await build(dir, '--engine', 'pug', '--options', path.join(dir, 'self.json'))).err, /"self" is not supported|no pug templates/);
    const reserved = await build(hbs);
    assert.equal(reserved.code, 2);
    assert.match(reserved.err, /may not be named/);
    rmSync(path.join(hbs, '__proto__.hbs'));
    const src = await build(hbs, '--options', path.join(hbs, 'src.json'));
    assert.equal(src.code, 2);
    assert.match(src.err, /returned object, not code/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(hbs, { recursive: true, force: true });
  }
});
