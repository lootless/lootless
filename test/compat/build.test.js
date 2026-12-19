// lootless-build: templates compiled ahead of time render as their engine renders them, in a process where V8 refuses
// code generation (lootless-start without a policy), so the engines need no exception
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync, appendFileSync } from 'node:fs';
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
    // no path of the build machine in the output
    for (const e of ENGINES) assert.doesNotMatch(readFileSync(out(e), 'utf8'), new RegExp(here('.').replace(/[\\^$.*+?()[\]{}|]/g, '\\$&').slice(0, 20)));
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
