// createTemplates: templates compiled at run time in a sealed realm inside a worker. The engine here is a stand-in
// installed as "ejs" whose template is a JavaScript expression, so a test template is attacker code in the realm;
// test/compat (build.test.js, templates.test.js there) runs the real engines.
import { test, describe, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createTemplates } from '../src/templates.js';

const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
const TEMPLATES = new URL('../src/templates.js', import.meta.url).href;

// a template is an expression over `locals` and, as if the engine leaked it, the realm's `fs`; renderFile reads it from
// the views folder through that fs
const ENGINE = `
const fs = require('fs');
const run = (src, locals) => String(Function('locals', 'fs', 'return (' + src + ')')(locals, fs));
exports.render = (src, data) => run(src, data);
exports.renderFile = (file, data, opts, cb) => { let out; try { out = run(fs.readFileSync(file, 'utf8'), data); } catch (e) { return cb(e); } cb(null, out); };
`;

function project(files = {}) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-templates-')));
  const all = {
    'package.json': '{"type":"module"}',
    'package-lock.json': '{}',
    'node_modules/ejs/package.json': '{"name":"ejs","main":"index.js"}',
    'node_modules/ejs/index.js': ENGINE,
    'views/page.ejs': '"<h1>" + locals.title + "</h1>"',
    'views/inner/year.ejs': 'String(locals.when.getUTCFullYear())',
    ...files,
  };
  for (const [name, content] of Object.entries(all)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), content);
  }
  return dir;
}

const dir = project();
const t = createTemplates({ engine: 'ejs', views: path.join(dir, 'views'), root: dir, timeoutMs: 1000, memoryMb: 32 });
after(async () => {
  await t.close();
  rmSync(dir, { recursive: true, force: true });
});
// what a template injection or a hostile view could run: written as a file of the views folder (engine templates come
// only from there), then rendered
let attempts = 0;
const view = (src) => {
  const name = `attempt-${++attempts}`;
  writeFileSync(path.join(dir, 'views', `${name}.ejs`), src);
  return name;
};
const attempt = async (src, data) => {
  try {
    return await t.render(view(src), data);
  } catch (e) {
    return `error: ${e.message}`;
  }
};

describe('[templates] rendering', () => {
  test('files of the views folder; dates kept, functions dropped; strings only in the code-free language', async () => {
    assert.equal(await t.render('page', { title: 'hi' }), '<h1>hi</h1>');
    assert.equal(await t.render('inner/year.ejs', { when: new Date(Date.UTC(2031, 5, 1)) }), '2031');
    assert.equal(await t.render(view('locals.a + locals.b.length'), { a: 'x', b: [1, 2] }), 'x2');
    assert.equal(await t.render(view('typeof locals.f + typeof locals.u'), { f() {}, u: undefined }), 'undefinedundefined');
    assert.equal(t.renderEngineString, undefined);
    assert.equal(await t.renderString('{{ a }}', { a: '<' }), '&lt;');
    await assert.rejects(t.render('missing'), /ENOENT/);
    await assert.rejects(t.render('page', { self: (() => { const o = {}; o.o = o; return o; })() }), /not JSON-like/);
  });

  test('the options are checked', () => {
    assert.throws(() => createTemplates({ engine: 'jade' }), /engine must be one of/);
  });
});

describe('[templates] a template an attacker wrote', () => {
  test('reaches neither Node nor the app: no process env, require, Buffer, fetch, or import()', async () => {
    process.env.LOOTLESS_TEMPLATES_SECRET = 'hunter2';
    assert.equal(await attempt('[typeof require, typeof Buffer.from, typeof fetch, typeof setInterval, String(process.env.LOOTLESS_TEMPLATES_SECRET), typeof process.binding].join()'), 'undefined,undefined,undefined,undefined,undefined,undefined');
    assert.equal(await attempt("(() => { const p = Function('return import(\"node:fs\")')(); p.catch(() => {}); return Object.getPrototypeOf(p) === Promise.prototype })()"), 'true', 'import() gives a realm promise, rejected');
    assert.equal(await attempt('locals.constructor.constructor("return typeof require")()', {}), 'undefined');
  });

  test('with fs in hand, reads only the views folder', async () => {
    const tries = ['/views/page.ejs', '/views/../package.json', '/views/../node_modules/ejs/index.js', '../package.json', path.join(dir, 'package.json')];
    const peek = '[' + tries.map((p) => JSON.stringify(p)).join() + '].map((p) => { try { return fs.readFileSync(p).length > 0 ? "read" : "empty" } catch (e) { return e.code } }).join()';
    writeFileSync(path.join(dir, 'views', 'peek.ejs'), peek);
    assert.equal(await t.render('peek'), 'read,ENOENT,ENOENT,ENOENT,ENOENT');
  });

  test("cannot change the realm's built-ins or global bindings for later renders", async () => {
    assert.equal(await attempt('(() => { try { Object.prototype.polluted = 1 } catch {} try { String.prototype.trim = () => "x" } catch {} try { JSON = null } catch {} try { globalThis.stash = 1 } catch {} return [({}).polluted, " a ".trim(), typeof JSON, typeof globalThis.stash].join() })()'), ',a,object,undefined');
    assert.equal(await attempt('(() => { try { Error.prepareStackTrace = (e, s) => s } catch {} try { null.x } catch (e) { return typeof e.stack } })()'), 'string');
  });

  test('one template does not see what another left; each string template has a realm of its own', async () => {
    assert.equal(await attempt('(Object.getPrototypeOf(locals).constructor.left = "A", Function.prototype.left = 1, "ok")'), 'ok');
    assert.equal(await attempt('typeof Object.left + typeof Function.prototype.left'), 'undefinedundefined');
  });

  test('a render that loops or exhausts memory fails alone; the next render works', async () => {
    assert.match(await attempt('(() => { while (true) {} })()'), /stopped after 1000ms/);
    assert.equal(await attempt('1 + 1'), '2');
    assert.match(await attempt('(() => { const a = []; while (true) a.push("x".repeat(1e6) + Math.random()) })()'), /over 32MB/);
    assert.equal(await attempt('2 + 2'), '4');
    assert.equal(await attempt('(Promise.reject(new Error("x")), (async () => { throw 1 })(), "survived")'), 'survived');
    assert.equal(await attempt('3 + 3'), '6');
  });

  test("the app's own prototypes are untouched", () => {
    assert.equal(({}).polluted, undefined);
    assert.equal(' a '.trim(), 'a');
  });
});

describe('[templates] under lootless-start', () => {
  const run = (projectDir, file) =>
    new Promise((resolve) => {
      const child = spawn(process.execPath, [START, path.join(projectDir, file)], { stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '';
      let err = '';
      child.stdout.on('data', (c) => { out += c; });
      child.stderr.on('data', (c) => { err += c; });
      child.on('exit', (code) => resolve({ code, out: out.trim(), err }));
    });
  const MAIN = `
    import { createTemplates } from ${JSON.stringify(TEMPLATES)};
    const t = createTemplates({ engine: 'ejs', views: new URL('./views', import.meta.url).pathname.replace(/^\\/([A-Za-z]:)/, '$1') });
    try { console.log(await t.render('page', { title: 'ok' })); } catch (e) { console.log('error: ' + e.message); }
    await t.close();`;

  test('needs allow.worker, and says so', async () => {
    const p = project({ 'main.js': MAIN });
    try {
      const r = await run(p, 'main.js');
      assert.match(r.out, /declare allow\.worker in lootless\.policy\.json/, r.err);
    } finally {
      rmSync(p, { recursive: true, force: true });
    }
  });

  // the realm of allow.codeGeneration guards Error.prepareStackTrace in every worker; the template worker could then
  // not fix it, its own handlers swallowed the failure, and the render waited for ever (AUDITS #33)
  test('with allow.worker and allow.codeGeneration together it renders, and does not wait for ever', { timeout: 60_000 }, async () => {
    const p = project({
      'lootless.policy.json': JSON.stringify({ version: 1, allow: { worker: { reason: 'templates in a sealed worker' }, codeGeneration: [{ package: 'ejs', reason: 'views' }] } }),
      'main.js': `const timer = setTimeout(() => { console.log('still waiting'); process.exit(5); }, 20_000);
        ${MAIN}
        clearTimeout(timer);`,
    });
    try {
      const r = await run(p, 'main.js');
      assert.equal(r.out.trim(), '<h1>ok</h1>', r.err);
    } finally {
      rmSync(p, { recursive: true, force: true });
    }
  });

  test('with allow.worker it renders, and workers from strings or URLs stay refused from the first line', async () => {
    const p = project({
      'lootless.policy.json': JSON.stringify({ version: 1, allow: { worker: { reason: 'templates in a sealed worker' } } }),
      'main.js': `
        import { Worker } from 'node:worker_threads';
        const r = (f) => { try { f().terminate(); return 'started'; } catch (e) { return e.code === 'ERR_LOOTLESS_LOCKDOWN' ? 'refused' : e.message; } };
        console.log(JSON.stringify({ evalTrue: r(() => new Worker('1', { eval: true })), data: r(() => new Worker(new URL('data:text/javascript,1'))) }));
        ${MAIN}`,
    });
    try {
      const r = await run(p, 'main.js');
      const [workers, page] = r.out.split('\n');
      assert.deepEqual(JSON.parse(workers), { evalTrue: 'refused', data: 'refused' }, r.err);
      assert.equal(page, '<h1>ok</h1>', r.err);
    } finally {
      rmSync(p, { recursive: true, force: true });
    }
  });
});

test('[templates] lockdown refuses workers from strings, from data: and http: URLs, and from writable directories', () => {
  const p = project({ 'data/w.js': '1', 'ok/w.js': '1' });
  try {
    const script = `
      import { Worker } from 'node:worker_threads';
      const { lockdown } = await import(${JSON.stringify(new URL('../src/lockdown.js', import.meta.url).href)});
      lockdown({ log() {} });
      const r = (f) => { try { f().terminate(); return 'started'; } catch (e) { return e.code === 'ERR_LOOTLESS_LOCKDOWN' ? 'refused' : e.message; } };
      console.log(JSON.stringify({
        evalTrue: r(() => new Worker('1', { eval: true })),
        dataUrl: r(() => new Worker(new URL('data:text/javascript,1'))),
        httpString: r(() => new Worker('http://127.0.0.1/w.js')),
        writable: r(() => new Worker(${JSON.stringify(path.join(p, 'data', 'w.js'))})),
        writableUrl: r(() => new Worker(new URL(${JSON.stringify(pathToFileURL(path.join(p, 'data', 'w.js')).href)}))),
        file: r(() => new Worker(${JSON.stringify(path.join(p, 'ok', 'w.js'))})),
      }));`;
    const child = spawn(process.execPath, ['--input-type=module', '-e', script], { env: { ...process.env, LOOTLESS_WRITABLE: path.join(p, 'data') } });
    return new Promise((resolve, reject) => {
      let out = '';
      child.stdout.on('data', (c) => { out += c; });
      child.on('exit', () => {
        try {
          assert.deepEqual(JSON.parse(out), { evalTrue: 'refused', dataUrl: 'refused', httpString: 'refused', writable: 'refused', writableUrl: 'refused', file: 'started' });
          resolve();
        } catch (e) {
          reject(e);
        }
      });
    });
  } finally {
    setTimeout(() => rmSync(p, { recursive: true, force: true }), 2000).unref();
  }
});
