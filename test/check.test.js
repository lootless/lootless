// lootless-check (src/check.js, bin/lootless-check.js): code sinks that turn input into code, commands, queries, or markup.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkSource } from '../src/check.js';

const rules = (src) => checkSource(src).map((f) => f.rule);

test('each rule finds its sink', () => {
  assert.deepEqual(rules('eval(input)'), ['eval']);
  assert.deepEqual(rules('const f = new Function("a", body)'), ['function-constructor']);
  assert.deepEqual(rules('Function(code)()'), ['function-constructor']);
  assert.deepEqual(rules('vm.runInNewContext(code, {})'), ['vm']);
  assert.deepEqual(rules('new vm.Script(src)'), ['vm']);
  assert.deepEqual(rules('exec(`convert ${file} out.png`)'), ['shell-injection']);
  assert.deepEqual(rules('child_process.execSync("ls " + dir)'), ['shell-injection']);
  assert.deepEqual(rules('spawn("convert", [file], { shell: true })'), ['shell-option']);
  assert.deepEqual(rules('db.query(`SELECT * FROM t WHERE id = ${id}`)'), ['sql-concat']);
  assert.deepEqual(rules("pool.execute('SELECT * FROM t WHERE name = \\'' + name + '\\'')"), ['sql-concat']);
  assert.deepEqual(rules('prisma.$queryRawUnsafe(`SELECT ${x}`)'), ['sql-concat']);
  assert.deepEqual(rules('ctx.html(unsafeRaw(comment.body))'), ['unsafe-raw']);
  assert.deepEqual(rules('await import(ctx.query.plugin)'), ['dynamic-load']);
  assert.deepEqual(rules('require(name)'), ['dynamic-load']);
  assert.deepEqual(rules('_.template(tpl)(data)'), ['lodash-template']);
});

test('literals, safe forms, and look-alikes are not findings', () => {
  for (const src of [
    'exec("ls -la")',
    'execFile("convert", [file, "out.png"])',
    'spawn("git", ["log"], { shell: false })',
    'db.query(sql`SELECT * FROM t WHERE id = ${id}`)',
    "db.query('SELECT 1')",
    'db.query(q.text, q.values)',
    'unsafeRaw("<hr>")',
    'await import("./routes.js")',
    'require("node:fs")',
    're.exec(str)',
    'map.get(`${a}:${b}`)',
    'obj.evaluate(x)',
    'const x = { eval() { return 1; } }',
    'class A { query(sql) { return sql; } }',
    'function exec(cmd) {}',
    'myFunction(code)',
  ]) assert.deepEqual(rules(src), [], src);
});

test('comments, strings, templates, and regexes do not produce findings', () => {
  assert.deepEqual(rules('// eval(input)\n/* new Function(x) */\nconst s = "eval(input)";'), []);
  assert.deepEqual(rules('const t = `run eval(x) here`;'), []);
  assert.deepEqual(rules('const r = /eval\\(x\\)/g; const d = a / b / c;'), []);
  assert.deepEqual(rules('const s = `${`nested ${eval(x)}`}`;'), ['eval'], 'code inside ${} is code');
});

test('findings carry their line and column; lootless-ignore marks a reviewed line', () => {
  const [f] = checkSource('const a = 1;\n  eval(x);\n');
  assert.deepEqual({ line: f.line, col: f.col }, { line: 2, col: 3 });
  assert.deepEqual(rules('// lootless-ignore eval: a fixed expression from config\neval(x)'), []);
  assert.deepEqual(rules('eval(x) // lootless-ignore eval: reviewed'), []);
  assert.deepEqual(rules('// lootless-ignore vm: wrong rule\neval(x)'), ['eval']);
  assert.deepEqual(rules('// lootless-ignore eval, dynamic-load: reviewed\nrequire(eval(x))'), []);
});

test('the CLI scans a tree, skips node_modules, and fails CI on findings', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'lootless-check-'));
  try {
    mkdirSync(path.join(dir, 'src'));
    mkdirSync(path.join(dir, 'node_modules', 'dep'), { recursive: true });
    writeFileSync(path.join(dir, 'src', 'a.js'), 'export const run = (x) => eval(x);\n');
    writeFileSync(path.join(dir, 'src', 'b.ts'), 'const ok: number = 1;\n');
    writeFileSync(path.join(dir, 'node_modules', 'dep', 'index.js'), 'eval(x)');
    const bin = fileURLToPath(new URL('../bin/lootless-check.js', import.meta.url));
    const r = spawnSync(process.execPath, [bin, '--json', dir], { encoding: 'utf8' });
    assert.equal(r.status, 1);
    const found = JSON.parse(r.stdout).findings;
    assert.deepEqual(found.map((f) => [path.relative(dir, f.file), f.rule, f.line]), [[path.join('src', 'a.js'), 'eval', 1]]);
    writeFileSync(path.join(dir, 'src', 'a.js'), 'export const run = (x) => JSON.parse(x);\n');
    assert.equal(spawnSync(process.execPath, [bin, dir], { encoding: 'utf8' }).status, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Lootless itself passes its own check', () => {
  const root = fileURLToPath(new URL('..', import.meta.url));
  const bin = path.join(root, 'bin', 'lootless-check.js');
  const r = spawnSync(process.execPath, [bin, path.join(root, 'src'), path.join(root, 'bin'), path.join(root, 'examples')], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout);
});

// Regressions from an internal audit (2026-12-19) of lootless-check.
test('audit: JSX and unterminated strings do not shift lines (an ignore comment hid a later finding)', () => {
  const src = "const v = eval('1'); // lootless-ignore eval: literal, reviewed\nconst A = () => <p>hi</p>;\nconst B = () => <p>don't</p>;\neval(input);\n";
  assert.deepEqual(checkSource(src).map((f) => [f.rule, f.line]), [['eval', 4]]);
});

test('audit: linear time on large and adversarial inputs, and no crash on deep nesting', () => {
  // the best of a few runs: a busy machine slows a run down, it does not speed one up
  const time = (src) => {
    let best = Infinity;
    for (let i = 0; i < 5; i++) {
      const t0 = performance.now();
      checkSource(src);
      best = Math.min(best, performance.now() - t0);
    }
    return best;
  };
  // growth, not wall time (which depends on the machine and what else runs): 8x the input takes about 8x the time
  // when linear and 64x when quadratic. The bound sits between them with room for a garbage collection landing in
  // the large run (4x with a bound of 8 failed on CI runners twice: 8.1x and 9.8x for linear code). A generous
  // absolute bound still catches a blow-up.
  const linear = (make, n, what) => {
    time(make(n / 8)); // warm up
    // at least 5ms: against 1ms, 29ms of linear code was 24.2x on a CI runner. Quadratic, these take seconds
    const small = Math.max(time(make(n / 8)), 5);
    const large = time(make(n));
    assert.ok(large / small < 24, `${what}: 8x the input took ${(large / small).toFixed(1)}x the time (${small.toFixed(0)}ms to ${large.toFixed(0)}ms)`);
    assert.ok(large < 10_000, `${what}: ${large.toFixed(0)}ms`);
  };
  linear((n) => 'const s = `' + '${a}x'.repeat(n) + '`;', 64_000, 'template parts (8,000 took 2s when each part re-counted lines)');
  linear((n) => 'f('.repeat(n) + 'x' + ')'.repeat(n), 64_000, 'nested calls');
  let deep = 'x';
  for (let i = 0; i < 3_000; i++) deep = '`${' + deep + '}`';
  assert.doesNotThrow(() => checkSource(`const s = ${deep};`));
  linear((n) => 'const a = db.query(sql`SELECT ${id}`);\n'.repeat(n), 30_000, 'a 1MB file'); // 30,000 lines: about 1.2MB
});

test('audit: common shapes of the same sinks are found', () => {
  for (const [src, rule] of [
    ['const e = eval; e(x)', 'eval'],
    ['globalThis.eval(x)', 'eval'],
    ['(0, eval)(x)', 'eval'],
    ['globalThis.Function(x)()', 'function-constructor'],
    ['x.constructor.constructor(code)()', 'function-constructor'],
    ["child_process['exec'](c)", 'shell-injection'],
    ["require('child_process').exec(`ls ${d}`)", 'shell-injection'],
    ["import * as proc from 'node:child_process'; proc.exec(c)", 'shell-injection'],
    ["import { exec as run } from 'child_process'; run(cmd)", 'shell-injection'],
    ["const { execSync: sh } = require('child_process'); sh(cmd)", 'shell-injection'],
    ['db.exec(`DELETE FROM t WHERE id = ${id}`)', 'sql-concat'],
    ['db.query(String.raw`SELECT ${id}`)', 'sql-concat'],
    ['db.query(dedent`SELECT ${id}`)', 'sql-concat'],
    ['knex("t").whereRaw(`id = ${id}`)', 'sql-concat'],
    ["require('vm').runInThisContext(code)", 'vm'],
    ["const { runInNewContext } = require('node:vm'); runInNewContext(code)", 'vm'],
    ['m._compile(code, file)', 'module-compile'],
    ['module.require(name)', 'dynamic-load'],
    ["import { template } from 'lodash'; template(t)(d)", 'lodash-template'],
    ["import template from 'lodash/template'; template(t)", 'lodash-template'],
  ]) assert.ok(rules(src).includes(rule), `${src} → ${rules(src)}`);
});

test('audit: no findings on safe code of the same shape', () => {
  for (const src of [
    "db.query('SELECT 1' + ' FROM t')",
    'prisma.$queryRaw(Prisma.sql`SELECT ${id}`)',
    "knex.raw('select * from t where id = ?', [id])",
    "res.raw('x')",
    'const re = /x/; re.exec(input)',
    "import { exec } from 'node:child_process'; exec('ls')",
    "import vm from 'node:vm'; const ctx = vm.createContext({})",
  ]) assert.deepEqual(rules(src), [], src);
});

test('audit: the CLI does not follow symlinks, reports unreadable paths with exit 2, and warns on files it cannot check', async () => {
  const { symlinkSync } = await import('node:fs');
  const dir = mkdtempSync(path.join(tmpdir(), 'lootless-check-'));
  const bin = fileURLToPath(new URL('../bin/lootless-check.js', import.meta.url));
  try {
    mkdirSync(path.join(dir, 'a'));
    writeFileSync(path.join(dir, 'a', 'x.js'), 'eval(x)');
    let linked = true;
    try {
      symlinkSync(path.join(dir, 'a'), path.join(dir, 'a', 'loop'), 'dir');
    } catch {
      linked = false; // no permission for symlinks (Windows without developer mode)
    }
    writeFileSync(path.join(dir, 'only.vue'), '<script>eval(x)</script>');
    const r = spawnSync(process.execPath, [bin, '--json', dir, path.join(dir, 'only.vue'), path.join(dir, 'missing.js')], { encoding: 'utf8' });
    const out = JSON.parse(r.stdout);
    assert.equal(r.status, 2, 'a path that cannot be read');
    assert.equal(out.findings.length, 1, linked ? 'the symlink loop is not followed' : 'one finding');
    assert.ok(out.warnings.some((w) => w.includes('only.vue')));
    assert.ok(out.errors.some((e) => e.includes('missing.js')));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
