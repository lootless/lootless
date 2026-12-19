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
    const found = JSON.parse(r.stdout);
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
