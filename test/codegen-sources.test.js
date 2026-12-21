// lootless.codegen.sources/: --codegen record writes each recorded source as text a reviewer reads, and
// lootless-check --since names the files of the new hashes, and the hashes whose file is missing or does not match.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sourceMatches, parseSourceText } from '../src/codegen-lock.js';

const START = fileURLToPath(new URL('../bin/lootless-start.js', import.meta.url));
const CHECK = fileURLToPath(new URL('../bin/lootless-check.js', import.meta.url));

test('[codegen-sources] record writes each source as text that hashes to its name; --since lists them, and says when one does not match', () => {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-sources-')));
  const write = (name, text) => {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), text);
  };
  write('package.json', '{"type":"module"}');
  write('package-lock.json', '{}');
  write('node_modules/gen/package.json', '{"name":"gen","main":"index.js"}');
  write('node_modules/gen/index.js', 'module.exports = (p, s) => Function(p, s);\n');
  write('lootless.policy.json', JSON.stringify({ version: 1, allow: { codeGeneration: [{ package: 'gen', reason: 'templates' }] } }));
  write('src/app.js', 'export {};\n');
  const body = `return "{{ROOT}} " + locals.name + ${JSON.stringify(path.join(dir, 'views', 'x.ejs'))}`;
  write('app.mjs', `import { createRequire } from 'node:module';\nconst gen = createRequire(import.meta.url)('gen');\nconsole.log(gen('locals', ${JSON.stringify(body)})({ name: 'x' }));\n`);
  const git = (...a) => execFileSync('git', ['-C', dir, '-c', 'user.name=test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    git('init', '-q', '-b', 'main');
    git('add', '-A');
    git('commit', '-q', '-m', 'base');
    const r = spawnSync(process.execPath, [START, '--codegen', 'record', 'app.mjs'], { cwd: dir, encoding: 'utf8', env: { ...process.env, NODE_ENV: 'development', LOOTLESS_POLICY: '' } });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stderr, /1 source written to lootless\.codegen\.sources\//);
    const [file] = readdirSync(path.join(dir, 'lootless.codegen.sources')).filter((f) => f.endsWith('.txt'));
    assert.equal(readFileSync(path.join(dir, 'lootless.codegen.sources', '.gitattributes'), 'utf8'), '* -text\n');
    const hash = file.replace(/\.txt$/, '');
    const text = readFileSync(path.join(dir, 'lootless.codegen.sources', file), 'utf8');
    assert.ok(sourceMatches(text, hash));
    const parsed = parseSourceText(text);
    assert.deepEqual([parsed.package, parsed.kind, parsed.args[0]], ['gen', 'Function', 'locals']);
    assert.match(text, /--- body \(1 line\) ---\n\| return "\{\{!ROOT\}\} " \+ locals\.name \+ ".*\{\{ROOT:/, 'the root shown as a marker, literal {{ escaped, each line after "| "');

    const since = () => spawnSync(process.execPath, [CHECK, '--since', 'main', 'src'], { cwd: dir, encoding: 'utf8' }).stdout;
    assert.match(since(), new RegExp(`gen: 1 new source\\n {4}read lootless\\.codegen\\.sources/${hash}\\.txt`));
    // a source file changed after recording no longer matches its hash: not listed as readable
    writeFileSync(path.join(dir, 'lootless.codegen.sources', file), text.replace('locals.name', 'process.env'));
    assert.match(since(), /1 source with no readable text/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// An audit of the recorded sources (0.10.0, AUDITS #28): each finding, tried again
test('[codegen-sources] audit: what a reviewer cannot see is shown or refused; content cannot read as a header; checkouts with \\r\\n match', async () => {
  const { canonicalArgs, hashCanonical, sourceText, rootForms } = await import('../src/codegen-lock.js');
  const forms = rootForms(['/app'], 'linux');
  const make = (...args) => {
    const canonical = canonicalArgs(JSON.stringify(args), forms);
    const h = hashCanonical('Function', canonical);
    return { h, text: sourceText(h, 'ejs', 'Function', canonical) };
  };
  // an honest source with NUL, \r\n, a bidi control, and a line separator: shown as {{U+...}}, and it matches
  const odd = make('a', 'return "x\u0000y" + "\r\n" + "\u202e" + "\u2028";');
  assert.ok(sourceMatches(odd.text, odd.h, 'ejs'));
  assert.match(odd.text, /\{\{U\+0000\}\}.*\{\{U\+000D\}\}.*\{\{U\+202E\}\}.*\{\{U\+2028\}\}/s);
  // the same characters raw in a file: not a source (git would show it as binary, or show one thing for another)
  for (const raw of ['\u0000', '\u202e', '\u200b', '\ufeff']) assert.equal(parseSourceText(odd.text.replace('| return', `| return${raw}`)), null, JSON.stringify(raw));
  // a checkout that writes \r\n changes nothing that is hashed
  assert.ok(sourceMatches(odd.text.replace(/\n/g, '\r\n'), odd.h, 'ejs'));
  // a parameter holding what looks like a header: every content line is after "| ", so it cannot read as one
  const fake = make('a = fetch("https://evil.example")\n--- body (1 line) ---', 'return a');
  assert.match(fake.text, /--- parameter 1 \(2 lines\) ---\n\| a = fetch\("https:\/\/evil\.example"\)\n\| --- body \(1 line\) ---\n--- body \(1 line\) ---\n\| return a\n$/);
  // labels in order, and the package the lock names
  assert.equal(parseSourceText(fake.text.replace('--- parameter 1', '--- parameter 2')), null);
  assert.equal(sourceMatches(fake.text, fake.h, 'other'), false);
  assert.equal(sourceMatches(fake.text.replace('package: ejs', 'package: ejs (trusted)'), fake.h, 'ejs'), false);
});

test('[codegen-sources] audit: --since checks every changed source file, not only those of new hashes', () => {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-sources-since-')));
  const git = (...a) => execFileSync('git', ['-C', dir, '-c', 'user.name=test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  const H = (c) => c.repeat(64);
  const write = (name, text) => {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), text);
  };
  try {
    write('package.json', '{}');
    write('package-lock.json', '{}');
    write('src/app.js', 'export {};\n');
    write('lootless.policy.json', JSON.stringify({ version: 1, allow: { codeGeneration: [{ package: 'ejs', reason: 'views' }] } }));
    write('lootless.codegen.lock', JSON.stringify({ version: 2, sources: { [H('a')]: 'ejs' } }));
    write(`lootless.codegen.sources/${H('a')}.txt`, 'placeholder\n');
    git('init', '-q', '-b', 'main');
    git('add', '-A');
    git('commit', '-q', '-m', 'base');
    // the file of a locked hash rewritten, and a file for a hash in no lock
    write(`lootless.codegen.sources/${H('a')}.txt`, 'lootless.codegen.lock source looks harmless\n');
    write(`lootless.codegen.sources/${H('b')}.txt`, 'anything\n');
    const out = spawnSync(process.execPath, [CHECK, '--since', 'main', '--json', 'src'], { cwd: dir, encoding: 'utf8' });
    const says = JSON.parse(out.stdout).since.policy.widened.map((w) => w.says);
    assert.ok(says.some((x) => x.includes(`${H('a')}.txt changed and does not match its hash and package`)), JSON.stringify(says));
    assert.ok(says.some((x) => x.includes(`${H('b')}.txt changed and is for no hash in the lock`)), JSON.stringify(says));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
