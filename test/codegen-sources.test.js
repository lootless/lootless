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
    const [file] = readdirSync(path.join(dir, 'lootless.codegen.sources'));
    const hash = file.replace(/\.txt$/, '');
    const text = readFileSync(path.join(dir, 'lootless.codegen.sources', file), 'utf8');
    assert.ok(sourceMatches(text, hash));
    const parsed = parseSourceText(text);
    assert.deepEqual([parsed.package, parsed.kind, parsed.args[0]], ['gen', 'Function', 'locals']);
    assert.match(text, /--- body \(\d+ characters\) ---\nreturn "\{\{!ROOT\}\} " \+ locals\.name \+ ".*\{\{ROOT:/, 'the root shown as a marker, literal {{ escaped');

    const since = () => spawnSync(process.execPath, [CHECK, '--since', 'main', 'src'], { cwd: dir, encoding: 'utf8' }).stdout;
    assert.match(since(), new RegExp(`gen: 1 new source\\n {4}read lootless\\.codegen\\.sources/${hash}\\.txt`));
    // a source file changed after recording no longer matches its hash: not listed as readable
    writeFileSync(path.join(dir, 'lootless.codegen.sources', file), text.replace('locals.name', 'process.env'));
    assert.match(since(), /1 source with no readable text/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
