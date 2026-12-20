// lootless-check --since <ref> on a pull request: only the findings the change brings in (src/changed-lines.js), in a
// line it changed, in the arguments of a call it changed, through an import it changed, or in a file git does not track.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync, renameSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseDiff, unquotePath } from '../src/changed-lines.js';
import { checkSource } from '../src/check.js';

const CHECK = fileURLToPath(new URL('../bin/lootless-check.js', import.meta.url));

describe('[changed-lines] the lines of a diff', () => {
  test('added and rewritten lines, and the line after a deletion; a deleted file is left out', () => {
    const files = parseDiff(
      [
        'diff --git a/src/a.js b/src/a.js',
        '--- a/src/a.js',
        '+++ b/src/a.js',
        '@@ -3 +3 @@ x', // line 3 rewritten, and line 4: the old line 3 may have ended in an ignore comment covering it
        '-old',
        '+new',
        '@@ -10,0 +11,2 @@', // lines 11-12 added
        '+a',
        '+b',
        '@@ -20,2 +21,0 @@', // two lines deleted after new line 21: line 22 follows them
        '-c',
        '-d',
        '@@ -30,3 +29,1 @@', // three lines become one: line 30 follows
        '-e',
        '-f',
        '-g',
        '\\ No newline at end of file',
        '+h',
        'diff --git a/gone.js b/gone.js',
        '--- a/gone.js',
        '+++ /dev/null',
        '@@ -1,5 +0,0 @@',
        '-1', '-2', '-3', '-4', '-5',
      ].join('\n'),
    );
    assert.deepEqual([...files.keys()], ['src/a.js']);
    assert.deepEqual([...files.get('src/a.js')].sort((a, b) => a - b), [3, 4, 11, 12, 22, 29, 30]);
  });

  test('file names: a trailing tab (a name with a space) and C quoting (UTF-8 bytes in octal, escapes)', () => {
    assert.equal(unquotePath('src/a.js'), 'src/a.js');
    assert.equal(unquotePath('"src/\\303\\274 \\"q\\"\\\\.js"'), 'src/ü "q"\\.js');
    const files = parseDiff('diff --git a/my file.js b/my file.js\n+++ b/my file.js\t\n@@ -1 +1 @@\n-x\n+y\ndiff --git "a/\\303\\274.js" "b/\\303\\274.js"\n+++ "b/\\303\\274.js"\n@@ -0,0 +1 @@\n+z\n');
    assert.deepEqual([...files.keys()], ['my file.js', 'ü.js']);
  });

  test('release-candidate audit: a line of a hunk is content, whatever it reads (an added "++ i;" is printed "+++ i;")', () => {
    const files = parseDiff(['diff --git a/a.js b/a.js', '--- a/a.js', '+++ b/a.js', '@@ -1,0 +2,2 @@', '+++ i;', '++++ /dev/null', '@@ -9,0 +11 @@', '+eval(x);'].join('\n'));
    assert.deepEqual([...files.keys()], ['a.js']);
    assert.deepEqual([...files.get('a.js')].sort((a, b) => a - b), [2, 3, 11]);
  });

  test('a finding knows the lines it depends on: the whole call, and the import it was reached through', () => {
    const [f] = checkSource("import {\n  exec as run,\n} from 'node:child_process';\n\nrun(\n  cmd,\n);\n");
    assert.deepEqual([f.rule, f.line, f.span, f.binding], ['shell-injection', 5, [5, 7], [1, 3]]);
    const [g] = checkSource("const cp = require('child_process');\ncp.spawn('a', [], {\n  shell: true,\n});\n");
    assert.deepEqual([g.rule, g.line, g.span, g.binding], ['shell-option', 3, [2, 4], [1, 1]]);
  });
});

describe('[changed-lines] lootless-check --since on a fixture repository', () => {
  function repo(files) {
    const dir = mkdtempSync(path.join(tmpdir(), 'lootless-changed-'));
    const git = (...a) => execFileSync('git', ['-C', dir, '-c', 'user.name=test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    git('init', '-q', '-b', 'main');
    writeFileSync(path.join(dir, 'package.json'), '{"name":"app","private":true}');
    mkdirSync(path.join(dir, 'src'));
    write(dir, files);
    git('add', '-A');
    git('commit', '-q', '-m', 'base');
    git('switch', '-q', '-c', 'change');
    return { dir, git };
  }
  function write(dir, files) {
    for (const [name, content] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      writeFileSync(path.join(dir, name), content);
    }
  }
  const check = (dir, ...args) => spawnSync(process.execPath, [CHECK, ...args], { cwd: dir, encoding: 'utf8' });
  const found = (r) => JSON.parse(r.stdout).findings.map((f) => `${path.basename(f.file)}:${f.line} ${f.rule}`);

  test('a change that adds a finding next to old ones: only the new one, the rest counted; exit 1', () => {
    const { dir, git } = repo({
      'src/old.js': "import { exec } from 'node:child_process';\nexport const a = (cmd) => exec(cmd);\nexport const b = 1;\n",
      'src/app.js': 'export const x = eval(input);\n',
    });
    try {
      write(dir, { 'src/old.js': "import { exec } from 'node:child_process';\nexport const a = (cmd) => exec(cmd);\nexport const b = eval(code);\n" });
      git('commit', '-q', '-am', 'change');
      write(dir, { 'src/untracked.js': 'new Function(body);\n' });
      const r = check(dir, '--json', '--since', 'main');
      assert.equal(r.status, 1, r.stderr);
      assert.deepEqual(found(r), ['old.js:3 eval', 'untracked.js:1 function-constructor']);
      assert.equal(JSON.parse(r.stdout).since.unchanged, 2);
      const text = check(dir, '--since', 'main');
      assert.match(text.stderr, /2 finding\(s\) in this change \(2 finding\(s\) in code this change did not touch, not reported\)/);
      // without --since: every finding
      assert.equal(JSON.parse(check(dir, '--json').stdout).findings.length, 4);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a finding whose own line did not change: an argument, the import, a removed ignore comment', () => {
    const { dir } = repo({
      'src/arg.js': "import { exec } from 'node:child_process';\nexec(\n  'ls',\n);\n",
      'src/via.js': "import { execFile as run } from 'node:child_process';\nrun(cmd);\n",
      'src/ignored.js': '// lootless-ignore eval: reviewed\neval(code);\nexport {};\n',
      'src/same.js': "import { exec } from 'node:child_process';\nexec(cmd);\n",
    });
    try {
      write(dir, {
        'src/arg.js': "import { exec } from 'node:child_process';\nexec(\n  cmd,\n);\n",
        'src/via.js': "import { exec as run } from 'node:child_process';\nrun(cmd);\n",
        'src/ignored.js': 'eval(code);\nexport {};\n',
        'src/same.js': "import { exec } from 'node:child_process';\nexec(cmd);\nexport const unrelated = 1;\n",
      });
      const r = check(dir, '--json', '--since', 'main');
      assert.deepEqual(found(r).sort(), ['arg.js:2 shell-injection', 'ignored.js:1 eval', 'via.js:2 shell-injection']);
      assert.equal(JSON.parse(r.stdout).since.unchanged, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a moved file is new code (where it came from may never have been scanned); a name with a space and a non-ASCII letter is matched', () => {
    const { dir, git } = repo({ 'docs/moved.js': 'eval(a);\n'.repeat(2), 'src/my file ü.js': 'eval(a);\nexport {};\n' });
    try {
      mkdirSync(path.join(dir, 'src'), { recursive: true });
      renameSync(path.join(dir, 'docs/moved.js'), path.join(dir, 'src/renamed.js'));
      write(dir, { 'src/my file ü.js': 'eval(a);\nexport {};\nnew Function(b);\n' });
      git('add', '-A');
      const r = check(dir, '--json', '--since', 'main', 'src');
      assert.deepEqual(found(r).sort(), ['my file ü.js:3 function-constructor', 'renamed.js:1 eval', 'renamed.js:2 eval']);
      assert.equal(JSON.parse(r.stdout).since.unchanged, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('against the merge base: what the base branch did since is not the change (policy and findings)', () => {
    const { dir, git } = repo({
      'lootless.policy.json': JSON.stringify({ version: 1, allow: {} }),
      'src/app.js': 'export const x = 1;\n',
    });
    try {
      // the base branch moves on: a folder opened, a finding added
      git('switch', '-q', 'main');
      write(dir, { 'lootless.policy.json': JSON.stringify({ version: 1, allow: { write: [{ path: './data', reason: 'uploads' }] } }), 'src/app.js': 'export const x = eval(y);\n' });
      git('commit', '-q', '-am', 'main moves on');
      git('switch', '-q', 'change');
      write(dir, { 'src/other.js': 'export const y = 2;\n' });
      git('add', '-A');
      git('commit', '-q', '-m', 'change');
      const r = check(dir, '--json', '--since', 'main');
      assert.equal(r.status, 0, r.stdout + r.stderr);
      const since = JSON.parse(r.stdout).since;
      assert.deepEqual([since.policy.widened, since.policy.narrowed], [[], []]);
      assert.equal(since.base, git('merge-base', 'main', 'HEAD').trim());
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('no common history with the ref: exit 2, said why', () => {
    const { dir, git } = repo({ 'src/app.js': 'export {};\n' });
    try {
      git('switch', '-q', '--orphan', 'unrelated');
      git('commit', '-q', '--allow-empty', '-m', 'unrelated');
      git('switch', '-q', 'change');
      const r = check(dir, '--since', 'unrelated');
      assert.equal(r.status, 2);
      assert.match(r.stderr, /--since unrelated: no common history with HEAD/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // release-candidate audit (AUDITS #26): ways a pull request hid code or widening from --since
  test('a file git would call binary (a NUL, or *.js -diff in .gitattributes) still shows its lines', () => {
    const { dir, git } = repo({ 'src/old.js': 'export const a = 1;\n' });
    try {
      write(dir, { 'src/new.js': '// \u0000\nexport const b = eval(x);\n', '.gitattributes': '*.js -diff\n', 'src/old.js': 'export const a = eval(y);\n' });
      git('add', '-A');
      git('commit', '-q', '-m', 'change');
      const r = check(dir, '--json', '--since', 'main', 'src');
      assert.deepEqual(found(r).sort(), ['new.js:2 eval', 'old.js:1 eval']);
      assert.equal(r.status, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('an added line that reads "++ i;" does not hide the hunks after it', () => {
    const { dir, git } = repo({ 'src/a.js': 'let i = 0;\nexport const x = 1;\n' });
    try {
      write(dir, { 'src/a.js': 'let i = 0;\n++ i;\nexport const x = 1;\nexport const b = eval(input);\n' });
      git('commit', '-q', '-am', 'change');
      assert.deepEqual(found(check(dir, '--json', '--since', 'main', 'src')), ['a.js:4 eval']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('changed files the walk would skip are scanned: a dot-folder, an "out" folder, a file over 2MB', () => {
    const { dir, git } = repo({ 'src/a.js': 'export {};\n' });
    try {
      write(dir, { 'src/.util/x.js': 'eval(a);\n', 'src/out/y.js': 'new Function(b);\n', 'src/big.js': `${'// pad\n'.repeat(300_000)}eval(c);\n` });
      git('add', '-A');
      git('commit', '-q', '-m', 'change');
      assert.deepEqual(found(check(dir, '--json', '--since', 'main', 'src')).sort(), ['big.js:300001 eval', 'x.js:1 eval', 'y.js:1 function-constructor']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a root that is a link is not scanned silently: exit 2; markdown shows warnings', () => {
    const { dir } = repo({ 'lib/a.js': 'eval(a);\n' });
    try {
      rmSync(path.join(dir, 'src'), { recursive: true, force: true });
      symlinkSync(path.join(dir, 'lib'), path.join(dir, 'src'), 'junction');
      const r = check(dir, '--since', 'main', '--markdown', 'src', 'package.json');
      assert.equal(r.status, 2);
      assert.match(r.stdout, /could not read `src: a symbolic link, not scanned/);
      assert.match(r.stdout, /- warning: `package\.json: /);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('removing the policy file is a widening', () => {
    const { dir, git } = repo({ 'package-lock.json': '{}', 'lootless.policy.json': '{"version":1}' });
    try {
      git('rm', '-q', 'lootless.policy.json');
      git('commit', '-q', '-m', 'change');
      const r = check(dir, '--json', '--since', 'main', '--fail-on-widening', 'src');
      assert.equal(r.status, 1);
      assert.match(JSON.parse(r.stdout).since.policy.widened[0].says, /the policy file is removed/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a write path that the change turns into a link is a widening (the text of the policy is unchanged)', { skip: process.platform === 'win32' && 'git on Windows stores links as files by default' }, () => {
    const { dir, git } = repo({ 'package-lock.json': '{}', 'data/.keep': '', 'src/routes.js': 'export {};\n', 'lootless.policy.json': JSON.stringify({ version: 1, allow: { write: [{ path: './data', reason: 'uploads' }] } }) });
    try {
      git('rm', '-q', '-r', 'data');
      symlinkSync('src', path.join(dir, 'data'));
      git('add', '-A');
      git('commit', '-q', '-m', 'change');
      const r = check(dir, '--json', '--since', 'main', '--fail-on-widening', 'src');
      assert.equal(r.status, 1, r.stdout + r.stderr);
      assert.match(JSON.parse(r.stdout).since.policy.widened[0].says, /\.\/data goes through a symbolic link this change added or changed \(data\)/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('every root\'s project is compared, not only the first', () => {
    const { dir, git } = repo({
      'apps/a/package.json': '{}', 'apps/a/package-lock.json': '{}', 'apps/a/src/x.js': 'export {};\n', 'apps/a/lootless.policy.json': '{"version":1}',
      'apps/b/package.json': '{}', 'apps/b/package-lock.json': '{}', 'apps/b/src/y.js': 'export {};\n', 'apps/b/lootless.policy.json': '{"version":1}',
    });
    try {
      write(dir, { 'apps/b/lootless.policy.json': JSON.stringify({ version: 1, allow: { childProcess: { reason: 'image tool' } } }) });
      git('commit', '-q', '-am', 'change');
      const r = check(dir, '--json', '--since', 'main', '--fail-on-widening', 'apps/a/src', 'apps/b/src');
      assert.equal(r.status, 1);
      assert.deepEqual(JSON.parse(r.stdout).since.policy.widened.map((w) => w.section), ['apps/b: allow.childProcess']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('(0, eval)(x): a change to the argument counts', () => {
    const [f] = checkSource('(0, eval)(\n  x,\n);\n');
    assert.deepEqual(f.span, [1, 3]);
  });
});
