// The command line tools and the deployment files.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkSource } from '../src/check.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const CHECK = path.join(root, 'bin/lootless-check.js');
const rulesIn = (src) => checkSource(src).map((f) => f.rule);

function inTemp(fn) {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-audit-')));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
function write(dir, files) {
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), content);
  }
}
function repo(dir, files) {
  const git = (...a) => execFileSync('git', ['-C', dir, '-c', 'user.name=test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  git('init', '-q', '-b', 'main');
  write(dir, { 'package.json': '{"name":"app","private":true}', ...files });
  git('add', '-A');
  git('commit', '-q', '-m', 'base');
  git('switch', '-q', '-c', 'change');
  return git;
}
const check = (dir, args, env = {}) => spawnSync(process.execPath, [CHECK, ...args], { cwd: dir, encoding: 'utf8', env: { ...process.env, ...env } });

describe('[audit] lootless-check reads code as the engine does', () => {
  test('every line end ends a comment', () => {
    for (const end of ['\n', '\r', '\r\n', '\u2028', '\u2029']) assert.deepEqual(rulesIn(`// note${end}eval(x)`), ['eval'], JSON.stringify(end));
  });

  test('escapes in names and strings', () => {
    assert.deepEqual(rulesIn('\\u0065val(x)'), ['eval']);
    assert.deepEqual(rulesIn('ev\\u{61}l(x)'), ['eval']);
    assert.deepEqual(rulesIn("import { exec as r } from 'node:child\\x5fprocess';\nr(cmd)"), ['shell-injection']);
  });

  test('a "/" that divides does not hide the code after it, and one that starts a regex does not show code in it', () => {
    assert.deepEqual(rulesIn('const a = i++ / 2; eval(x); 1 / 2'), ['eval']);
    assert.deepEqual(rulesIn('const a = {} / 2; eval(x); 1 / 2'), ['eval']);
    assert.deepEqual(rulesIn('if (a) /"/.test(b); eval(x); "'), ['eval']);
    assert.deepEqual(rulesIn('const f = `${a}` / 2; eval(x); 1 / 2'), ['eval']);
    assert.deepEqual(rulesIn('return /eval(x)/.test(y)'), []);
  });

  test('where a "/" can be read in two ways, both are followed as far as they differ', () => {
    const hidden = "/ '/ /*';\neval(x);\n/* */";
    for (const before of ['const a = {} ', 'let of = 4; of ', 'var await = 4; await ', 'class A { #if() {} t() { return this.#if(1) ', 'const a = n! ', 'let i = 1; i++ ']) assert.deepEqual(rulesIn(before + hidden), ['eval'], before);
    for (const before of ['0 < ', 'debugger\n', 'let y\n', "import 'y'\n", '{}\n', 'export default ']) assert.deepEqual(rulesIn(`${before}/[/*]/.test(a);\neval(x);\n/* */`), ['eval'], before);
    // one of each, so that no single choice reads the whole file
    assert.deepEqual(rulesIn(`{}\n/[/*]/.test(a);\nconst b = {} ${hidden}`), ['eval']);
    assert.deepEqual(rulesIn("const a = <p>x</p>;\nconst b = <i>it</i>;\nrun('eval(x)')"), []);
  });

  test('comments of old scripts, and the first line', () => {
    for (const start of ['<!-- /*', '\n--> /*', '#!/usr/bin/env node /*']) assert.deepEqual(rulesIn(`${start}\neval(x);\n/* */`), ['eval'], start);
    assert.deepEqual(rulesIn('a <!--b; eval(x)'), ['eval']);
  });

  test('a call is one, however it is written', () => {
    for (const src of ['eval(x)\n{}', 'var get; get\neval(x)', "globalThis?.['eval'](x)", 'globalThis[`eval`](x)', '(globalThis).eval(x)', "(globalThis)['eval']?.(x)"]) assert.deepEqual(rulesIn(src), ['eval'], src);
    assert.deepEqual(rulesIn("import * as c from 'node:child_process';\nc[`exec`](cmd)"), ['shell-injection']);
    assert.deepEqual(rulesIn('class A { eval(x) { return x } get eval() { return 1 } }'), []);
  });

  test('a file that cannot be followed is a finding, not a pass', () => {
    assert.ok(rulesIn("x = {} / '/ (;\n".repeat(40)).includes('unreadable'));
  });

  test('no input makes it slow', () => {
    for (const piece of ["\\'", '// lootless-ignore eval: x\r', '/[', '}/a/ ', '<!--', '{/**/', "}/'/ ("]) {
      const src = piece.repeat(300_000 / piece.length);
      const from = performance.now();
      checkSource(src);
      assert.ok(performance.now() - from < 3000, `${JSON.stringify(piece)}: ${Math.round(performance.now() - from)}ms`);
    }
  });

  test('an ignore comment needs a reason', () => {
    assert.deepEqual(rulesIn('// lootless-ignore eval\neval(x)'), ['eval']);
    assert.deepEqual(rulesIn('// lootless-ignore eval:\neval(x)'), ['eval']);
    assert.deepEqual(rulesIn('// lootless-ignore eval: reviewed\neval(x)'), []);
  });

  test('linear in the size of the file', () => {
    const time = (src) => {
      const t = performance.now();
      checkSource(src);
      return performance.now() - t;
    };
    checkSource('import a '.repeat(2000));
    for (const [name, piece] of [['imports', 'import a '], ['calls', 'a.query('], ['spawns', 'spawn('], ['templates', '`${'], ['blocks', '}/a ']]) {
      const ms = time(piece.repeat(1_000_000 / piece.length));
      assert.ok(ms < 5000, `${name}: ${Math.round(ms)} ms for 1 MB`);
    }
  });
});

describe('[audit] lootless-check --since', () => {
  test('git is not taken from the repository or the current folder', () => {
    inTemp((dir) => {
      repo(dir, { 'src/a.js': 'export {};\n' });
      const windows = process.platform === 'win32';
      const name = windows ? 'git.exe' : 'git';
      // a planted git: Node itself under that name on Windows (it fails on git's arguments), a script elsewhere
      for (const where of ['', 'tools']) {
        mkdirSync(path.join(dir, where), { recursive: true });
        if (windows) copyFileSync(process.execPath, path.join(dir, where, name));
        else writeFileSync(path.join(dir, where, name), '#!/bin/sh\ntouch "$0.ran"\nexit 1\n', { mode: 0o755 });
      }
      const PATH = ['', '.', 'tools', path.join(dir, 'tools'), process.env.PATH ?? process.env.Path].join(path.delimiter);
      const env = { ...process.env };
      for (const k of Object.keys(env)) if (k.toUpperCase() === 'PATH') delete env[k];
      const r = spawnSync(process.execPath, [CHECK, '--since', 'main', 'src'], { cwd: dir, encoding: 'utf8', env: { ...env, PATH } });
      assert.equal(r.status, 0, r.stdout + r.stderr);
      for (const where of ['', 'tools']) assert.equal(existsSync(path.join(dir, where, `${name}.ran`)), false);
    });
  });

  test('code brought to life by lines far from it', () => {
    inTemp((dir) => {
      const dead = `/*\n${'x;\n'.repeat(5)}eval(input);\n${'x;\n'.repeat(5)}*/\nexport {};\n`;
      repo(dir, { 'src/a.js': dead, 'src/b.js': 'eval(old);\n' });
      write(dir, { 'src/a.js': dead.replace('/*\n', '').replace('*/\n', ''), 'src/b.js': 'eval(old);\n\nexport {};\n' });
      const r = check(dir, ['--json', '--since', 'main']);
      const out = JSON.parse(r.stdout);
      assert.equal(r.status, 1);
      assert.deepEqual(out.findings.map((f) => `${path.basename(f.file)} ${f.rule}`), ['a.js eval']);
      assert.equal(out.since.unchanged, 1);
    });
  });

  test('a new ignore comment is shown to the reviewer', () => {
    inTemp((dir) => {
      repo(dir, { 'src/a.js': '// lootless-ignore eval: known\neval(old);\n' });
      write(dir, { 'src/b.js': '// lootless-ignore eval: trust me\neval(input);\n' });
      const r = check(dir, ['--since', 'main', '--fail-on-widening']);
      assert.equal(r.status, 1, r.stdout + r.stderr);
      assert.match(r.stdout + r.stderr, /src\/b\.js:2 is not reported for eval.*trust me/);
      assert.doesNotMatch(r.stdout + r.stderr, /src\/a\.js/);
    });
  });

  test('a folder of the pull request made to look like a repository: its config is not used', () =>
    inTemp((dir) => {
      const git = repo(dir, { 'app/package.json': '{"name":"x","private":true}', 'app/package-lock.json': '{}', 'app/a.js': 'export {};\n' });
      const head = git('rev-parse', 'HEAD').trim();
      const ran = path.join(dir, 'ran.txt');
      write(dir, {
        'app/HEAD': 'ref: refs/heads/main\n',
        'app/config': `[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\tfsmonitor = "echo x > '${ran.replaceAll('\\', '/')}'; false"\n`,
        'app/packed-refs': `${head} refs/heads/main\n`,
        'app/objects/info/alternates': '../../.git/objects\n',
        'app/refs/heads/.keep': '',
      });
      const r = check(dir, ['--since', 'main', 'app']);
      assert.equal(existsSync(ran), false);
      assert.equal(r.status, 2, r.stdout + r.stderr);
      assert.match(r.stdout + r.stderr, /made to look like a git repository/);
    }));

  test('a finding brought to life is new, though the change takes the same line away elsewhere', () =>
    inTemp((dir) => {
      repo(dir, { 'a.js': 'export function admin(x) {\n  eval(x);\n}\nexport function open(x) {\n  /*\n  const y = 1;\n  eval(x);\n  */\n}\n' });
      write(dir, { 'a.js': 'export function admin(x) {\n}\nexport function open(x) {\n\n  const y = 1;\n  eval(x);\n\n}\n' });
      const r = check(dir, ['--since', 'main', '.']);
      assert.equal(r.status, 1, r.stdout + r.stderr);
      assert.match(r.stdout, /a\.js:6:3 +eval/);
    }));

  test('a new symbolic link to code that was not scanned: exit 2', (t) => {
    inTemp((dir) => {
      repo(dir, { 'src/a.js': 'export {};\n', 'hidden/payload.txt': 'eval(input);\n' });
      try {
        symlinkSync('../hidden/payload.txt', path.join(dir, 'src/link.js'));
      } catch {
        return t.skip('no right to make symbolic links');
      }
      execFileSync('git', ['-C', dir, '-c', 'core.symlinks=true', 'add', '-A']);
      const r = check(dir, ['--since', 'main', 'src']);
      assert.equal(r.status, 2, r.stdout + r.stderr);
      assert.match(r.stderr, /src\/link\.js: a symbolic link/);
    });
  });

  test('control and direction characters are shown, not obeyed', () => {
    inTemp((dir) => {
      const policy = (allow) => JSON.stringify({ version: 1, allow });
      repo(dir, { 'lootless.policy.json': policy({}) });
      write(dir, { 'lootless.policy.json': policy({ write: [{ path: './data', reason: 'uploads\u001b[2K\u001b[1A\u202e\u200b' }] }) });
      for (const args of [['--since', 'main'], ['--markdown', '--since', 'main']]) {
        const r = check(dir, args);
        assert.match(r.stdout, /data/);
        assert.doesNotMatch(r.stdout + r.stderr, /[\u001b\u202e\u200b]/);
        assert.match(r.stdout, /\\u\{1b\}/);
      }
    });
  });
});

test('[audit] lootless-build does not run an engine from inside the views folder', () => {
  inTemp((dir) => {
    write(dir, {
      'package.json': '{"name":"app","private":true}',
      'views/a.ejs': '<%= 1 %>',
      'views/node_modules/ejs/package.json': '{"name":"ejs","main":"index.js"}',
      'views/node_modules/ejs/index.js': 'require("fs").writeFileSync(__dirname + "/ran", "")',
    });
    const r = spawnSync(process.execPath, [path.join(root, 'bin/lootless-build.js'), 'views'], { cwd: dir, encoding: 'utf8' });
    assert.equal(r.status, 2, r.stdout + r.stderr);
    assert.equal(existsSync(path.join(dir, 'views/node_modules/ejs/ran')), false);
  });
});

test('[audit] the image: secrets in subfolders stay out, and no package code runs while the registry token is there', () => {
  const ignore = readFileSync(path.join(root, 'deploy/docker/Dockerfile.dockerignore'), 'utf8').split('\n');
  for (const p of ['.env', '.env.*', '*.env', '.npmrc', '*.pem', '*.key', 'node_modules', '.git']) assert.ok(ignore.includes(`**/${p}`), p);
  const steps = readFileSync(path.join(root, 'deploy/docker/Dockerfile'), 'utf8').replace(/\\\n/g, ' ').split('\n');
  const withToken = steps.filter((l) => l.startsWith('RUN --mount=type=secret'));
  assert.equal(withToken.length, 1);
  assert.match(withToken[0], /npm ci [^;]*--ignore-scripts/);
});
