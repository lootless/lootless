// lootless-check --since <ref>: what a change to lootless.policy.json and lootless.codegen.lock allows that was not
// allowed at the ref, for the reviewer of a pull request (src/policy-diff.js).
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { policyChanges, lockChanges, describeChanges } from '../src/policy-diff.js';

const CHECK = fileURLToPath(new URL('../bin/lootless-check.js', import.meta.url));
const H = (c) => c.repeat(64);

describe('[policy-diff] what widened, narrowed, and changed', () => {
  test('lists, switches, check.ignore, and reasons', () => {
    const before = { version: 1, allow: { write: [{ path: './data', reason: 'uploads' }], addons: [{ package: 'bcrypt', reason: 'hashing' }], worker: { reason: 'reports' } } };
    const after = {
      version: 1,
      allow: {
        write: [{ path: './data', reason: 'uploads and the db' }, { path: './tmp', reason: 'scratch' }],
        read: [{ path: '/etc/ca.pem', reason: 'CA' }],
        codeGeneration: [{ package: 'ejs', reason: 'views' }],
        childProcess: { reason: 'convert' },
        codeGenerationEverywhere: { reason: 'lodash' },
        proto: { reason: 'old lib' },
      },
      check: { ignore: [{ rule: 'eval', path: 'src/legacy/**', reason: 'reviewed' }] },
    };
    const c = policyChanges(before, after);
    assert.deepEqual(c.widened.map((w) => w.says), [
      'may write to ./tmp',
      'may read /etc/ca.pem (outside the project)',
      'ejs may turn recorded strings into code',
      'lootless-check no longer reports eval in src/legacy/**',
      "every package may turn any string into code (V8's refusal is off for the whole process)",
      'the app may start processes',
      '__proto__ is no longer refused',
    ]);
    assert.deepEqual(c.narrowed.map((n) => n.says), ['bcrypt may load a native addon', 'the app may start worker threads']);
    assert.deepEqual(c.changed, [{ section: 'allow.write', says: 'may write to ./data', reason: 'uploads and the db', was: 'uploads' }]);
  });

  test('no policy before (the file is new) is everything widened; no policy after is everything narrowed', () => {
    const p = { version: 1, allow: { write: [{ path: './data', reason: 'r' }], worker: { reason: 'w' } } };
    assert.equal(policyChanges(null, p).widened.length, 2);
    assert.equal(policyChanges(p, null).narrowed.length, 2);
    assert.deepEqual(policyChanges(p, structuredClone(p)), { widened: [], narrowed: [], changed: [] });
  });

  test('allow.vm is a widening of its own: the package compiles any string with vm, recorded or not', () => {
    const c = policyChanges({ version: 1 }, { version: 1, allow: { vm: [{ package: 'jsdom', reason: 'runs a page\'s scripts' }] } });
    assert.deepEqual(c.widened, [{ section: 'allow.vm', says: 'jsdom may compile any string with vm, recorded or not', reason: 'runs a page\'s scripts' }]);
  });

  test('a section this version does not know is shown as widened, to be reviewed by hand', () => {
    const c = policyChanges({ allow: {} }, { allow: { network: { allow: ['api.example.com'] } } });
    assert.equal(c.widened.length, 1);
    assert.match(c.widened[0].says, /^allow\.network changed \(not a section this version of lootless-check reads\)/);
  });

  test('allow.egress the other way round: a new list narrows, a removed list widens, a new destination widens', () => {
    const list = (...to) => ({ version: 1, allow: { egress: to.map((t) => ({ to: t, reason: `for ${t}` })) } });
    const says = (c) => Object.fromEntries(Object.entries(c).map(([k, v]) => [k, v.map((x) => x.says)]));
    assert.deepEqual(says(policyChanges({ version: 1 }, list('api.stripe.com'))), { widened: [], narrowed: ['the app may connect only to the destinations in allow.egress (it could connect anywhere but cloud metadata)'], changed: [] });
    assert.deepEqual(says(policyChanges(list(), { version: 1 })).widened, ['the app may connect anywhere but cloud metadata (allow.egress removed, which listed the only destinations)']);
    assert.deepEqual(says(policyChanges(list('api.stripe.com'), list('api.stripe.com', '10.0.0.0/8:5432'))), { widened: ['may connect to 10.0.0.0/8:5432'], narrowed: [], changed: [] });
    assert.deepEqual(says(policyChanges(list('a.test', 'b.test'), list('b.test'))).narrowed, ['may connect to a.test']);
    const metadata = policyChanges({ version: 1 }, { version: 1, allow: { egressMetadata: { reason: 'instance role' } } });
    assert.deepEqual([metadata.widened[0].section, metadata.widened[0].reason], ['allow.egressMetadata', 'instance role']);
  });

  test('malformed entries do not throw: they are compared as written', () => {
    const c = policyChanges({ allow: { write: 'x' } }, { allow: { write: [null, 1, { reason: 'no path' }] } });
    assert.equal(c.widened.length, 3);
  });

  test('the lock: new and removed sources, by package', () => {
    const before = new Map([[H('a'), 'ejs'], [H('b'), 'ejs']]);
    const after = new Map([[H('a'), 'ejs'], [H('c'), 'ejs'], [H('d'), 'pug'], [H('e'), 'pug']]);
    assert.deepEqual(lockChanges(before, after), { added: [{ package: 'ejs', sources: 1 }, { package: 'pug', sources: 2 }], removed: [{ package: 'ejs', sources: 1 }] });
    assert.deepEqual(lockChanges(null, null), { added: [], removed: [] });
  });

  test('markdown: what comes from the files is a code span, so it renders no link, image, or HTML', () => {
    const c = { policy: policyChanges(null, { allow: { write: [{ path: './tmp', reason: 'see `x` [here](https://evil.example) <img src=x onerror=alert(1)>\n# heading' }] } }), lock: lockChanges(null, new Map([[H('a'), '<b>pkg</b>']])) };
    const md = describeChanges(c, { markdown: true, ref: 'origin/main' });
    const items = md.split('\n').filter((l) => l.startsWith('- '));
    assert.deepEqual(items, [
      "- `may write to ./tmp (reason: see 'x' [here](https://evil.example) <img src=x onerror=alert(1)> # heading)  [allow.write]`",
      '- `<b>pkg</b>: 1 new source`',
    ]);
    for (const line of items) assert.match(line, /^- `[^`]*`$/);
  });
});

describe('[policy-diff] lootless-check --since', () => {
  function repo(files) {
    const dir = mkdtempSync(path.join(tmpdir(), 'lootless-since-'));
    const git = (...a) => execFileSync('git', ['-C', dir, '-c', 'user.name=test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false', ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    git('init', '-q');
    writeFileSync(path.join(dir, 'package.json'), '{"name":"app","private":true}');
    writeFileSync(path.join(dir, 'package-lock.json'), '{}');
    mkdirSync(path.join(dir, 'data'));
    mkdirSync(path.join(dir, 'src'));
    writeFileSync(path.join(dir, 'src', 'app.js'), 'export const x = 1;\n');
    for (const [name, content] of Object.entries(files)) writeFileSync(path.join(dir, name), typeof content === 'string' ? content : JSON.stringify(content));
    git('add', '-A');
    git('commit', '-q', '-m', 'base');
    return { dir, git };
  }
  const check = (dir, ...args) => spawnSync(process.execPath, [CHECK, ...args], { cwd: dir, encoding: 'utf8' });
  const lock = (sources) => JSON.stringify({ version: 2, sources });

  test('a pull request that opens a folder and adds recorded code: listed, exit 0; with --fail-on-widening, exit 1', () => {
    const { dir } = repo({ 'lootless.policy.json': { version: 1, allow: { codeGeneration: [{ package: 'ejs', reason: 'views' }] } }, 'lootless.codegen.lock': lock({ [H('a')]: 'ejs' }) });
    try {
      writeFileSync(path.join(dir, 'lootless.policy.json'), JSON.stringify({ version: 1, allow: { write: [{ path: './data', reason: 'uploads' }], codeGeneration: [{ package: 'ejs', reason: 'views' }] } }));
      writeFileSync(path.join(dir, 'lootless.codegen.lock'), lock({ [H('a')]: 'ejs', [H('b')]: 'ejs' }));
      const r = check(dir, '--since', 'HEAD', 'src');
      assert.equal(r.status, 0, r.stderr);
      assert.match(r.stdout, /policy and lock since HEAD \(merge base [0-9a-f]{12}\):\nWidened: review these\n {2}may write to \.\/data \(reason: uploads\) {2}\[allow\.write\]\nNew recorded code \(lootless\.codegen\.lock\): review like code\n {2}ejs: 1 new source/);
      assert.equal(check(dir, '--since', 'HEAD', '--fail-on-widening', 'src').status, 1);
      const j = JSON.parse(check(dir, '--since', 'HEAD', '--json', 'src').stdout);
      assert.equal(j.since.ref, 'HEAD');
      // the new hash has no source file (the fixture wrote the lock by hand): said, not hidden
      assert.deepEqual(j.since.lock.added, [{ package: 'ejs', sources: 1, files: [], unreadable: [{ hash: H('b'), state: 'missing' }] }]);
      assert.match(check(dir, '--since', 'HEAD', 'src').stdout, /1 source with no readable text/);
      const md = check(dir, '--since', 'HEAD', '--markdown', 'src').stdout;
      assert.match(md, /^### Lootless policy since HEAD \(merge base [0-9a-f]{12}\)\n\n\*\*Widened: review these\*\*\n- `may write to \.\/data/);
      assert.match(md, /### lootless-check: findings this change brings in\n\nNo findings\./);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('nothing changed, a policy new in the change, and narrowing only: exit 0 with --fail-on-widening unless it widened', () => {
    const { dir, git } = repo({});
    try {
      const same = check(dir, '--since', 'HEAD', '--fail-on-widening', 'src');
      assert.equal(same.status, 0, same.stderr);
      assert.match(same.stdout, /since HEAD \(merge base [0-9a-f]{12}\):\n {2}no change/);
      writeFileSync(path.join(dir, 'lootless.policy.json'), JSON.stringify({ version: 1, allow: { worker: { reason: 'reports' } } }));
      const added = check(dir, '--since', 'HEAD', 'src');
      assert.match(added.stdout, /the app may start worker threads \(reason: reports\)/);
      git('add', '-A');
      git('commit', '-q', '-m', 'policy');
      writeFileSync(path.join(dir, 'lootless.policy.json'), JSON.stringify({ version: 1, allow: {} }));
      const narrowed = check(dir, '--since', 'HEAD', '--fail-on-widening', 'src');
      assert.equal(narrowed.status, 0);
      assert.match(narrowed.stdout, /Narrowed\n {2}no longer: the app may start worker threads/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a ref that is not a commit, a ref that looks like an option, and a broken lock at the ref: exit 2, said why', () => {
    const { dir, git } = repo({ 'lootless.codegen.lock': '{ not json' });
    try {
      const missing = check(dir, '--since', 'no-such-branch', 'src');
      assert.equal(missing.status, 2);
      assert.match(missing.stderr, /--since no-such-branch: not a commit in the repository .*fetch-depth: 0/);
      const option = check(dir, '--since', '--output=/tmp/x', 'src');
      assert.equal(option.status, 2);
      assert.match(option.stderr, /--since needs a git ref/);
      git('rm', '-q', 'lootless.codegen.lock');
      const broken = check(dir, '--since', 'HEAD', 'src');
      assert.equal(broken.status, 2);
      assert.match(broken.stderr, /lootless\.codegen\.lock: not valid JSON/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
