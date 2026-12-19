// lootless-build's command line; rendering with each engine is tested in test/compat (build.test.js), which has them
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const BUILD = fileURLToPath(new URL('../bin/lootless-build.js', import.meta.url));
const build = (...args) => spawnSync(process.execPath, [BUILD, ...args], { encoding: 'utf8' });

test('[build] refuses what it cannot build, before loading an engine', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'lootless-build-'));
  try {
    const views = path.join(dir, 'views');
    mkdirSync(views);
    let r = build(views);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /no templates in/);
    writeFileSync(path.join(views, 'a.ejs'), '<%= 1 %>');
    r = build(views, '--engine', 'jade');
    assert.equal(r.status, 2);
    assert.match(r.stderr, /unknown engine jade/);
    r = build(views, '--out', path.join(dir, 'out.mjs'));
    assert.equal(r.status, 2);
    assert.match(r.stderr, /--out: a \.cjs file/);
    r = build(path.join(views, 'a.ejs'));
    assert.equal(r.status, 2);
    assert.match(r.stderr, /is not a folder/);
    writeFileSync(path.join(dir, 'opts.json'), '[1]');
    r = build(views, '--options', path.join(dir, 'opts.json'));
    assert.equal(r.status, 2);
    assert.match(r.stderr, /a JSON object of compiler options/);
    // the engine is the app's: without it installed, the error says so
    r = build(views);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /Cannot find (module|package) 'ejs'/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
