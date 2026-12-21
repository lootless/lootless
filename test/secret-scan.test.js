// The check that refuses to start a sandbox whose readable folders hold secret-looking files (src/isolation/util.js).
// A scan cut short used to pass silently, and links were not followed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { assertNoSecretsReadable } from '../src/isolation/util.js';
import { createIsolation } from '../src/isolation/index.js';

const scratch = () => mkdtempSync(path.join(tmpdir(), 'lootless-scan-'));
/** A link to a directory: a junction on Windows, which needs no privilege. */
const linkDir = (target, at) => symlinkSync(target, at, process.platform === 'win32' ? 'junction' : 'dir');

test('a folder of handler code passes without a warning', () => {
  const dir = scratch();
  try {
    writeFileSync(path.join(dir, 'handlers.js'), '');
    writeFileSync(path.join(dir, '.env.example'), 'KEY=');
    const warnings = [];
    assert.deepEqual(assertNoSecretsReadable([dir], { warn: (l) => warnings.push(l) }), { incomplete: [] });
    assert.deepEqual(warnings, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a link to a folder with secrets is followed and refused', () => {
  const dir = scratch();
  const outside = scratch();
  try {
    mkdirSync(path.join(outside, 'aws'));
    writeFileSync(path.join(outside, 'aws', 'credentials'), '[default]');
    mkdirSync(path.join(dir, 'code'));
    linkDir(path.join(outside, 'aws'), path.join(dir, 'code', 'config'));
    assert.throws(() => assertNoSecretsReadable([dir], { warn: () => {} }), /secret-looking files:\n {2}.*config[\\/]credentials/);
    // a link whose target is a secret folder by name (~/.ssh) is refused as that folder
    mkdirSync(path.join(outside, '.ssh'));
    const dir2 = scratch();
    try {
      linkDir(path.join(outside, '.ssh'), path.join(dir2, 'keys'));
      assert.throws(() => assertNoSecretsReadable([dir2], { warn: () => {} }), /keys/);
    } finally {
      rmSync(dir2, { recursive: true, force: true });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

test('a link back to a parent ends the walk instead of looping', () => {
  const dir = scratch();
  try {
    mkdirSync(path.join(dir, 'a'));
    linkDir(dir, path.join(dir, 'a', 'up'));
    const warnings = [];
    assert.deepEqual(assertNoSecretsReadable([dir], { warn: (l) => warnings.push(l) }), { incomplete: [] });
    assert.deepEqual(warnings, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a scan cut short warns with where it stopped, instead of passing silently', () => {
  const dir = scratch();
  try {
    for (let i = 0; i < 30; i++) writeFileSync(path.join(dir, `f${i}.js`), '');
    let deep = dir;
    for (let i = 0; i < 4; i++) mkdirSync((deep = path.join(deep, `d${i}`)));
    writeFileSync(path.join(deep, '.env'), 'SECRET=1');
    const warnings = [];
    // too many entries: the .env deep down is never reached, and the warning says so
    const wide = assertNoSecretsReadable([dir], { maxEntries: 3, warn: (l) => warnings.push(l) });
    assert.ok(wide.incomplete.length >= 1);   // each folder whose walk stopped: the inner one, and the top one left with entries
    assert.match(wide.incomplete[0], /past 3 entries/);
    assert.match(warnings[0], /^\[lootless\] not every file the sandbox can read was checked for secrets; the scan stopped at:\n {2}(.*past 3 entries\)\n {2})+fix: /);
    // too deep
    warnings.length = 0;
    const tall = assertNoSecretsReadable([dir], { maxDepth: 2, warn: (l) => warnings.push(l) });
    assert.match(tall.incomplete[0], /d2 \(deeper than 2 levels\)$/);
    assert.equal(warnings.length, 1);
    // within the limits, the .env is found
    assert.throws(() => assertNoSecretsReadable([dir], { warn: () => {} }), /\.env/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a pool's warning goes to its log", async () => {
  const dir = scratch();
  try {
    writeFileSync(path.join(dir, 'handlers.wasm.js'), 'const handlers = { ok: () => 1 };');
    let deep = dir;
    for (let i = 0; i < 8; i++) mkdirSync((deep = path.join(deep, `d${i}`)));
    const lines = [];
    const iso = createIsolation({ env: 'test' });
    const pool = iso.wasm({ source: path.join(dir, 'handlers.wasm.js'), runners: 1, log: (l) => lines.push(l) });
    try {
      assert.ok(lines.some((l) => /^\[lootless\] not every file the sandbox can read was checked for secrets/.test(l) && /deeper than 6 levels/.test(l)), lines.join('\n'));
    } finally {
      await pool.close?.();
      await iso.close?.();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// independent audit of PR #52
test('node_modules: a link by that name is followed; a real one is checked one level down, not through its packages', () => {
  const dir = scratch();
  const outside = scratch();
  try {
    writeFileSync(path.join(outside, '.env'), 'SECRET=1');
    mkdirSync(path.join(dir, 'a'));
    linkDir(outside, path.join(dir, 'a', 'node_modules'));
    assert.throws(() => assertNoSecretsReadable([dir], { warn: () => {} }), /node_modules[\\/]\.env/);
    const real = scratch();
    try {
      mkdirSync(path.join(real, 'node_modules', 'pkg', 'test'), { recursive: true });
      writeFileSync(path.join(real, 'node_modules', 'pkg', 'test', 'fixture.pem'), '');
      assert.deepEqual(assertNoSecretsReadable([real], { warn: () => {} }), { incomplete: [] }, "a package's test key is not the app's");
      writeFileSync(path.join(real, 'node_modules', '.env'), 'SECRET=1');
      assert.throws(() => assertNoSecretsReadable([real], { warn: () => {} }), /node_modules[\\/]\.env/);
    } finally {
      rmSync(real, { recursive: true, force: true });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

test('a dangling link is judged by its name, and secret folders by name in any case', () => {
  const dir = scratch();
  try {
    const gone = path.join(dir, 'gone');
    mkdirSync(gone);
    linkDir(gone, path.join(dir, '.ssh'));
    rmSync(gone, { recursive: true });
    assert.throws(() => assertNoSecretsReadable([dir], { warn: () => {} }), /\.ssh/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  const upper = scratch();
  try {
    mkdirSync(path.join(upper, '.AWS'));
    assert.throws(() => assertNoSecretsReadable([upper], { warn: null }), /\.AWS/);
  } finally {
    rmSync(upper, { recursive: true, force: true });
  }
});
