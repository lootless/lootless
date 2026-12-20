'use strict';
// The steps of docs/ADOPTING.md, run against this app: each one does what the guide says it does.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const LOOTLESS = path.dirname(path.dirname(require.resolve('lootless')));
const START = path.join(LOOTLESS, 'bin', 'lootless-start.js');
const CHECK = path.join(LOOTLESS, 'bin', 'lootless-check.js');
const POLICY = path.join(ROOT, 'lootless.policy.json');
const LOCK = path.join(ROOT, 'lootless.codegen.lock');
const NOTES = path.join(ROOT, 'data', 'notes.json');

function run(args, { env = {} } = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, args, { cwd: ROOT, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (code) => {
      const last = out.trim().split('\n').pop();
      let json = null;
      try { json = JSON.parse(last); } catch {}
      resolve({ code, out, err, json });
    });
  });
}
const drive = (flags = [], opts) => run([START, ...flags, path.join('test', 'drive.js'), ...(opts?.args ?? [])], opts);
const clean = () => {
  fs.rmSync(LOCK, { force: true });
  fs.rmSync(NOTES, { force: true });
};

test('step 1: Shield in front of the unchanged app', async () => {
  const { createShield } = require('lootless/shield');
  const app = spawn(process.execPath, ['app.js'], { cwd: ROOT, env: { ...process.env, PORT: '0' }, stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    const port = await new Promise((resolve, reject) => {
      app.stdout.on('data', (c) => { const m = /127\.0\.0\.1:(\d+)/.exec(String(c)); if (m) resolve(Number(m[1])); });
      app.on('exit', (code) => reject(new Error(`app exited ${code}`)));
    });
    // development: any localhost port is an allowed Host (shield.json names the real one)
    const shield = await createShield({ upstream: `http://127.0.0.1:${port}`, env: 'development' }).listen(0);
    try {
      const base = `http://127.0.0.1:${shield.address().port}`;
      const page = await fetch(`${base}/`);
      assert.equal(page.status, 200);
      assert.equal(page.headers.get('x-content-type-options'), 'nosniff');
      assert.equal((await fetch(`${base}/views/..%2f..%2fpackage.json`)).status, 400, 'path manipulation is rejected');
      const polluted = await fetch(`${base}/notes`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"text":"x","__proto__":{"admin":true}}' });
      assert.equal(polluted.status, 400, 'prototype-pollution keys are rejected');
    } finally {
      await new Promise((r) => shield.close(r));
    }
  } finally {
    app.kill();
    clean();
  }
});

test('step 2: lootless-check finds nothing to review, and lockdown in report mode reports nothing', async () => {
  const check = await run([CHECK, 'app.js']);
  assert.equal(check.code, 0, check.out + check.err);
  const reported = await run([path.join('test', 'drive.js')]);
  try {
    assert.deepEqual(reported.json, { page: { status: 200, title: 'Notes' }, post: { status: 201 } }, reported.err);
    assert.doesNotMatch(reported.err, /\[lootless\]/);
  } finally {
    clean();
  }
});

test('step 3: under lootless-start without a policy, each refusal says what the app needs', async () => {
  const policy = fs.readFileSync(POLICY);
  fs.rmSync(POLICY);
  try {
    const r = await drive();
    assert.equal(r.json.page.status, 500);
    assert.match(r.err, /code generation from strings is refused: ejs called Function/);
    assert.match(r.err, /"allow": \{ "codeGeneration": \[\{ "package": "ejs", "reason": "\.\.\." \}\] \}/);
    assert.equal(r.json.post.status, 500);
    assert.match(r.err, /ERR_ACCESS_DENIED|Access to this API has been restricted/);
    assert.match(r.err, /permission: 'FileSystemWrite'/);
  } finally {
    fs.writeFileSync(POLICY, policy);
    clean();
  }
});

test('steps 4 and 5: record the lock, then enforce it; a template the app never rendered is refused', async () => {
  clean();
  try {
    const unrecorded = await drive();
    assert.equal(unrecorded.json.page.status, 500, 'with the policy and no lock, every source is refused');
    assert.match(unrecorded.err, /not in lootless\.codegen\.lock/);
    const recorded = await drive(['--codegen', 'record']);
    assert.deepEqual(recorded.json, { page: { status: 200, title: 'Notes' }, post: { status: 201 } }, recorded.err);
    assert.match(recorded.err, /--codegen record: \d+ new sources? in lootless\.codegen\.lock/);
    assert.ok(fs.existsSync(LOCK));
    const enforced = await drive([], { env: { NODE_ENV: 'production', SECRET: 'do-not-leak' }, args: ['--inject'] });
    assert.equal(enforced.json.page.status, 200, enforced.err);
    assert.equal(enforced.json.post.status, 201);
    assert.match(enforced.json.inject, /^\[lootless\] code generation: this source is not in lootless\.codegen\.lock/);
    assert.doesNotMatch(enforced.out, /do-not-leak/);
  } finally {
    clean();
  }
});
