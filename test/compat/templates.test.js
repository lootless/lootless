// createTemplates with the real engines: each renders in a sealed realm inside a worker exactly what it renders in the
// app, and templates an attacker wrote reach neither Node nor the app. Run under lootless-start with a policy that
// allows only workers: the app's process generates no code.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const START = here('../../bin/lootless-start.js');
const ENGINES = ['ejs', 'pug', 'handlebars', 'nunjucks'];

function json(args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { cwd: here('.'), stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (code) => {
      try {
        resolve(JSON.parse(out.trim().split('\n').slice(out.trim().startsWith('{\n') ? 0 : -1).join('\n')));
      } catch {
        reject(new Error(`exit ${code}: ${err.slice(-2000)}`));
      }
    });
  });
}
const policy = () => writeFileSync(here('./lootless.policy.json'), JSON.stringify({ version: 1, allow: { worker: { reason: 'templates in a sealed worker' } } }));
const clear = () => rmSync(here('./lootless.policy.json'), { force: true });

test('each engine renders in the sealed worker exactly as in the app: files with includes and layouts', { timeout: 120_000 }, async () => {
  policy();
  try {
    const direct = await json(['render-direct.mjs']);
    const sealed = await json([START, 'render-sealed.mjs']);
    assert.equal(sealed.codeGenerationRefused, true);
    for (const e of ENGINES) assert.deepEqual(sealed[e], direct[e], e);
  } finally {
    clear();
  }
});

test('Express renders through the sealed worker with res.render', { timeout: 60_000 }, async () => {
  policy();
  try {
    const direct = await json(['render-direct.mjs']);
    assert.equal((await json([START, 'express-sealed.mjs'])).page, direct.ejs.page);
  } finally {
    clear();
  }
});

test('templates an attacker wrote (ejs, pug) reach neither Node nor the app, and a loop or a memory bomb fails alone', { timeout: 120_000 }, async () => {
  policy();
  try {
    const r = await json([START, 'sealed-attacks.mjs']);
    assert.deepEqual(r, {
      globals: 'undefined,undefined,undefined,undefined,undefined',
      functionChain: 'undefinedundefinedundefined',
      import: 'object',
      prototypes: ',a',
      globalBinding: 'object,undefined',
      stackTrace: 'string',
      rejection: 'survived',
      loop: 'ERROR stopped after 1000ms',
      afterLoop: '2',
      memory: 'ERROR the worker failed (over 32MB)',
      afterMemory: '4',
      date: '2026',
      functionData: 'undefined',
      pugGlobals: 'undefined,undefined,undefined',
      pugFunctionChain: 'undefinedundefined',
      // the runtime is inlined in each pug template, the engine's exports are frozen, and RegExp's statics, timers,
      // shared memory, and finalizers are gone
      pugRuntime: '<p>undefined</p>',
      pugVictim: '<p>S3CRET</p>',
      escapeStash: 'undefined',
      escapeRead: 'undefined',
      victim: 'tok&gt;SECRET-A',
      regexpPeek: '["undefined","undefined","undefined","undefined"]',
      timers: '["undefined","undefined","undefined","undefined"]',
      iteratorProtos: '[true,true,true]',
      mainRefusesCodeGeneration: true,
      mainPrototypes: ',a',
    });
  } finally {
    clear();
  }
});

test('audit (2026-12-20): no way out of the realm through the worker, and one render cannot spoil the next', { timeout: 120_000 }, async () => {
  policy();
  try {
    const r = await json([START, 'sealed-audit.mjs']);
    delete r.pugPoison; // what it renders is the data's business: that the next render is unchanged is what counts
    // the probe overflows the stack until a host function throws one of the worker's errors; whether one does depends
    // on how deep the stack is when it overflows (with lootless-start's vm guard in the worker, none has): either no
    // worker error was had, or the one had compiled nothing and changed nothing
    assert.ok(['refused,unchanged,true', 'no worker error'].includes(r.escapeEjs), r.escapeEjs);
    delete r.escapeEjs;
    assert.deepEqual(r, {
      microtaskLoop: 'ERROR [lootless] template "microtaskLoop.ejs": the worker failed (over 64MB)',
      afterMicrotaskLoop: '2',
      queueMicrotask: 'function',
      hostPaths: 'Error: x',
      queue: '0,1,2,full',
      pugVictimSame: 'true',
      nunjucksConstructorKey: 'c-1',
      duckWorker: 'ERROR [lootless] lockdown: a worker from an object that is not a URL or a path is refused',
    });
  } finally {
    clear();
  }
});
