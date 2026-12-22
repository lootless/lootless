// Crash quarantine must not punish users for infrastructure failures. Found by an internal audit (2026-12-18): two
// sandbox-host restarts within quarantineMs got innocent users refused, because a suspect alone on a dead quarantine
// shard was taken as the culprit. Runs in its own file: it wraps child_process.spawn to kill every shard at once.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import cp from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';

const kids = [];
const spawn = cp.spawn;
cp.spawn = (...a) => {
  const c = spawn(...a);
  kids.push(c);
  return c;
};
syncBuiltinESMExports();
const { createIsolation } = await import('../src/isolation/index.js');
const { HANDLERS } = await import('./attack-suite.js');

test('every shard dying at once, twice, refuses no one', async () => {
  const events = [];
  const iso = createIsolation({ env: 'test', onEvent: (e) => events.push(e) });
  const cells = iso.cells({ module: HANDLERS, shards: 2, log: () => {} });
  const users = ['alice', 'bob', 'carol'];
  const run = (u) => cells.run({ user: { id: u }, session: u, handler: 'rce', ops: [], request: { body: { code: 'return ctx.user.id' } } }).catch((e) => ({ err: e.status }));
  const killAll = () => Promise.all(kids.filter((k) => k.exitCode === null && k.signalCode === null).map((k) => new Promise((r) => {
    k.once('exit', r);
    k.kill('SIGKILL');
  })));
  try {
    await cells.warm();
    assert.deepEqual(await Promise.all(users.map(run)), users);
    await killAll();
    await Promise.all(users.map(run));
    await killAll();
    await new Promise((r) => setTimeout(r, 1_300)); // past the window in which deaths count as one failure
    assert.deepEqual(await Promise.all(users.map(run)), users);
    assert.equal(cells.stats.refused, 0);
  } finally {
    await iso.close();
  }
});
