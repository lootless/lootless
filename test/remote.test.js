// Remote sandbox host: runs the same attack suite against both tiers over the remote transport, and tests the host's request validation.
// (OS-layer isolation of network and memory itself needs containers, so it is verified with Docker in test/os/.)
import { describe, test, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { startSandboxHost } from '../src/isolation/remote.js';
import { createIsolation } from '../src/isolation/index.js';
import { defineAttackSuite, HANDLERS } from './attack-suite.js';

const SOCK = process.platform === 'win32' ? `\\\\.\\pipe\\lootless-test-${process.pid}` : path.join(tmpdir(), `lootless-test-${process.pid}.sock`);
const FIXTURES = fileURLToPath(new URL('./fixtures/', import.meta.url));
// launcher: false — no seccomp launcher outside the Docker image (the OS-layer suite in test/os uses the real one)
const server = await startSandboxHost({ socketPath: SOCK, appDir: FIXTURES, launcher: false, logger: {} });
after(() => new Promise((r) => server.close(r)));

defineAttackSuite({
  tier: 'process, remote',
  makePool: (iso, logs) => iso.pool({ module: HANDLERS, size: 2, timeoutMs: 3_000, log: (l) => logs.push(l), remote: SOCK }),
  makeTransformer: (iso, logs) => iso.transformer({ tier: 'process', module: HANDLERS, size: 2, timeoutMs: 3_000, log: (l) => logs.push(l), remote: SOCK }),
  offHeapBombContained: false,
});

defineAttackSuite({
  tier: 'cell, remote',
  makePool: (iso, logs) => iso.cells({ module: HANDLERS, shards: 1, timeoutMs: 3_000, log: (l) => logs.push(l), remote: SOCK }),
  makeTransformer: (iso, logs) => iso.transformer({ module: HANDLERS, shards: 1, timeoutMs: 3_000, log: (l) => logs.push(l), remote: SOCK }),
  offHeapBombContained: true,
});

/** Send one frame to the remote host and receive the first response frame */
function rawRequest(frame) {
  return new Promise((resolve, reject) => {
    const s = net.connect(SOCK);
    const body = Buffer.from(JSON.stringify(frame));
    const head = Buffer.alloc(4);
    head.writeUInt32BE(body.length);
    s.write(Buffer.concat([head, body]));
    let buf = Buffer.alloc(0);
    s.on('data', (c) => {
      buf = Buffer.concat([buf, c]);
      if (buf.length >= 4 && buf.length >= 4 + buf.readUInt32BE(0)) {
        resolve(JSON.parse(buf.subarray(4, 4 + buf.readUInt32BE(0))));
        s.destroy();
      }
    });
    s.on('error', reject);
  });
}

describe('remote sandbox host: request validation (a compromised app cannot widen sandbox privileges)', () => {
  test('modules outside appDir are rejected', async () => {
    const r = await rawRequest({ t: 'spawn', kind: 'sandbox', module: fileURLToPath(new URL('../src/index.js', import.meta.url)) });
    assert.equal(r.t, 'x');
    assert.match(r.error, /outside appDir/);
  });

  test('cannot escape appDir via path traversal', async () => {
    const r = await rawRequest({ t: 'spawn', kind: 'sandbox', module: path.join(FIXTURES, '..', 'helpers.js') });
    assert.match(r.error, /outside appDir/);
  });

  test('injected exec flags/env vars are rejected as malformed requests', async () => {
    for (const extra of [{ execArgv: ['--allow-child-process'] }, { env: { SECRET: 'x' } }, { args: ['--inspect'] }]) {
      const r = await rawRequest({ t: 'spawn', kind: 'sandbox', module: fileURLToPath(HANDLERS), ...extra });
      assert.match(r.error, /bad spawn request/, JSON.stringify(extra));
    }
  });

  test('unknown kinds and shard config keys are rejected', async () => {
    assert.match((await rawRequest({ t: 'spawn', kind: 'root-shell', module: fileURLToPath(HANDLERS) })).error, /bad spawn request/);
    const r = await rawRequest({ t: 'spawn', kind: 'shard', module: fileURLToPath(HANDLERS), config: { execArgv: ['--allow-child-process'] } });
    assert.match(r.error, /bad shard config/);
  });

  test('rejected if the first frame is not spawn', async () => {
    assert.match((await rawRequest({ t: 'm', d: { t: 'req' } })).error, /bad spawn request/);
  });
});

describe('[wasm] remote runner on the sandbox host', () => {
  test('handlers run on the remote host; no Node APIs inside; broker scoped by the app-held capability', async () => {
    const iso = createIsolation({ env: 'production' });
    iso.broker.define('notes.list', { access: 'read', owner: (n) => n.owner }, (cap) => [{ owner: cap.sub, text: 'mine' }]);
    const w = iso.wasm({ source: new URL('./fixtures/wasm-handlers.js', import.meta.url), remote: SOCK, runners: 1, instances: 2 });
    try {
      await w.warm();
      const run = (handler, ops, body) => w.run({ user: { id: 3 }, session: '3', handler, ops, request: { body } });
      assert.deepEqual(await run('listNotes', ['notes.list']), [{ owner: '3', text: 'mine' }]);
      const probe = await run('rce', ['notes.list'], { code: 'return [typeof process, typeof require, typeof fetch, typeof WebAssembly, JSON.stringify(ctx).includes([\'v1\', \'hcap\'].join(\'.\'))]' });
      assert.deepEqual(probe, ['undefined', 'undefined', 'undefined', 'undefined', false]);
    } finally {
      await iso.close();
    }
  });
});

describe('sandbox host configuration', () => {
  test('refuses to start without the sandbox launcher unless launcher: false is explicit', () => {
    assert.throws(() => startSandboxHost({ socketPath: SOCK + '-x', appDir: FIXTURES, launcher: '/nonexistent/lootless-nosocket', logger: {} }), /launcher not found/);
    assert.throws(() => startSandboxHost({ socketPath: SOCK + '-x', appDir: FIXTURES, launcher: 'relative/path', logger: {} }), /absolute path/);
  });
});
