// What cells share because they are one process (descriptors, the thread pool, memory, the channel to the app): none of
// it is a way to another user's cell, and a cell that holds it is found.
import { test, describe } from 'node:test';
import { Worker } from 'node:worker_threads';
import assert from 'node:assert/strict';
import net from 'node:net';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createIsolation } from '../src/isolation/index.js';
import { s } from '../src/validate.js';

const HANDLERS = new URL('./fixtures/handlers.js', import.meta.url);
// what the code in a cell reads as ctx.body.paths
const PATHS = {
  file: fileURLToPath(HANDLERS).replaceAll('\\', '/'),
  template: new URL('./fixtures/template-handlers.js', import.meta.url).href,
  node: process.execPath,
};
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const FS = `const g = process.getBuiltinModule; const fs = g('node:fs');`;

async function withCells(options, fn, define = () => {}, kind = 'cells') {
  const events = [];
  const iso = createIsolation({ env: 'test', capability: { maxUses: 2_000 }, onEvent: (e) => events.push(e) });
  define(iso.broker);
  const cells = iso[kind]({ module: HANDLERS, ...(kind === 'cells' ? { shards: 1 } : {}), log: () => {}, ...options });
  const run = (user, code, ops = [], session = user) => cells.run({ user: { id: user }, session, handler: 'rce', ops, request: { body: { code, paths: PATHS } } }).then((value) => value, (e) => `ERR ${e.status}`);
  try {
    await cells.warm();
    await fn(run, events, cells);
  } finally {
    await iso.close();
  }
}
const seen = (events, type) => events.filter((e) => e.type === type).map((e) => e.session ?? e.what);
async function until(fn, ms) {
  const from = Date.now();
  while (!fn() && Date.now() - from < ms) await wait(50);
  return fn();
}

describe('descriptors', () => {
  test('a cell has no function that takes or gives one, by any road to the module', async () => {
    await withCells({}, async (run) => {
      const got = await run('a', `${FS}
        const out = {}; const t = async (k, f) => { try { await f(); out[k] = 'open'; } catch (e) { out[k] = e.code ?? e.name; } };
        const file = ctx.body.paths.file; const { createRequire } = g('node:module'); const req = createRequire(file);
        await t('openSync', () => fs.openSync(file)); await t('open', () => new Promise((r, j) => fs.open(file, (e, fd) => e ? j(e) : r(fd))));
        await t('import', async () => (await import('node:fs')).openSync(file)); await t('require', () => req('fs').openSync(file));
        await t('promises', () => fs.promises.open(file)); await t('fs/promises', async () => (await import('node:fs/promises')).open(file));
        await t('fstat', () => fs.fstatSync(0)); await t('readSync', () => fs.readSync(0, Buffer.alloc(1))); await t('close', () => fs.closeSync(1000));
        await t('readFileSync', () => fs.readFileSync(3)); await t('readFile', () => fs.readFile(3, () => {})); await t('promises.readFile', () => fs.promises.readFile(3));
        await t('stream', () => fs.createReadStream(null, { fd: 0 })); await t('ReadStream', () => new fs.ReadStream(file)); await t('write', () => fs.writeFileSync(1, 'x'));
        await t('socket', () => new (g('node:net').Socket)({ fd: 3 })); await t('listen', () => { const h = g('node:net')._createServerHandle(null, -1, -1, 3); if (typeof h === 'number') throw Object.assign(new Error(), { code: 'ERR_ACCESS_DENIED' }); });
        await t('tty', () => new (g('tty').ReadStream)(0)); await t('import tty', async () => new (await import('node:tty')).WriteStream(1));
        await t('http2', () => req('http2').createServer()); await t('import http2', async () => (await import('http2')).performServerHandshake(new (g('stream').PassThrough)()));
        await t('blob', () => fs.openAsBlob(file)); await t('import blob', async () => (await import('node:fs')).openAsBlob(file)); if ('openAsBlobSync' in fs) await t('blobSync', () => fs.openAsBlobSync(file));
        return out;`);
      for (const [name, r] of Object.entries(got)) assert.equal(r, 'ERR_ACCESS_DENIED', name);
      assert.ok(Object.keys(got).length >= 23);
    });
  });

  test('no handle of a kind that opens one is made for what a cell may do', async () => {
    await withCells({}, async (run) => {
      const made = await run('a', `${FS}
        const types = []; g('node:async_hooks').createHook({ init(id, type) { types.push(type); } }).enable();
        await fs.promises.readFile(ctx.body.paths.file); await new Promise((r) => fs.readFile(ctx.body.paths.file, r)); fs.readFileSync(ctx.body.paths.file);
        await import(ctx.body.paths.template).catch(() => {});
        await import('data:text/javascript,export default 1');
        return types.filter((t) => /FILEHANDLE|WRAP/.test(t));`);
      assert.deepEqual(made, []);
    });
  });

  test('a file handle does not lead to its class, whoever made it', () => {
    const code = `import { hideClass, sealInternals } from ${JSON.stringify(new URL('../src/isolation/seal-internals.js', import.meta.url).href)};
      import { createHook } from 'node:async_hooks'; import { openAsBlob } from 'node:fs';
      hideClass(sealInternals(), 'fs', 'FileHandle');
      let handle; createHook({ init(id, type, trigger, resource) { if (type === 'FILEHANDLE') handle = resource; } }).enable();
      const text = await (await openAsBlob(${JSON.stringify(PATHS.file)})).text();
      const own = []; for (let p = handle; p; p = Object.getPrototypeOf(p)) if (typeof Object.getOwnPropertyDescriptor(p, 'constructor')?.value === 'function') own.push(p.constructor.name);
      console.log(JSON.stringify([text.length > 0, handle !== undefined, own.includes('FileHandle'), handle.constructor === undefined]));`;
    const out = execFileSync(process.execPath, ['--input-type=module', '-e', code], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    assert.deepEqual(JSON.parse(out), [true, true, false, true]);
  });

  test('sealing a cell takes the class away from a handle that is there', async () => {
    const code = `import { createHook } from 'node:async_hooks'; import { openAsBlob } from 'node:fs'; import { parentPort } from 'node:worker_threads';
      let handle; const hook = createHook({ init(id, type, trigger, resource) { if (type === 'FILEHANDLE') handle = resource; } }).enable();
      await (await openAsBlob(${JSON.stringify(PATHS.file)})).text(); hook.disable(); const before = typeof handle.constructor;
      const { sealCell } = await import(${JSON.stringify(new URL('../src/isolation/seal.js', import.meta.url).href)});
      sealCell(); parentPort.postMessage([before, typeof handle.constructor]);`;
    const got = await new Promise((resolve, reject) => new Worker(new URL(`data:text/javascript,${encodeURIComponent(code)}`)).on('message', resolve).on('error', reject));
    assert.deepEqual(got, ['function', 'undefined']);
  });

  for (const kind of ['cells', 'pool']) {
    test(`a user's id arrives as the text the owner checks go by, and a number as it is (${kind})`, async () => {
      class Id { constructor(text) { this.text = text; } toString() { return this.text; } }
      await withCells({}, async (run, events, cells) => {
        const ask = (id) => cells.run({ user: { id }, session: `s:${typeof id}:${id}`, handler: 'rce', ops: [], request: { body: { code: 'return [typeof ctx.user.id, ctx.user.id]' } } });
        assert.deepEqual([await ask('u'), await ask(7), await ask(9n), await ask(new Id('507f'))], [['string', 'u'], ['number', 7], ['string', '9'], ['string', '507f']]);
        await assert.rejects(ask(Buffer.from([0xff])), /the user id must be/);
      }, undefined, kind);
    });
  }

  test('files are read by path as before', async () => {
    await withCells({}, async (run) => {
      const got = await run('a', `${FS} const file = ctx.body.paths.file; const { promisify } = g('util');
        const text = fs.readFileSync(file, 'utf8'); const fail = async (f) => { try { await f(); return 'none'; } catch (e) { return e.code; } };
        return [text.length > 100, fs.readFileSync(file).toString() === text, fs.readFileSync(file, { encoding: 'base64' }) === Buffer.from(text).toString('base64'),
          await fs.promises.readFile(file, 'utf8') === text, (await promisify(fs.readFile)(file)).toString() === text, (await import('fs/promises')).readFile === fs.promises.readFile,
          await fail(() => fs.readFileSync(file + '.none')), await fail(() => promisify(fs.readFile)(g('path').dirname(file))), await fail(() => fs.promises.readFile(file, 'no-such-encoding')), await fail(() => fs.readFileSync())];`);
      assert.deepEqual(got, [true, true, true, true, true, true, 'ENOENT', 'EISDIR', 'ERR_INVALID_ARG_VALUE', 'ERR_INVALID_ARG_TYPE']);
    });
  });
});

// what an object says of itself when it is cloned, and what Node then looks at
const CLONE = `const g = process.getBuiltinModule; const { MessageChannel, receiveMessageOnPort, parentPort } = g('worker_threads');
  const [K, D] = ['clone', 'deserialize'].map((n) => Object.getOwnPropertySymbols(Blob.prototype).find((s) => s.description === 'messaging_' + n + '_symbol'));
  const named = (deserializeInfo, data = {}) => Object.defineProperty(new Blob([]), K, { value: () => ({ data, deserializeInfo }) });
  const made = (info, data) => { const { port1, port2 } = new MessageChannel(); try { port1.postMessage(named(info, data)); return receiveMessageOnPort(port2)?.message; } finally { port1.close(); } };
  const looked = (info) => { let got; Object.defineProperty(Function.prototype, 'prototype', { configurable: true, get() { got ??= this; } }); Object.defineProperty(Object.prototype, D, { configurable: true, get() { got ??= this.constructor; } });
    try { made(info); } catch {} finally { delete Function.prototype.prototype; delete Object.prototype[D]; } return typeof got; };`;

describe('Node\'s internal modules', () => {
  for (const kind of ['cells', 'pool']) {
    test(`${kind}: none is reached by naming it in an object to be cloned`, async () => {
      await withCells({}, async (run) => {
        const got = await run('a', `${CLONE} const out = {};
          for (const info of ['internal/test/binding:internalBinding', 'internal/bootstrap/realm:internalBinding', 'internal/bootstrap/realm:require', 'internal/worker:Worker', 'internal/child_process:ChildProcess']) out[info] = looked(info);
          try { out.handle = typeof made('internal/fs/promises:FileHandle', { handle: { fd: 1 } })?.stat; } catch (e) { out.handle = e.code; }
          return out;`);
        for (const [name, r] of Object.entries(got)) assert.equal(r, name === 'handle' ? 'ERR_ACCESS_DENIED' : 'undefined', name);
      }, undefined, kind);
    });

    test(`${kind}: web objects are cloned and transferred as before`, async () => {
      // a stream that arrives makes Node load what its fetch needs, WebAssembly included on some, which a cell does not have
      await withCells({}, async (run) => {
        const got = await run('a', `const body = new Blob(['stream']).stream(); const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 128 }, true, ['encrypt']);
          const read = async (stream) => { let text = ''; for await (const part of stream) text += new TextDecoder().decode(part); return text; };
          const r = new Response('twice'); const again = r.clone();
          return [await structuredClone(new Blob(['blob'])).text(), await structuredClone(new File(['file'], 'n')).text(), structuredClone(new DOMException('m', 'AbortError')).name, ${kind === 'cells' ? `'stream'` : 'await read(structuredClone(body, { transfer: [body] }))'},
            structuredClone(key).type, await r.text() + await again.text(), structuredClone(new RangeError('x')).name, structuredClone(process.getBuiltinModule('crypto').createSecretKey(Buffer.alloc(8))).type];`);
        assert.deepEqual(got, ['blob', 'file', 'AbortError', 'stream', 'secret', 'twicetwice', 'RangeError', 'secret']);
      }, undefined, kind);
    });
  }

  test('every kind of error of the web can be cloned', async () => {
    await withCells({}, async (run) => {
      assert.equal(await run('a', `const e = typeof QuotaExceededError === 'function' ? new QuotaExceededError('full') : new DOMException('full', 'QuotaExceededError'); return structuredClone(e).name`), 'QuotaExceededError');
    });
  });

  test('what a cell writes to the ports of its thread ends that cell alone', async () => {
    const PORT = `const port = process.stdout[Object.getOwnPropertySymbols(process.stdout).find((s) => s.description === 'kPort')];`;
    await withCells({}, async (run, events) => {
      const alice = run('alice', `await new Promise((r) => setTimeout(r, 1500)); return 'done'`);
      await wait(200);
      const bad = {
        type: `${PORT} port.postMessage({ type: 'x' });`,
        empty: `${PORT} port.postMessage(null);`,
        output: `${PORT} port.postMessage({ type: 'stdioPayload', stream: 'stdout', chunks: [{ chunk: 1 }] });`,
        object: `${CLONE} parentPort.postMessage(named('internal/main/print_help:x'));`,
      };
      for (const [name, code] of Object.entries(bad)) assert.equal(await run(name, `${code} await new Promise((r) => setTimeout(r, 1000)); return 'survived'`), 'ERR 503', name);
      assert.equal(await alice, 'done');
      assert.deepEqual(events.filter((e) => /^shard_/.test(e.type)), []);
      assert.deepEqual(seen(events, 'cell_flood'), Object.keys(bad));
    });
  });
});

describe('built-ins changed by the handler', () => {
  for (const [name, change] of [
    ['an iterator that is empty', 'Array.prototype[Symbol.iterator] = function* () {};'],
    ['descriptors that inherit', `Object.defineProperty(Object.prototype, 'get', { configurable: true, value: () => 1 });`],
    ['functions of Object', 'Object.getPrototypeOf = Object.getOwnPropertyNames = Object.defineProperty = Object.assign = () => ({});'],
  ]) {
    test(`${name}: modules sealed when first asked for are sealed all the same`, async () => {
      await withCells({}, async (run) => {
        const got = await run('a', `const g = process.getBuiltinModule; const said = (f) => { try { f(); return 'open'; } catch (e) { return e.code ?? String(e); } }; let out; const original = [Array.prototype[Symbol.iterator], Object.getPrototypeOf, Object.getOwnPropertyNames, Object.defineProperty, Object.assign];
          ${change} try { g('tty'); } catch {} try { g('http2'); } catch {} try { g('crypto'); } catch {}
          const a = said(() => new (g('tty').WriteStream)(1)), b = said(() => g('http2').createServer()); const c = String(g('crypto').pbkdf2).includes('native') + ':' + (g('crypto').pbkdf2.length); let d; const s = crypto.subtle.deriveBits; d = s.length;
          delete Object.prototype.get; Array.prototype[Symbol.iterator] = original[0]; [Object.getPrototypeOf, Object.getOwnPropertyNames, Object.defineProperty, Object.assign] = original.slice(1);
          return [a, b, c];`);
        // or Node's own error, when the module does not even load with what was changed
        assert.ok(got[0] !== 'open' && got[1] !== 'open', String(got));
        assert.equal(got[2], 'false:0');
      });
    });
  }
});

describe('what a handler returns', () => {
  test('is made into text by its own cell: a large or an endless one is its own trouble', async () => {
    await withCells({ timeoutMs: 3_000 }, async (run, events) => {
      await run('alice', 'return 1');
      for (const code of ['return Buffer.alloc(16 * 2 ** 20)', `const o = {}; for (let i = 0; i < 1000; i++) o['k' + i] = undefined; return Array(1e5).fill(Array(1000).fill(o))`]) {
        const evil = run('evil', code);
        await wait(300);
        const from = Date.now();
        assert.equal(await run('alice', 'return 1'), 1);
        assert.ok(Date.now() - from < 1_000, code);
        assert.match(await evil, /^ERR 50/);
      }
      assert.deepEqual(events.filter((e) => /^shard_/.test(e.type)), []);
    });
  });

  test('arrives as JSON says it; a broker call\'s arguments too', async () => {
    await withCells({}, async (run) => {
      assert.deepEqual(await run('a', `return { a: [1, 'x', null, undefined], d: new Date(0), u: undefined, n: NaN, deep: { b: true } }`), { a: [1, 'x', null, null], d: '1970-01-01T00:00:00.000Z', n: null, deep: { b: true } });
      assert.equal(await run('a', 'return undefined'), null);
      assert.equal(await run('a', 'return 10n'), 'ERR 500');
      assert.deepEqual(await run('a', `return ctx.broker.call('echo', { x: 'text' })`, ['echo']), { x: 'text' });
      assert.equal(await run('a', `const c = {}; c.c = c; return ctx.broker.call('echo', c).catch((e) => e.status)`, ['echo']), 400);
      assert.equal(await run('a', `return ctx.broker.call('echo', { x: 'x'.repeat(2 ** 20) }).catch((e) => e.status)`, ['echo']), 413);
    }, (broker) => broker.define('echo', { access: 'read', shared: true, args: { x: s.string({ max: 2 ** 21 }) } }, (_, args) => args));
  });
});

describe('the thread pool', () => {
  test('calls with a callback answer as Node\'s do', async () => {
    await withCells({}, async (run) => {
      const got = await run('a', `const g = process.getBuiltinModule; const c = await import('node:crypto'), z = g('node:zlib'), { promisify } = g('util');
        const throws = (f) => { try { f(); return 'none'; } catch (e) { return e.code; } };
        let order = []; c.randomBytes(1, () => order.push('callback')); order.push('after'); await new Promise((r) => setTimeout(r, 20));
        const { publicKey, privateKey } = await promisify(c.generateKeyPair)('ed25519'); const sig = await promisify(c.sign)(null, Buffer.from('m'), privateKey);
        return [(await promisify(c.pbkdf2)('a', 'b', 10, 16, 'sha256')).equals(c.pbkdf2Sync('a', 'b', 10, 16, 'sha256')), (await promisify(c.scrypt)('a', 'b', 16)).equals(c.scryptSync('a', 'b', 16)),
          await promisify(c.verify)(null, Buffer.from('m'), publicKey, sig), (await promisify(z.gunzip)(await promisify(z.gzip)('text'))).toString(), order.join(),
          throws(() => c.pbkdf2('a', 'b', 10, 16, 'sha256')), throws(() => c.scryptSync('a', 'b', 16, { N: 2 ** 16, r: 64, maxmem: 2 ** 30 })), c.randomBytes(3).length, crypto.subtle === c.webcrypto.subtle,
          (await promisify(z.gunzip)(Buffer.from('not gzip')).catch((e) => e.code))];`);
      assert.deepEqual(got, [true, true, true, 'text', 'after,callback', 'ERR_INVALID_ARG_TYPE', 'ERR_LOOTLESS_TOO_LARGE', 3, true, 'Z_DATA_ERROR']);
    });
  });

  test('one cell cannot keep it: the others go on, and the one a native call holds is ended with its shard and refused', async () => {
    await withCells({ timeoutMs: 1_000 }, async (run, events) => {
      const work = `const g = process.getBuiltinModule; await new Promise((r) => g('node:zlib').createGzip().on('data', r).end('x')); return (await crypto.subtle.digest('SHA-256', new Uint8Array(3))).byteLength`;
      assert.equal(await run('alice', work), 32);
      const evil = run('evil', `const c = process.getBuiltinModule('node:crypto'); for (let i = 0; i < 4; i++) c.pbkdf2('x', 'y', 2 ** 31 - 1, 64, 'sha512', () => {}); return 'queued'`);
      await wait(200);
      assert.equal(await run('alice', work), 32);
      assert.equal(await evil, 'ERR 503');
      assert.ok(await until(() => seen(events, 'cell_stuck').length > 0, 8_000));
      assert.deepEqual(seen(events, 'cell_stuck'), ['evil']);
      assert.equal(await run('evil', 'return 1'), 'ERR 503');
      assert.equal(await run('alice', work), 32);
      assert.deepEqual(events.filter((e) => /crashed|stalled|refused/.test(e.type)), []);
    });
  });

  test('held by the jobs of many cells, it ends the shard; until then no cell that waits for it is taken for one that is held', async () => {
    await withCells({ timeoutMs: 500 }, async (run, events) => {
      const digest = `return (await crypto.subtle.digest('SHA-256', new Uint8Array(3))).byteLength`;
      const job = `const k = await crypto.subtle.importKey('raw', new Uint8Array(8), 'PBKDF2', false, ['deriveBits']); crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-512', salt: new Uint8Array(8), iterations: 5_000_000 }, k, 512); return 1`;
      const busy = Array.from({ length: 24 }, (_, i) => `busy${i}`);
      // the cells are there before the pool is filled: starting many at once takes long
      for (const user of [...busy, 'a']) assert.ok(await run(user, digest));
      await Promise.all(busy.map((user) => run(user, job)));
      await wait(200); // the jobs begin after the answers
      assert.equal(await run('a', digest), 'ERR 503');
      assert.ok(await until(() => seen(events, 'shard_stalled').length > 0, 12_000));
      assert.deepEqual(seen(events, 'shard_stalled'), ['thread_pool']);
      assert.deepEqual(seen(events, 'cell_stuck'), []);
    });
  });

  describe('a cell that is late to end', { concurrency: 2 }, () => {
    const ENDLESS = `process.getBuiltinModule('node:crypto').pbkdf2Sync('x', 'y', 2 ** 31 - 1, 64, 'sha512')`;

    test('alone, is held by a call: its session is refused', async () => {
      await withCells({ timeoutMs: 1_000 }, async (run, events) => {
        assert.equal(await run('a', ENDLESS), 'ERR 503');
        assert.ok(await until(() => seen(events, 'cell_stuck').length > 0, 6_000));
        assert.equal(await run('a', 'return 1'), 'ERR 503');
      });
    });

    test('together with those of others, but without end, is refused all the same', async () => {
      await withCells({ timeoutMs: 1_000 }, async (run, events) => {
        const a = run('a', ENDLESS);
        await wait(1_500);
        await Promise.all([a, run('b', ENDLESS)]);
        assert.deepEqual(seen(events, 'cell_timeout'), ['a', 'b']);
        const from = performance.now();
        await until(() => seen(events, 'cell_stuck').length > 0, 22_000);
        assert.ok(performance.now() - from > 8_000, 'late together, they are given longer');
        await until(() => seen(events, 'cell_stuck').length > 1, 5_000);
        assert.deepEqual(seen(events, 'cell_stuck').sort(), ['a', 'b'], 'the shard is not ended before both are known');
      });
    });

    test('together with others of the same user (fresh sandboxes), is held by a call', async () => {
      await withCells({ timeoutMs: 1_000 }, async (run, events) => {
        await Promise.all([1, 2].map((i) => run('a', ENDLESS, [], `fresh:${i}`)));
        assert.ok(await until(() => seen(events, 'cell_stuck').length > 0, 6_000));
      });
    });

    test('is found when it had answered its requests', async () => {
      await withCells({}, async (run, events) => {
        assert.equal(await run('a', `setTimeout(() => ${ENDLESS}, 10); return 1`), 1);
        assert.ok(await until(() => seen(events, 'cell_stuck').length > 0, 12_000));
      });
    });

    test('is one of at most two of a user: then no new one', async () => {
      await withCells({ maxCellsPerShard: 1, timeoutMs: 800 }, async (run, events) => {
        // ended by the time limit, each is inside the call by then
        for (let i = 0; i < 4; i++) assert.equal(await run('a', ENDLESS), 'ERR 503');
        assert.deepEqual(seen(events, 'cell_timeout'), ['a', 'a']);
        assert.equal(await run('b', 'return 1'), 1);
      });
    });

    test('is one of a few of a user when each had answered (fresh sandboxes): then no new one', async () => {
      await withCells({}, async (run, events, cells) => {
        await run('b', 'return 1');
        const got = [];
        for (let i = 0; i < 12; i++) {
          got.push(await run('a', `setImmediate(() => ${ENDLESS}); return 1`, [], `fresh:${i}`));
          await wait(100); // it is inside the call by then
          cells.release(`fresh:${i}`);
        }
        assert.equal(got[0], 1);
        assert.equal(got.at(-1), 'ERR 503');
        assert.ok(got.filter((r) => r === 1).length <= 8, `${got}`);
        assert.equal(await run('b', 'return 1'), 1);
      });
    });
  });

  test('streams of node:zlib do not take it', async () => {
    await withCells({ timeoutMs: 2_000 }, async (run, events) => {
      const digest = `return (await crypto.subtle.digest('SHA-256', new Uint8Array(3))).byteLength`;
      await run('alice', digest);
      const evil = run('evil', `const z = process.getBuiltinModule('node:zlib'); const b = Buffer.alloc(8 * 2 ** 20); for (let i = 0; i < b.length; i += 4) b.writeInt32LE(Math.imul(i, 2654435761), i);
        for (let i = 0; i < 12; i++) z.createBrotliCompress({ params: { [z.constants.BROTLI_PARAM_QUALITY]: 11, [z.constants.BROTLI_PARAM_LGWIN]: 24 } }).on('data', () => {}).end(b); return 'queued'`);
      await wait(800);
      const from = Date.now();
      assert.equal(await run('alice', digest), 32);
      assert.ok(Date.now() - from < 1_000);
      await evil;
      assert.deepEqual(events.filter((e) => /^shard_/.test(e.type)), []);
    });
  });

  test('streams of node:zlib work as before', async () => {
    await withCells({}, async (run) => {
      const got = await run('a', `const z = process.getBuiltinModule('node:zlib'); const { pipeline } = process.getBuiltinModule('node:stream/promises'); const { Readable } = process.getBuiltinModule('node:stream');
        const input = Buffer.from('lorem ipsum '.repeat(100000)); const chunks = () => Readable.from((function* () { for (let i = 0; i < input.length; i += 100000) yield input.subarray(i, i + 100000); })()); const out = [];
        const through = async (from, ...s) => { const got = []; await pipeline(from, ...s, async (r) => { for await (const x of r) got.push(x); }); return Buffer.concat(got); };
        for (const [c, d] of [['createGzip', 'createGunzip'], ['createDeflate', 'createInflate'], ['createDeflateRaw', 'createInflateRaw'], ['createGzip', 'createUnzip'], ['createBrotliCompress', 'createBrotliDecompress'], ['createZstdCompress', 'createZstdDecompress']]) if (z[c]) out.push((await through(chunks(), z[c](), z[d]())).equals(input));
        const code = (p) => p.then(() => 'none', (e) => e.code);
        return [out.every(Boolean), out.length >= 5, await code(through(Readable.from([Buffer.from('not gzip at all')]), z.createGunzip())), await code(through(Readable.from([z.gzipSync(input).subarray(0, 500)]), z.createGunzip())),
          await new Promise((r) => { const s = z.createGzip().on('close', () => r('closed')); s.write(input); s.destroy(); }), await new Promise((r) => z.gunzip(z.gzipSync(input), { maxOutputLength: 10 }, (e) => r(e.code)))];`);
      assert.deepEqual(got, [true, true, 'Z_DATA_ERROR', 'Z_BUF_ERROR', 'closed', 'ERR_BUFFER_TOO_LARGE']);
    });
  });

  test('Web Crypto: one job at a time, whatever has become of Promise and of the numbers asked for', async () => {
    await withCells({}, async (run, events) => {
      const digest = `return (await crypto.subtle.digest('SHA-256', new Uint8Array(3))).byteLength`;
      await run('alice', digest);
      const evil = run('evil', `const s = crypto.subtle; const key = await s.importKey('raw', new Uint8Array(8), 'PBKDF2', false, ['deriveBits']);
        const make = () => { let n = 0; return { name: 'PBKDF2', hash: 'SHA-512', salt: new Uint8Array(8), get iterations() { return n++ < 1 ? 5e6 : 2 ** 31 - 1; } }; };
        const own = Promise.prototype.constructor; Promise.prototype.constructor = class extends Promise { constructor(f) { super((a, b) => { f(a, b); a(); }); } };
        const all = []; for (let i = 0; i < 6; i++) all.push(s.deriveBits(make(), key, 512).then(() => 'done', (e) => e.name)); await new Promise((r) => setTimeout(r, 50)); Promise.prototype.constructor = own; return all[0];`);
      await wait(300);
      const from = Date.now();
      assert.equal(await run('alice', digest), 32);
      assert.ok(Date.now() - from < 1_000);
      await evil;
      assert.deepEqual(events.filter((e) => /^shard_/.test(e.type)), []);
      const big = `const s = crypto.subtle; const key = await s.importKey('raw', new Uint8Array(8), 'PBKDF2', false, ['deriveBits', 'deriveKey']); const p = { name: 'PBKDF2', hash: 'SHA-512', salt: new Uint8Array(8), iterations: 1e6 };`;
      assert.equal(await run('a', `${big} return s.deriveBits(p, key, 512 * 100).catch((e) => e.name)`), 'OperationError');
      assert.equal(await run('a', `${big} return s.deriveKey(p, key, { name: 'HMAC', hash: 'SHA-256', length: 512 * 100 }, false, ['sign']).catch((e) => e.name)`), 'OperationError');
      assert.equal(await run('a', `${big} const k = await s.deriveKey({ ...p, iterations: 10 }, key, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); const iv = new Uint8Array(12); return new TextDecoder().decode(await s.decrypt({ name: 'AES-GCM', iv }, k, await s.encrypt({ name: 'AES-GCM', iv }, k, new TextEncoder().encode('text'))))`), 'text');
      assert.equal(await run('a', `return new Promise((r) => { process.getBuiltinModule('async_hooks').createHook({ init(id, type, t, job) { if (/REQUEST/.test(type)) r(String(job.constructor)); } }).enable(); crypto.subtle.digest('SHA-256', new Uint8Array(3)); })`), 'undefined');
    });
  });

  test('a job is over when Node says so, not when the cell does', async () => {
    await withCells({}, async (run, events) => {
      await run('alice', 'return 1');
      const got = await run('evil', `const { createHook } = process.getBuiltinModule('node:async_hooks'); const jobs = [];
        createHook({ init(id, type, t, job) { if (/PBKDF2|DERIVEBITS|REQUEST/i.test(type)) { try { Object.defineProperty(job, 'ondone', { value() {}, writable: true, configurable: true }); } catch {} jobs.push(job); } } }).enable();
        const k = await crypto.subtle.importKey('raw', new Uint8Array(16), 'PBKDF2', false, ['deriveBits']); jobs.length = 0;
        for (let i = 0; i < 24; i++) crypto.subtle.deriveBits({ name: 'PBKDF2', salt: new Uint8Array(8), iterations: 5e6, hash: 'SHA-512' }, k, 512).catch(() => {});
        await new Promise((r) => setTimeout(r, 100)); for (let n = 0; n < 30; n++) for (const j of jobs) try { j.ondone(null, new ArrayBuffer(64)); } catch {} return jobs.length`);
      assert.equal(got, 24);
      assert.equal(await run('alice', `const from = Date.now(); await process.getBuiltinModule('node:fs').promises.stat(ctx.body.paths.file); return Date.now() - from < 1000`), true);
      assert.deepEqual(events.filter((e) => /^shard_/.test(e.type)), []);
    });
  });

  test('Web Crypto: no key of a size that keeps a thread, by whatever road it came', async () => {
    await withCells({}, async (run) => {
      const got = await run('a', `const c = process.getBuiltinModule('node:crypto'); const out = [];
        for (const bits of [2048, 16384]) {
          const num = (n) => { const b = c.randomBytes(n); b[0] |= 0xc0; b[n - 1] |= 1; return b; }; const big = (b) => BigInt('0x' + b.toString('hex')); const u = (b) => b.toString('base64url'); const L = bits / 8;
          const p = num(L / 2), q = num(L / 2); const n = (big(p) * big(q)).toString(16).padStart(L * 2, '0');
          const key = c.createPrivateKey({ format: 'jwk', key: { kty: 'RSA', n: u(Buffer.from(n, 'hex')), e: 'AQAB', d: u(num(L)), p: u(p), q: u(q), dp: u(num(L / 2)), dq: u(num(L / 2)), qi: u(num(L / 2)) } });
          const k = key.toCryptoKey({ name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
          out.push(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', k, new Uint8Array(3)).then(() => '', (e) => String(e.cause ?? e)));
        }
        return [/may use/.test(out[0]), /may use/.test(out[1])]`);
      assert.deepEqual(got, [false, true]);
    });
  });

  test('Web Crypto: no job of a size that keeps a thread', async () => {
    await withCells({}, async (run) => {
      const got = await run('a', `const s = crypto.subtle; const t = (p) => p.then(() => 'done', (e) => e.name);
        const key = await s.importKey('raw', new Uint8Array(8), 'PBKDF2', false, ['deriveBits']); const p = (iterations) => ({ name: 'PBKDF2', hash: 'SHA-256', salt: new Uint8Array(8), iterations });
        return [await t(s.deriveBits(p(1000), key, 256)), await t(s.deriveBits(p(2 ** 32 - 1), key, 256)), await t(s.generateKey({ name: 'RSA-PSS', hash: 'SHA-256', modulusLength: 16384, publicExponent: new Uint8Array([1, 0, 1]) }, false, ['sign']))];`);
      assert.deepEqual(got, ['done', 'OperationError', 'OperationError']);
    });
  });
});

describe('messages and calls made up by a cell', () => {
  const PORT = `const { parentPort } = process.getBuiltinModule('node:worker_threads');`;
  const calm = (events) => assert.deepEqual(events.filter((e) => /^shard_/.test(e.type)), []);

  test('text nested deeply, or worth many times its length as objects, is not read by the shard', async () => {
    await withCells({}, async (run, events) => {
      await run('alice', 'return 1');
      const held = run('alice', `await new Promise((r) => setTimeout(r, 1200)); return 'held'`);
      const send = (json, times) => `${PORT} const json = ${json}; for (let i = 0; i < ${times}; i++) parentPort.postMessage({ t: 'call', id: i + 1, req: 3, op: 'x', json }); await new Promise((r) => setTimeout(r, 300)); return 'sent'`;
      assert.equal(await run('evil', send(`'['.repeat(120000) + ']'.repeat(120000)`, 1)), 'sent');
      assert.equal(await run('evil', send(`'[' + '{},'.repeat(80000) + '{}]'`, 250)), 'sent');
      assert.equal(await run('evil', `return JSON.parse('['.repeat(3000) + ']'.repeat(3000)).length`), 1);
      assert.equal(await held, 'held');
      calm(events);
    });
  });

  test('a result is text, or none', async () => {
    await withCells({ cellMemoryMb: 64, timeoutMs: 1_000 }, async (run, events) => {
      await run('alice', 'return 1');
      const got = await Promise.all(Array.from({ length: 30 }, () => run('evil', `${PORT} const big = JSON.stringify('x'.repeat(10 * 2 ** 20)); const post = parentPort.postMessage; parentPort.postMessage = function (m) { if (m.t === 'res' && m.ok) m.json = [big]; return post.call(this, m); }; return 1`)));
      assert.ok(got.every((r) => r === 'ERR 503'));
      assert.equal(await run('alice', 'return 1'), 1);
      calm(events);
    });
  });

  test('output in more pieces than a program writes ends the cell', async () => {
    await withCells({}, async (run, events) => {
      await run('alice', 'return 1');
      const evil = run('evil', `const g = process.getBuiltinModule; const ah = g('node:async_hooks'); const { MessagePort, parentPort } = g('node:worker_threads'); const ports = new Set();
        const post = MessagePort.prototype.postMessage; MessagePort.prototype.postMessage = function (...a) { ports.add(this); return post.apply(this, a); };
        const h = ah.createHook({ init() {}, before() { const x = ah.executionAsyncResource(); if (x instanceof MessagePort) ports.add(x); } }).enable();
        process.stdout.write('hi'); await new Promise((r) => setTimeout(r, 300)); h.disable();
        const own = [...ports].find((p) => p !== parentPort); const chunks = new Array(400000).fill({ chunk: 'a', encoding: 'latin1' });
        for (let i = 0; i < 60; i++) post.call(own, { type: 'stdioPayload', stream: 'stdout', chunks }); await new Promise((r) => setTimeout(r, 3000)); return !!own`);
      assert.equal(await evil, 'ERR 503');
      await until(() => seen(events, 'cell_flood').length > 0, 2_000);
      assert.deepEqual(seen(events, 'cell_flood'), ['evil']);
      calm(events);
      assert.equal(await run('b', `for (let i = 0; i < 20000; i++) process.stdout.write('line ' + i); return new Promise((r) => process.stdout.write('end', () => r('written')))`), 'written');
    });
  });

  test('a scope of async_hooks that is left as another ends nothing', async () => {
    await withCells({}, async (run, events) => {
      await run('alice', 'return 1');
      const got = await run('evil', `const { AsyncResource, createHook, AsyncLocalStorage } = process.getBuiltinModule('node:async_hooks'); const bad = () => AsyncResource.prototype.runInAsyncScope.call({}, () => {});
        bad(); const seen = []; const h = createHook({ init(id, type) { seen.push(type); } }).enable(); bad(); h.disable(); bad(); h.enable(); bad(); new AsyncResource('mine'); h.disable();
        const sly = createHook({ init() {} }); let refused = 0;
        for (const key of Object.getOwnPropertySymbols(sly)) { const o = createHook({ init() {} }); Object.defineProperty(o, key, { get() { bad(); return false; } }); try { o.enable(); } catch { refused++; } }
        try { Object.getPrototypeOf(sly).enable.call(new Proxy(sly, { get(t, k) { bad(); return t[k]; } })); } catch { refused++; }
        const als = new AsyncLocalStorage(); const kept = await als.run('kept', async () => { await null; return new Promise((r) => setTimeout(() => r(als.getStore()), 5)); });
        return [seen.includes('mine'), refused === Object.getOwnPropertySymbols(sly).length + 1, kept]`);
      assert.deepEqual(got, [true, true, 'kept']);
      assert.equal(await run('alice', 'return 1'), 1);
      calm(events);
    });
  });
});

describe('memory', () => {
  const HOLD = `globalThis.k = []; for (let i = 0; i < 20; i++) { k.push(Buffer.alloc(10 * 2 ** 20, 1)); await new Promise((r) => setTimeout(r, 20)); } await new Promise((r) => setTimeout(r, 1500)); return 'held'`;

  test('a cell in a native call does not keep the others from being measured', async () => {
    await withCells({ timeoutMs: 4_000 }, async (run, events) => {
      await run('evil1', 'return 1');
      await run('evil2', 'return 1');
      const busy = run('evil1', `process.getBuiltinModule('node:crypto').pbkdf2Sync('x', 'y', 2 ** 31 - 1, 64, 'sha512')`);
      await wait(200);
      assert.equal(await run('evil2', HOLD), 'ERR 503');
      await until(() => seen(events, 'cell_memory_exceeded').length > 0, 1_000);
      assert.deepEqual(seen(events, 'cell_memory_exceeded'), ['evil2']);
      await busy;
    });
  });

  describe('buffers of cells that have answered', () => {
    const FILL = `globalThis.n = (globalThis.n ?? 0) + 1; globalThis.kept = Buffer.alloc(20 * 2 ** 20, 1); return n`;
    const MARK = 'globalThis.n = (globalThis.n ?? 0) + 1; return n';

    test('are limited for the shard: some are ended, idle longest first, and serve their users again', async () => {
      await withCells({ shardExternalMemoryMb: 70 }, async (run, events) => {
        await run('small', MARK);
        for (const user of ['a', 'b', 'c', 'd', 'e']) {
          assert.equal(await run(user, FILL), 1);
          await wait(300);
        }
        assert.equal(await run('small', MARK), 2, 'a cell that holds little stays');
        assert.equal(await run('e', MARK), 2, 'the last one stays');
        assert.equal(await run('a', MARK), 1, 'the first one is new');
        assert.deepEqual(events.filter((e) => e.type.startsWith('cell_') || e.type.startsWith('shard_')), []);
        assert.ok(await until(() => events.some((e) => e.type === 'cells_evicted' && e.cells > 0), 3_000));
      });
    });

    test('a few users who hold much do not cost the others theirs, at work or not', async () => {
      await withCells({ shardExternalMemoryMb: 100 }, async (run) => {
        const COUNT = 'globalThis.n = (globalThis.n ?? 0) + 1; globalThis.kept ??= Buffer.alloc(10 * 2 ** 20, 1); return n';
        const HOLD = (ms) => `globalThis.much ??= new ArrayBuffer(50 * 2 ** 20); await new Promise((r) => setTimeout(r, ${ms})); return 1`;
        assert.equal(await run('a', COUNT), 1);
        for (const ms of [1_500, 0]) {
          const others = Promise.all(['x', 'y', 'z'].map((user) => run(user, HOLD(ms))));
          await wait(700);
          assert.equal(await run('a', COUNT), ms ? 2 : 4);
          await wait(300);
          assert.equal(await run('a', COUNT), ms ? 3 : 5);
          assert.deepEqual(await others, [1, 1, 1]);
        }
      });
    });

    test('a cell is idle from its last answer on, not from its last request', async () => {
      await withCells({ shardExternalMemoryMb: 50 }, async (run) => {
        const long = run('long', `${FILL.replace('return n', '')}await new Promise((r) => setTimeout(r, 1500)); return n`);
        await wait(300);
        await run('other', FILL);
        await long;
        await run('third', FILL);
        await wait(400);
        assert.equal(await run('long', MARK), 2);
        assert.equal(await run('other', MARK), 1);
      });
    });

    test('have a limit by default, which a sandbox host of an earlier version is not asked for', async () => {
      await withCells({}, async (run) => {
        for (const n of [1, 2, 3]) {
          assert.equal(await run('a', FILL), n);
          await wait(250);
        }
      });
      await withCells({}, async (run, events) => {
        for (let i = 0; i < 12; i++) assert.equal(await run(`u${i}`, 'globalThis.kept = new ArrayBuffer(50 * 2 ** 20); return 1'), 1);
        assert.ok(await until(() => events.some((e) => e.type === 'cells_evicted'), 5_000));
      });
      const file = `lootless-cells-${process.pid}`;
      const socket = process.platform === 'win32' ? `\\\\.\\pipe\\${file}` : path.join(tmpdir(), `${file}.sock`);
      const asked = Promise.withResolvers();
      const host = net.createServer((s) => {
        s.on('error', () => {});
        s.once('data', (d) => {
          asked.resolve(JSON.parse(d.subarray(4, 4 + d.readUInt32BE(0)).toString()));
          s.destroy();
        });
      });
      await new Promise((r) => host.listen(socket, r));
      const iso = createIsolation({ env: 'test' });
      try {
        iso.cells({ module: HANDLERS, shards: 1, remote: socket, log: () => {} });
        const { config } = await asked.promise;
        assert.equal(config.externalMemoryMb, 64);
        assert.ok(!('shardExternalMemoryMb' in config));
      } finally {
        await iso.close();
        await new Promise((r) => host.close(r));
      }
    });

    test('a cell at work is not ended for them', async () => {
      await withCells({ shardExternalMemoryMb: 30 }, async (run) => {
        const work = run('worker', `globalThis.kept = Buffer.alloc(20 * 2 ** 20, 1); await new Promise((r) => setTimeout(r, 1500)); return kept.length`);
        await wait(300);
        const other = run('other', `globalThis.kept = Buffer.alloc(20 * 2 ** 20, 1); await new Promise((r) => setTimeout(r, 1000)); return kept.length`);
        assert.deepEqual(await Promise.all([work, other]), [20 * 2 ** 20, 20 * 2 ** 20]);
      });
    });
  });

  test('what no cell\'s own figures show is seen in the process, and its sessions are split up', async () => {
    await withCells({ nativeMemoryMb: 64 }, async (run, events) => {
      await run('alice', 'return 1');
      await run('evil', `const { MessageChannel } = process.getBuiltinModule('node:worker_threads'); globalThis.mc = new MessageChannel(); const s = 'x'.repeat(10 * 2 ** 20); for (let i = 0; i < 30; i++) { mc.port1.postMessage(s); await new Promise((r) => setTimeout(r, 10)); } return 'held'`);
      assert.ok(await until(() => events.some((e) => e.type === 'shard_crashed'), 8_000));
      assert.deepEqual(seen(events, 'shard_stalled'), ['memory']);
      assert.equal(await run('alice', 'return 1'), 1);
    });
  });
});

describe('the channel to the app', () => {
  test('an answer to a cell that is gone is not one to the cell that took its place', async () => {
    await withCells({ timeoutMs: 800 }, async (run) => {
      assert.equal(await run('u', `return ctx.broker.call('slow.op')`, ['slow.op']), 'ERR 503');
      assert.deepEqual(await run('u', `return { allowed: await ctx.broker.call('acl.allowed') }`, ['acl.allowed']), { allowed: false });
    }, (broker) => {
      broker.define('slow.op', { access: 'read', shared: true }, () => wait(1_100).then(() => 'the answer of slow.op'));
      broker.define('acl.allowed', { access: 'read', shared: true }, () => wait(600).then(() => false));
    });
  });

  test('the end of a cell does not refuse the calls of the next', async () => {
    await withCells({ maxRequests: 1 }, async (run) => {
      const got = {};
      for (let i = 0; i < 60; i++) {
        const r = await run('u', `return ctx.broker.call('ok.op')`, ['ok.op']);
        got[r] = (got[r] ?? 0) + 1;
      }
      assert.deepEqual(got, { fine: 60 });
    }, (broker) => broker.define('ok.op', { access: 'read', shared: true }, () => 'fine'));
  });

  test('a cell that sends without end is ended; refusals are reported a few times, and many calls at once still pass', async () => {
    await withCells({ timeoutMs: 5_000 }, async (run, events) => {
      assert.equal(await run('alice', `return (await Promise.all(Array.from({ length: 1500 }, () => ctx.broker.call('ok.op')))).length`, ['ok.op']), 1500);
      assert.equal(await run('bob', `return (await Promise.allSettled(Array.from({ length: 500 }, () => ctx.broker.call('nope')))).filter((r) => r.reason.status === 403).length`), 500);
      const denied = events.filter((e) => e.type === 'broker_denied');
      assert.ok(denied.length > 0 && denied.length <= 20, `${denied.length}`);
      assert.equal(await run('evil', `const { parentPort } = process.getBuiltinModule('node:worker_threads'); for (let i = 0; i < 20000; i++) parentPort.postMessage({ t: 'call', id: i, req: 0, op: 'nope', json: 'null' }); await new Promise((r) => setTimeout(r, 3000)); return 'survived'`), 'ERR 503');
      assert.equal(await run('evil2', `const { parentPort } = process.getBuiltinModule('node:worker_threads'); for (let i = 0; i < 1000; i++) parentPort.postMessage(i); await new Promise((r) => setTimeout(r, 3000)); return 'survived'`), 'ERR 503');
      await until(() => seen(events, 'cell_flood').length > 1, 1_000);
      assert.deepEqual(seen(events, 'cell_flood'), ['evil', 'evil2']);
      assert.equal(await run('alice', 'return 1'), 1);
    }, (broker) => broker.define('ok.op', { access: 'read', shared: true }, () => 'fine'));
  });

  test('many long results at once do not end the shard', async () => {
    await withCells({}, async (run, events) => {
      const results = await Promise.all(Array.from({ length: 8 }, () => run('evil', `return 'x'.repeat(11 * 2 ** 20)`)));
      assert.ok(results.some((r) => r.length === 11 * 2 ** 20));
      assert.equal(await run('alice', 'return 1'), 1);
      assert.deepEqual(events.filter((e) => /crashed|tampered/.test(e.type)), []);
    });
  });

  test('wasm tier: calls with long arguments are refused in the runner, which goes on', async () => {
    const events = [];
    const iso = createIsolation({ env: 'test', onEvent: (e) => events.push(e.type) });
    const pool = iso.wasm({ source: new URL('./fixtures/wasm-handlers.js', import.meta.url), runners: 1, log: () => {} });
    const run = (user, code) => pool.run({ user: { id: user }, session: user, handler: 'rce', ops: [], request: { body: { code } } }).then((v) => v, (e) => `ERR ${e.status}`);
    try {
      await pool.warm();
      assert.equal(await run('b', `return Promise.all(Array.from({ length: 40 }, () => __call('a', 'x'.repeat(60000)).then(() => 'sent', (e) => String(e.message ?? e)))).then((r) => r.filter((x) => /too_large/.test(x)).length)`), 0);
      const evil = Array.from({ length: 2 }, () => run('evil', `const s = 'x'.repeat(4 * 1048576); const p = []; for (let i = 0; i < 20; i++) p.push(__call('a', s).then(() => 'sent', (e) => String(e.message ?? e))); return Promise.all(p).then((r) => r[0]);`));
      const others = Array.from({ length: 8 }, (_, i) => run(`u${i}`, 'let x = 0; for (let i = 0; i < 100000; i++) x += i; return 1;'));
      assert.deepEqual(await Promise.all(others), Array(8).fill(1));
      await Promise.all(evil);
      assert.ok(!events.includes('wasm_runner_exited'));
    } finally {
      await iso.close();
    }
  });
});

test('whether a file outside the readable folders exists is not answered, in the cell and process tiers', async () => {
  for (const kind of ['cells', 'pool']) {
    await withCells({}, async (run) => {
      const got = await run('a', `const m = process.getBuiltinModule('node:module'); const t = (f) => { try { return f(); } catch (e) { return e.code; } }; const x = ctx.body.paths.node; return [t(() => m._stat(x)), t(() => m.findPackageJSON ? m.findPackageJSON(x) ?? 'none' : 'ERR_ACCESS_DENIED')]`);
      assert.deepEqual(got, ['ERR_ACCESS_DENIED', 'ERR_ACCESS_DENIED'], kind);
    }, undefined, kind);
  }
});
